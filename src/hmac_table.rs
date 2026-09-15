use crate::errors::ScrombleError;
use crate::keys::HmacState;
use core::cmp::min;
use std::convert::TryInto;
use std::io::{ErrorKind, Seek};
use subtle::ConstantTimeEq;
pub(crate) const HMAC_SIZE: usize = 64;

pub(crate) struct HmacTable<R: std::io::Read + std::io::Seek + ?Sized> {
    bytes_remaining: u64,
    block_size: u64,
    hashes_reversed: Vec<[u8; 64]>,
    bytes_in_buffer: u64,
    inner_buffer: Vec<u8>,
    hmac: HmacState,
    reader: Box<R>,
    /// Set once the trailing MAC block has been read back and compared, ie
    /// once the final checks in `next` have run.
    finished: bool,
}

impl<R: std::io::Read + std::io::Seek + ?Sized> HmacTable<R> {
    pub(crate) fn new(
        mut hmac: HmacState,
        mut reader: Box<R>,
    ) -> Result<(Self, u64, [u8; 8]), Box<dyn std::error::Error>> {
        let init_hmac = hmac.clone();
        let mut block_size = 4 << 10;
        let mut total_bytes_read = 0u64;

        let mut buf = vec![0; block_size + HMAC_SIZE];
        let mut bytes_in_buf = 0;
        let mut last_8_bytes = [0u8; 8];

        let mut prefix_hashes = vec![];

        loop {
            match reader.read(&mut buf[bytes_in_buf..]) {
                Ok(0) => {
                    break;
                }
                Ok(bytes_read) => {
                    bytes_in_buf += bytes_read;
                    total_bytes_read += bytes_read as u64;
                    if bytes_in_buf == buf.len() {
                        hmac.update(&buf[..block_size]);
                        prefix_hashes
                            .push(*hmac.clone().finalize().as_array());

                        last_8_bytes.copy_from_slice(
                            &buf[block_size - 8..block_size],
                        );
                        let hmac_part: [u8; HMAC_SIZE] =
                            (&buf[block_size..]).try_into().unwrap();
                        bytes_in_buf = hmac_part.len();
                        buf[..bytes_in_buf].copy_from_slice(&hmac_part);

                        if prefix_hashes.len() % 2 == 0
                            && prefix_hashes.len() / 2
                                >= block_size / HMAC_SIZE
                        {
                            block_size *= 2; // TODO: checked
                            for i in 0..prefix_hashes.len() / 2 {
                                prefix_hashes[i] =
                                    prefix_hashes[2 * i + 1];
                            }
                            prefix_hashes.resize(
                                prefix_hashes.len() / 2,
                                // Default::default(),
                                [0; 64],
                            );
                            buf.resize(block_size + HMAC_SIZE, 0);
                        }
                    }
                }
                Err(e) => {
                    if ErrorKind::Interrupted != e.kind() {
                        return Err(e.into());
                    }
                }
            }
        }

        if total_bytes_read < 64 + 24 + 40 + 8 + 64 {
            return Err(ScrombleError::TooShort.into());
        }

        assert!(bytes_in_buf >= HMAC_SIZE);

        hmac.update(&buf[..(bytes_in_buf - HMAC_SIZE)]);

        if bytes_in_buf >= HMAC_SIZE {
            let l8b_included = min(8, bytes_in_buf - HMAC_SIZE);
            let buf_end = bytes_in_buf - HMAC_SIZE;

            // The trailing segment contributes its `l8b_included` bytes to the
            // END of the window, so the bytes kept from the last full block
            // are its LAST `8-l8b_included` -- shift them down before
            // splicing, or the retained prefix is `l8b_included` bytes too
            // early and a file `scromble encrypt` itself produced can neither
            // be decrypted (aborted length) nor decrypt to a full plaintext.
            last_8_bytes.copy_within(l8b_included.., 0);
            last_8_bytes[8 - l8b_included..]
                .copy_from_slice(&buf[buf_end - l8b_included..buf_end]);
        }

        let final_mac = *hmac.finalize().as_array();

        if !<bool>::from(
            final_mac
                .as_slice()
                .ct_eq(&buf[bytes_in_buf - HMAC_SIZE..bytes_in_buf]),
        ) {
            return Err(ScrombleError::BadHmac.into());
        }

        prefix_hashes.push(final_mac);

        prefix_hashes.reverse();

        reader.rewind()?;

        Ok((
            Self {
                bytes_remaining: total_bytes_read,
                block_size: block_size.try_into().unwrap(),
                hashes_reversed: prefix_hashes,
                inner_buffer: vec![0u8; block_size + HMAC_SIZE],
                hmac: init_hmac,
                reader,
                bytes_in_buffer: 0,
                finished: false,
            },
            total_bytes_read,
            last_8_bytes,
        ))
    }

    pub(crate) fn next(
        &mut self,
        mut buffer: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
        // `bytes_remaining == 0` is not a stopping condition on its own: when
        // the MACd region is a whole multiple of `block_size`, the last full
        // block pulls the trailing MAC block into the carry-over buffer, so
        // the file is fully read while the final checks below -- including the
        // comparison of the final MAC against the MAC block the file ends
        // with -- have not run yet.
        if self.finished {
            return Ok(None);
        }

        buffer.resize(self.block_size as usize + HMAC_SIZE, 0);
        let mut buffer =
            core::mem::replace(&mut self.inner_buffer, buffer);
        assert_eq!(buffer.len(), self.block_size as usize + HMAC_SIZE);

        loop {
            match self
                .reader
                .read(&mut buffer[self.bytes_in_buffer as usize..])
            {
                Ok(0) => {
                    break;
                }
                Ok(bytes_read) => {
                    self.bytes_in_buffer += bytes_read as u64;
                    self.bytes_remaining = self
                        .bytes_remaining
                        .checked_sub(bytes_read as u64)
                        .ok_or(ScrombleError::FileChanged)?;

                    if self.bytes_in_buffer == buffer.len() as u64 {
                        self.hmac
                            .update(&buffer[..self.block_size as usize]);

                        let hmac_part: [u8; HMAC_SIZE] = (&buffer
                            [self.block_size as usize..])
                            .try_into()
                            .unwrap();

                        let segment_hash: [u8; HMAC_SIZE] =
                            *self.hmac.clone().finalize().as_array();
                        let expected_hash = self
                            .hashes_reversed
                            .pop()
                            .ok_or(ScrombleError::FileChanged)?;
                        if !bool::from(
                            segment_hash.as_slice().ct_eq(&expected_hash),
                        ) {
                            return Err(ScrombleError::FileChanged.into());
                        }

                        self.inner_buffer[..HMAC_SIZE]
                            .copy_from_slice(&hmac_part);
                        self.bytes_in_buffer = HMAC_SIZE as u64;

                        buffer.resize(self.block_size as usize, 0);

                        return Ok(Some(buffer));
                    }
                }
                Err(e) => {
                    if ErrorKind::Interrupted != e.kind() {
                        return Err(e.into());
                    }
                }
            }
        }

        if self.bytes_remaining > 0 || self.hashes_reversed.len() != 1 {
            return Err(ScrombleError::FileChanged.into());
        }

        assert!(self.bytes_in_buffer >= HMAC_SIZE as u64);
        self.hmac
            .update(&buffer[..self.bytes_in_buffer as usize - HMAC_SIZE]);

        let final_mac = *self.hmac.clone().finalize().as_array();
        // can be an unwrap()
        let final_hash = self
            .hashes_reversed
            .pop()
            .ok_or(ScrombleError::FileChanged)?;

        if !<bool>::from(final_mac.as_slice().ct_eq(final_hash.as_slice()))
        {
            return Err(ScrombleError::FileChanged.into());
        }

        if !<bool>::from(final_mac.as_slice().ct_eq(
            &buffer[self.bytes_in_buffer as usize - HMAC_SIZE
                ..self.bytes_in_buffer as usize],
        )) {
            return Err(ScrombleError::FileChanged.into());
        }

        buffer.resize(self.bytes_in_buffer as usize - HMAC_SIZE, 0);
        self.finished = true;
        Ok(Some(buffer))
    }
}
