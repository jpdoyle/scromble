use crate::chacha::CipherState;
use crate::errors::ScrombleError;
use crate::hmac_table::{HmacTable, HMAC_SIZE};
use crate::keys::{Nonce, Passphrase, RootKey, Salt};
use core::cmp::min;
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::sync::mpsc;
use std::thread;
use zeroize::Zeroize;

/// A seekable reader over a list of files, concatenated in argument order.
/// `descromble` reads and rewinds the concatenated stream through
/// `HmacTable`, so the whole-file MAC is checked over the exact byte
/// sequence the parts spell when played back in order.
pub(crate) struct ConcatReader<R: std::io::Read + std::io::Seek + ?Sized> {
    parts: Vec<Box<R>>,
    // The offset each part starts at in the concatenated stream.
    starts: Vec<u64>,
    // The current absolute position, and the cached part holding it.
    pos: u64,
    idx: usize,
    total: u64,
}

impl<R: std::io::Read + std::io::Seek + ?Sized> ConcatReader<R> {
    /// Lengths are read once at construction and never re-checked: a part
    /// that is deleted or truncated afterwards presents as a short read,
    /// which `HmacTable` reports as a format error (TooShort/FileChanged),
    /// not a silent output.
    pub(crate) fn new(
        mut parts: Vec<Box<R>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut starts = Vec::with_capacity(parts.len());
        let mut total = 0u64;
        for part in &mut parts {
            starts.push(total);
            total += part.seek(SeekFrom::End(0))?;
            part.seek(SeekFrom::Start(0))?;
        }
        Ok(Self {
            parts,
            starts,
            total,
            pos: 0,
            idx: 0,
        })
    }

    /// Point `self.idx` at the part that holds `self.pos` (or, for a pos
    /// at or past the end of the stream, at the last part). Walks forward
    /// from the cached index, so sequential reads step once per part, not
    /// once per part per read.
    fn locate(&mut self) {
        while self.idx + 1 < self.parts.len()
            && self.pos >= self.starts[self.idx + 1]
        {
            self.idx += 1;
        }
        while self.pos < self.starts[self.idx] {
            self.idx -= 1;
        }
    }
}

impl<R: std::io::Read + std::io::Seek + ?Sized> std::io::Read
    for ConcatReader<R>
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total {
            return Ok(0);
        }
        let mut filled = 0usize;
        while filled < buf.len() && self.pos < self.total {
            self.locate();
            let offset = self.pos - self.starts[self.idx];
            let part = &mut self.parts[self.idx];
            part.seek(SeekFrom::Start(offset))?;
            match part.read(&mut buf[filled..]) {
                // A part shorter than its recorded length (its file was
                // truncated after the length was taken) ends the stream
                // early; `HmacTable` reports the resulting short input as a
                // format error instead of silently passing it off as
                // complete.
                Ok(0) => break,
                Ok(bytes_read) => {
                    self.pos += bytes_read as u64;
                    filled += bytes_read;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(filled)
    }
}

impl<R: std::io::Read + std::io::Seek + ?Sized> std::io::Seek
    for ConcatReader<R>
{
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let target: i128 = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.total as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if target < 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "seek before the start of the stream",
            ));
        }
        self.pos = target as u64;
        Ok(self.pos)
    }
}

/// `SB||NB`, the salt block followed by the nonce block. `descromble` reads
/// the whole header out of the FIRST block the HMAC table hands back, so that
/// block is required to be at least this long.
pub(crate) const HEADER_SIZE: usize = 64 + 64;

/// The block size the HMAC prefix table starts at (it only ever doubles).
pub(crate) const INITIAL_BLOCK_SIZE: usize = 4 << 10;

/// `SB||NONCE||NB_rest||le_length(PT)||MB`: nothing shorter can be a scromble
/// file.
pub(crate) const MIN_FILE_SIZE: u64 = 64 + 24 + 40 + 8 + 64;

// The first block `HmacTable::next` returns is either a whole block, or --
// for a file that fits in one buffer -- the file minus its MAC block. Both
// have to hold the header `descromble` reads out of them.
const _: () = assert!(INITIAL_BLOCK_SIZE >= HEADER_SIZE);
const _: () = assert!(MIN_FILE_SIZE as usize - HMAC_SIZE >= HEADER_SIZE);

/// Check the header `SB||NB` that the first block returned by
/// `HmacTable::next` has to start with, and return the ciphertext behind it.
/// A block too short to hold the header is a format-level rejection, not an
/// out-of-bounds slice.
pub(crate) fn strip_header<'a>(
    block: &'a mut [u8],
    salt: &Salt,
    nonce: &Nonce,
) -> Result<&'a mut [u8], ScrombleError> {
    if block.len() < HEADER_SIZE {
        return Err(ScrombleError::TooShort);
    }
    if &block[..64] != &salt.0 || &block[64..88] != nonce.0.as_slice() {
        return Err(ScrombleError::FileChanged);
    }
    Ok(&mut block[HEADER_SIZE..])
}

/// Decrypt the little-endian length field, which is the last 8 bytes of `CC`,
/// and leave `cipher` seeked back to the start of the padded plaintext.
fn decrypt_length_field(
    cipher: &mut CipherState,
    total_size: u64,
    last_8: &mut [u8; 8],
) -> Result<u64, Box<dyn std::error::Error>> {
    cipher.try_seek(total_size - 128 - 64 - 8)?;
    // Unwrap can't fail: the available keystream is longer than 2^64, and
    // the seek target is u64-derived, so it can never reach the keystream's
    // end.
    cipher.try_apply_keystream(last_8).unwrap();
    let supposed_size = u64::from_le_bytes(*last_8);
    cipher.try_seek(0u64)?;
    Ok(supposed_size)
}

/// How many bytes of an `available`-byte block still belong to the plaintext.
///
/// The recovered plaintext length is a u64 and must not be narrowed to the
/// pointer width before it is capped: `correct_size as usize` truncates above
/// 4 GiB on a 32-bit target, which stops the output after
/// `correct_size mod 2^32` bytes and still reports success. Comparing in u64
/// and narrowing only the already-capped result is lossless at every pointer
/// width.
pub(crate) fn output_amount_to_write(
    available: u64,
    correct_size: u64,
    bytes_written: u64,
) -> Result<u64, ScrombleError> {
    let remaining = correct_size
        .checked_sub(bytes_written)
        .ok_or(ScrombleError::Overflow)?;
    Ok(min(available, remaining))
}

/// A file too short to hold the salt block and the nonce can't be a
/// scromble file at all: report the format-level error, not a raw io
/// error (its "failed to fill whole buffer" message is useless at the
/// CLI).
fn map_header_read_error(e: std::io::Error) -> Box<dyn std::error::Error> {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Box::new(ScrombleError::TooShort)
    } else {
        Box::new(e)
    }
}

pub(crate) fn descromble<R, W, F>(
    pw: Passphrase,
    mut reader: Box<R>,
    opener: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    W: std::io::Write + ?Sized,
    R: std::io::Read + std::io::Seek + ?Sized,
    F: FnOnce() -> Result<Box<W>, Box<dyn std::error::Error>>,
{
    let salt = {
        let mut ret = [0u8; 64];

        reader
            .read_exact(&mut ret)
            .map_err(|e| map_header_read_error(e))?;
        Salt(ret)
    };

    let nonce = {
        let mut ret = [0u8; 24];

        reader
            .read_exact(&mut ret)
            .map_err(|e| map_header_read_error(e))?;
        Nonce(ret.into())
    };

    let (cipher, mac_state) =
        RootKey::new(pw, &salt)?.create_states(nonce.clone());

    reader.rewind()?;

    let (mut mac_table, total_size, mut last_8) =
        HmacTable::new(mac_state, reader)?;
    // The whole input is verified by now (the whole-file MAC is checked
    // inside `HmacTable::new`), so the destination is opened only here:
    // TooShort, a wrong password, or a changed file all fail before the
    // outfile is ever touched.
    let mut writer = opener()?;
    let mut cipher = cipher;

    let mut correct_size = 0;
    let mut bytes_written = 0u64;

    if let Some(mut buf) = mac_table.next(vec![])? {
        let payload = strip_header(&mut buf, &salt, &nonce)?;

        let supposed_size;
        {
            supposed_size = decrypt_length_field(
                &mut cipher,
                total_size,
                &mut last_8,
            )?;
            // DESIGN.md, decryption pass 2, clamps the recovered length to
            // what the file can actually carry. The cap here is the
            // keystreamed region behind `SB||NB` minus the 8-byte length
            // field: `total_size - 128 - 64 - 8`, ie `length(CC) - 64 - 8`.
            // DESIGN.md's formula below counts the 64-byte `NB` in `CC`, so
            // its bound `length(PT) := min(supposed_len, length(CC) - 8)` is
            // 64 bytes looser than this cap. The decoded length is
            // untrusted input, so it is CLAMPED to it -- an out-of-range
            // value degrades to a short output, never aborts the process.
            correct_size = min(supposed_size, total_size - 128 - 64 - 8);
        }

        // The length-field consistency check below re-derives the stored
        // length from THIS pass's own read bytes; seed the rolling copy with
        // the tail of the first block, which is the stream's end whenever no
        // further blocks arrive.
        let mut enc_len_field_seed = [0u8; 8];
        let payload_len = payload.len();
        enc_len_field_seed
            .copy_from_slice(&payload[payload_len - 8..payload_len]);

        let mut output_slice = payload;
        let amount_to_write = output_amount_to_write(
            output_slice.len() as u64,
            correct_size,
            bytes_written,
        )? as usize;
        output_slice = &mut output_slice[..amount_to_write];
        cipher.try_apply_keystream(output_slice)?;
        writer.write_all(&output_slice)?;
        output_slice.zeroize();
        bytes_written += amount_to_write as u64;

        const CHAN_SIZE: usize = 4;
        let (ct_send, ct_recv) =
            mpsc::sync_channel::<(Vec<u8>, usize)>(CHAN_SIZE);
        let (pt_send, pt_recv) = mpsc::sync_channel::<
            Result<(Vec<u8>, usize), ScrombleError>,
        >(CHAN_SIZE);
        let decrypt_thread = thread::spawn(move || {
            let mut enc_len_field = enc_len_field_seed;
            while let Ok((mut buf, end)) = ct_recv.recv() {
                // Track the trailing 8 bytes of `CC` as they appear in this,
                // HMAC-prefix-checked, second pass. Every segment but the
                // last is a whole block, so only the final one can be shorter
                // than the field, and the last non-empty segment's tail is
                // the file's stored length field.
                if buf.len() > 0 {
                    let seen = buf.len();
                    if seen >= 8 {
                        enc_len_field.copy_from_slice(&buf[seen - 8..]);
                    } else {
                        enc_len_field.copy_within(seen.., 0);
                        enc_len_field[8 - seen..].copy_from_slice(&buf);
                    }
                }

                let slice = &mut buf[..end];
                let decrypted = cipher.try_apply_keystream(slice);
                // NOTE: no scrubbing here -- the written-then-scrubbed copy is
                // the one on the output side, which zeroizes every decrypted
                // block after it has been written out.
                pt_send.send(decrypted.map(|_| (buf, end))).unwrap();
            }

            // Pass 1 built its own copy of the stored length; re-derive
            // it from the bytes this pass actually received. If the two
            // copies disagree, at least one reassembly window is wrong and
            // the completeness of the output the main thread wrote can no
            // longer be trusted, so report a failure instead of passing
            // off a short plaintext as a complete one.
            let rederived =
                (|| -> Result<u64, Box<dyn std::error::Error>> {
                    cipher.try_seek(total_size - 128 - 64 - 8)?;
                    cipher.try_apply_keystream(&mut enc_len_field)?;
                    let size = u64::from_le_bytes(enc_len_field);
                    cipher.try_seek(0u64)?;
                    Ok(size)
                })();
            match rederived {
                Ok(size) if size != supposed_size => {
                    pt_send.send(Err(ScrombleError::BadLength)).unwrap();
                }
                Ok(_) => {}
                Err(_) => {
                    pt_send.send(Err(ScrombleError::BadLength)).unwrap();
                }
            }
        });

        while let Some(block) =
            mac_table.next(core::mem::take(&mut buf))?
        {
            let amount_to_write = output_amount_to_write(
                block.len() as u64,
                correct_size,
                bytes_written,
            )? as usize;
            bytes_written += amount_to_write as u64;
            ct_send.send((block, amount_to_write)).unwrap();

            for pt in pt_recv.try_iter() {
                let (mut pt, len) = pt?;
                writer.write_all(&pt[..len])?;
                pt.zeroize();

                buf = pt;
            }
        }

        drop(ct_send);
        for pt in pt_recv.iter() {
            let (mut pt, len) = pt?;
            writer.write_all(&pt[..len])?;
            pt.zeroize();

            buf = pt;
        }

        // Every block was capped by output_amount_to_write, so the output
        // is complete only when bytes_written has reached correct_size,
        // whatever clamp applied.
        if bytes_written != correct_size {
            return Err(ScrombleError::BadLength.into());
        }

        decrypt_thread.join().unwrap();
    }

    writer.flush()?;

    Ok(())
}
