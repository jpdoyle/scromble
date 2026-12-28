use crate::chacha::CipherState;
use crate::errors::ScrombleError;
use crate::hmac_table::{HmacTable, HMAC_SIZE};
use crate::keys::{Nonce, Passphrase, RootKey, Salt};
use core::cmp::min;
use std::io::{Seek, Write};
use std::sync::mpsc;
use std::thread;
use zeroize::Zeroize;

/// Check the header `SB||NB` that the first block returned by
/// `HmacTable::next` has to start with, and return the ciphertext behind it.
/// A block too short to hold the header is a format-level rejection, not an
/// out-of-bounds slice.
pub(crate) fn strip_header<'a>(
    block: &'a mut [u8],
    salt: &Salt,
    nonce: &Nonce,
) -> Result<&'a mut [u8], ScrombleError> {
}

/// How many bytes of an `available`-byte block still belong to the plaintext.
pub(crate) fn output_amount_to_write(
    available: usize,
    correct_size: u64,
    bytes_written: u64,
) -> Result<u64, ScrombleError> {
    let remaining = correct_size
        .checked_sub(bytes_written)
        .ok_or(ScrombleError::Overflow)?;
    Ok(min(available as u64, remaining) as usize)
}

/// Translate io errors when reading header data to TooShort
fn header_read_error(e: std::io::Error) -> Box<dyn std::error::Error> {
    if e.kind() == std::io::ErrorKind::UnexpectedEof {
        Box::new(ScrombleError::TooShort)
    } else {
        Box::new(e)
    }
}

pub(crate) fn descromble<R, W, F>(
    pw: Passphrase,
    mut reader: Box<R>,
    open_outfile: F,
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
            .map_err(header_read_error)?;
        Salt(ret)
    };

    let nonce = {
        let mut ret = [0u8; 24];

        reader
            .read_exact(&mut ret)
            .map_err(header_read_error)?;
        Nonce(ret.into())
    };

    let (cipher, mac_state) =
        RootKey::new(pw, &salt)?.create_states(nonce.clone());

    reader.rewind()?;

    let (mut mac_table, total_size, mut last_8) =
        HmacTable::new(mac_state, reader)?;

    // wait to open (and truncate) the file until we've checked the mac
    let mut writer = open_outfile()?;
    let mut cipher = cipher;

    let mut correct_size = 0;
    let mut bytes_written = 0u64;

    if let Some(mut buf) = mac_table.next(vec![])? {
        if buf.len() < 64 + 64 {
            return Err(ScrombleError::TooShort);
        }
        if &buf[..64] != &salt.0 || &buf[64..88] != nonce.0.as_slice() {
            return Err(ScrombleError::FileChanged);
        }


        let supposed_size = {
            cipher.try_seek(total_size - 128 - 64 - 8)?;
            // unwrap can't fail: the available keystream is longer than 2^64
            cipher.try_apply_keystream(last_8).unwrap();
            let ret = u64::from_le_bytes(*last_8);
            ret
        };

        correct_size = min(supposed_size, total_size - 128 - 64 - 8);

        cipher.try_seek(0u64)?;

        let mut output_slice = &mut buf[128..];
        let amount_to_write = output_amount_to_write(
            output_slice.len(),
            correct_size,
            bytes_written,
        )?;
        output_slice = &mut output_slice[..amount_to_write];
        cipher.try_apply_keystream(output_slice)?;
        writer.write_all(&output_slice)?;
        bytes_written += amount_to_write as u64;

        const CHAN_SIZE: usize = 4;
        let (ct_send, ct_recv) =
            mpsc::sync_channel::<(Vec<u8>, usize)>(CHAN_SIZE);
        let (pt_send, pt_recv) = mpsc::sync_channel::<
            Result<(Vec<u8>, usize), ScrombleError>,
        >(CHAN_SIZE);

        let decrypt_thread = thread::spawn(move || {
            while let Ok((mut buf, end)) = ct_recv.recv() {
                let slice = &mut buf[..end];
                pt_send.send(cipher.try_apply_keystream(slice)
                    .map(|_| (buf, end))).unwrap();
            }

        });

        while let Some(block) =
            mac_table.next(core::mem::take(&mut buf))?
        {
            let amount_to_write = output_amount_to_write(
                block.len(),
                correct_size,
                bytes_written,
            )?;
            bytes_written += amount_to_write as u64;
            ct_send.send((block, amount_to_write)).unwrap();

            for pt in pt_recv.try_iter() {
                let (mut pt, len) = pt?;
                writer.write_all(&pt[..len])?;

                buf = pt;
            }
        }

        drop(ct_send);
        for pt in pt_recv.iter() {
            let (mut pt, len) = pt?;
            writer.write_all(&pt[..len])?;

            buf = pt;
        }

        decrypt_thread.join().unwrap();
    }

    writer.flush()?;

    Ok(())
}
