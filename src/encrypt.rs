use crate::errors::ScrombleError;
use crate::keys::{Nonce, NonceBlock, Passphrase, RootKey, Salt};
use conv::ApproxFrom;
use core::cmp::{max, min};
use rand::{RngCore, SeedableRng};
use rand_chacha::ChaCha20Rng;
use std::io::{ErrorKind, Write};
use std::sync::mpsc;
use std::thread;
/// The ceiling on the `--max-pad-factor` flag: MAXPAD is a scale factor, so
/// a typo writes hundreds of gigabytes. DESIGN.md's auto-chosen range is
/// 0.2..=1.0; a manual factor may obfuscate up to 100x max(64, the file
/// size) at most -- the 64-byte floor means a sub-64-byte file can get
/// more than 100x its own size in padding.
const MAX_PAD_FACTOR_CEIL: f32 = 100.0;

/// How much of `PADLEN` to write in one iteration of the pad loop.
///
/// `remaining_pad` is a `u64` and the buffer length is a `usize`, so the
/// minimum has to be taken in `u64`: the result is then bounded by
/// `buffer_len` and the cast back is lossless at every pointer width.
/// Casting first -- `min(buffer_len, remaining_pad as usize)` -- truncates on
/// a 32-bit target, and every multiple of `2^32` truncates to a zero-length
/// chunk, so the pad loop writes nothing, subtracts nothing and never
/// terminates.
pub(crate) fn pad_chunk_len(
    buffer_len: usize,
    remaining_pad: u64,
) -> usize {
    min(buffer_len as u64, remaining_pad) as usize
}

pub(crate) fn scromble<R, W, F>(
    pw: Passphrase,
    max_pad_factor: Option<f32>,
    mut reader: Box<R>,
    opener: F,
) -> Result<(), Box<dyn std::error::Error>>
where
    W: std::io::Write + ?Sized,
    R: std::io::Read + ?Sized,
    F: FnOnce() -> Result<Box<W>, Box<dyn std::error::Error>>,
{
    if let Some(factor) = max_pad_factor {
        if !factor.is_finite()
            || factor < 0.0
            || factor > MAX_PAD_FACTOR_CEIL
        {
            return Err(ScrombleError::InvalidPadFactor(factor).into());
        }
    }

    // The destination is opened right away, after only the CLI-level pad
    // factor check. The same-file check itself lives in the opener.
    let mut writer = opener()?;

    let mut prng = ChaCha20Rng::from_entropy();
    let salt = {
        let mut ret = [0u8; 64];
        prng.fill_bytes(&mut ret);
        Salt(ret)
    };
    let nonce = {
        let mut nonce_buf = [0u8; 24];
        let mut rest_buf = [0u8; 40];

        prng.fill_bytes(&mut nonce_buf);
        prng.fill_bytes(&mut rest_buf);
        NonceBlock(Nonce(nonce_buf), rest_buf)
    };

    let (mut cipher, mut mac_state) =
        RootKey::new(pw, &salt)?.create_states(nonce.0.clone());

    let mut write_data =
        |buf: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
            writer.write_all(buf)?;
            mac_state.update(buf);
            Ok(())
        };

    // write SB
    write_data(&salt.0)?;

    // write NB (beginning of CC)
    {
        let nonce_len = (nonce.0).0.len();
        let nonce_extra_len = nonce.1.len();
        assert_eq!(nonce_len + nonce_extra_len, 64);

        write_data(&(nonce.0).0)?;

        write_data(&nonce.1)?;
    }

    const BUF_SIZE: usize = 64 << 10;

    let mut buffer = Box::new([0u8; BUF_SIZE]);

    const CHAN_SIZE: usize = 4;
    let (write_send, write_recv) =
        mpsc::sync_channel::<(Box<[u8; BUF_SIZE]>, usize)>(CHAN_SIZE);
    let (buf_send, buf_recv) =
        mpsc::sync_channel::<Box<[u8; BUF_SIZE]>>(CHAN_SIZE);
    for i in 1..CHAN_SIZE {
        buf_send.send(Box::new([0u8; BUF_SIZE])).unwrap();
    }
    let writer_thread = thread::spawn(move || {
        while let Ok((buf, num_bytes)) = write_recv.recv() {
            mac_state.update(&buf[..num_bytes]);
            buf_send.send(buf).unwrap()
        }
        mac_state
    });

    let writer_ref = &mut writer;
    let buf_recv_ref = &buf_recv;
    let mut write_data = move |buffer: Box<[u8; BUF_SIZE]>,
                               bytes_read: usize|
          -> Result<
        Box<[u8; BUF_SIZE]>,
        Box<dyn std::error::Error>,
    > {
        writer_ref.write_all(&buffer[..bytes_read])?;
        write_send.send((buffer, bytes_read)).unwrap();
        Ok(buf_recv_ref.recv().unwrap())
    };

    let mut bytes_written = 0usize;

    // write the rest of the core ciphertext
    loop {
        match reader.read(&mut buffer[..]) {
            Ok(0) => {
                break;
            }
            Ok(bytes_read) => {
                let ct_buf = &mut buffer[..bytes_read];
                cipher.try_apply_keystream(ct_buf)?;

                bytes_written = bytes_written
                    .checked_add(ct_buf.len())
                    .ok_or(ScrombleError::Overflow)?;

                buffer = write_data(buffer, bytes_read)?;
            }
            Err(e) => {
                if ErrorKind::Interrupted != e.kind() {
                    return Err(e.into());
                }
            }
        }
    }

    drop(write_data);
    for _ in buf_recv.iter() {}

    drop(buf_recv);

    let mut mac_state = writer_thread.join().unwrap();

    let mut write_data =
        |buf: &[u8]| -> Result<(), Box<dyn std::error::Error>> {
            writer.write_all(buf)?;
            mac_state.update(buf);
            Ok(())
        };

    // calculate MAXPAD
    let max_pad: f32 = max_pad_factor.unwrap_or_else(|| {
        if bytes_written > 65536 {
            0.2
        } else if bytes_written <= 2048 {
            1.0
        } else {
            1.0 - 0.8 * ((bytes_written as f32) - 2048f32)
                / (65536f32 - 2048f32)
        }
    });

    let max_pad_length = <u64 as ApproxFrom<f32>>::approx_from(
        max_pad * max(64, bytes_written) as f32,
    )?;
    let max_pad_length = max(max_pad_length, 1);

    // I'm not worried about the tiny bias here
    let pad_len = prng.next_u64() % max_pad_length;

    // write out padding
    let mut remaining_pad = pad_len;
    while remaining_pad > 0 {
        let bytes_to_add = pad_chunk_len(buffer.len(), remaining_pad);

        let buf = &mut buffer[..bytes_to_add];
        buf.fill(0);
        cipher.try_apply_keystream(buf)?;
        write_data(buf)?;
        remaining_pad -= buf.len() as u64;
    }

    // write out length
    let mut length_bytes = (bytes_written as u64).to_le_bytes();
    cipher.try_apply_keystream(&mut length_bytes)?;
    write_data(&length_bytes)?;

    // write out the mac (we're done!)
    writer.write_all(mac_state.finalize().as_bytes())?;

    writer.flush()?;

    Ok(())
}
