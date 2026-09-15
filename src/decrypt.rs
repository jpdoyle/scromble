use crate::errors::ScrombleError;
use crate::hmac_table::HmacTable;
use crate::keys::{Nonce, Passphrase, RootKey, Salt};
use core::cmp::min;
use std::io::{Seek, Write};
use std::sync::mpsc;
use std::thread;
pub(crate) fn descromble<R, W>(
    pw: Passphrase,
    mut reader: Box<R>,
    mut writer: Box<W>,
) -> Result<(), Box<dyn std::error::Error>>
where
    W: std::io::Write + ?Sized,
    R: std::io::Read + std::io::Seek + ?Sized,
{
    let salt = {
        let mut ret = [0u8; 64];

        reader.read_exact(&mut ret)?;
        Salt(ret)
    };

    let nonce = {
        let mut ret = [0u8; 24];

        reader.read_exact(&mut ret)?;
        Nonce(ret.into())
    };

    let (cipher, mac_state) =
        RootKey::new(pw, &salt).create_states(nonce.clone());

    reader.rewind()?;

    let (mut mac_table, total_size, mut last_8) =
        HmacTable::new(mac_state, reader)?;
    let mut cipher = cipher;

    let mut correct_size = 0;
    let mut bytes_written = 0;

    if let Some(mut buf) = mac_table.next(vec![])? {
        if &buf[..64] != &salt.0 || &buf[64..88] != nonce.0.as_slice() {
            return Err(ScrombleError::FileChanged.into());
        }

        {
            cipher.try_seek(total_size - 128 - 64 - 8)?;
            cipher.try_apply_keystream(&mut last_8).unwrap();
            correct_size = u64::from_le_bytes(last_8);
            assert!(correct_size <= total_size - 128 - 64 - 8);
            cipher.try_seek(0u64)?;
        }

        let mut output_slice = &mut buf[128..];
        let amount_to_write =
            min(output_slice.len(), correct_size as usize - bytes_written);
        output_slice = &mut output_slice[..amount_to_write];
        cipher.try_apply_keystream(output_slice)?;
        writer.write_all(&output_slice)?;
        bytes_written += amount_to_write;

        const CHAN_SIZE: usize = 4;
        let (ct_send, ct_recv) =
            mpsc::sync_channel::<(Vec<u8>, usize)>(CHAN_SIZE);
        let (pt_send, pt_recv) = mpsc::sync_channel::<
            Result<(Vec<u8>, usize), ScrombleError>,
        >(CHAN_SIZE);
        let decrypt_thread = thread::spawn(move || {
            while let Ok((mut buf, end)) = ct_recv.recv() {
                let slice = &mut buf[..end];
                pt_send
                    .send(
                        cipher
                            .try_apply_keystream(slice)
                            .map(|_| (buf, end)),
                    )
                    .unwrap();
            }
        });

        while let Some(block) =
            mac_table.next(core::mem::take(&mut buf))?
        {
            let amount_to_write =
                min(block.len(), correct_size as usize - bytes_written);
            bytes_written += amount_to_write;
            ct_send.send((block, amount_to_write)).unwrap();

            for pt in pt_recv.try_iter() {
                let (pt, len) = pt?;
                writer.write_all(&pt[..len])?;

                buf = pt;
            }
        }

        drop(ct_send);
        for pt in pt_recv.iter() {
            let (pt, len) = pt?;
            writer.write_all(&pt[..len])?;

            buf = pt;
        }

        decrypt_thread.join().unwrap();
    }

    writer.flush()?;

    Ok(())
}
