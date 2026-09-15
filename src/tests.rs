use crate::decrypt::descromble;
use crate::encrypt::scromble;
use crate::keys::Passphrase;
use quickcheck::Arbitrary;
use quickcheck_macros::quickcheck;
use std::cmp::max;
use std::io::Cursor;

use super::*;
use crate::decrypt::{HEADER_SIZE, strip_header};
use crate::keys::{Nonce, Salt};

#[derive(Debug, Clone)]
struct ScrombleFile {
    pw: String,
    max_pad_factor: Option<f32>,
    plaintext: Vec<u8>,
}

impl Arbitrary for ScrombleFile {
    fn arbitrary(g: &mut quickcheck::Gen) -> Self {
        let pw = String::arbitrary(g).into();
        let max_pad_factor = if bool::arbitrary(g) {
            Some((u16::arbitrary(g) as f32) / (u16::MAX as f32))
        } else {
            None
        };
        let plaintext: Vec<u8> = <_>::arbitrary(g);
        Self {
            pw,
            max_pad_factor,
            plaintext,
        }
    }

    fn shrink(&self) -> Box<dyn Iterator<Item = Self>> {
        Box::new(
            self.plaintext
                .shrink()
                .map({
                    let zelf = self.clone();
                    move |plaintext| Self {
                        pw: zelf.pw.clone(),
                        max_pad_factor: zelf.max_pad_factor.clone(),
                        plaintext,
                    }
                })
                .chain(self.max_pad_factor.shrink().map({
                    let zelf = self.clone();
                    move |max_pad_factor| Self {
                        pw: zelf.pw.clone(),
                        max_pad_factor,
                        plaintext: zelf.plaintext.clone(),
                    }
                }))
                .chain(self.pw.shrink().map({
                    let zelf = self.clone();
                    move |pw| Self {
                        pw,
                        max_pad_factor: zelf.max_pad_factor.clone(),
                        plaintext: zelf.plaintext.clone(),
                    }
                })),
        )
    }
}

#[quickcheck]
fn enc_dec_loop(file: ScrombleFile) {
    let mut enc_file = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        Box::new(&mut enc_file),
    )
    .unwrap();
    let enc_file_len = enc_file.len() as f32;
    let max_pad_factor = file.max_pad_factor.unwrap_or(1.0f32);
    let enc_file_len_limit = (1f32 + max_pad_factor)
        * (file.plaintext.len() as f32)
        + (4 * 64 + 8) as f32;
    assert!(
        enc_file_len <= enc_file_len_limit,
        "{} <= {}",
        enc_file_len,
        enc_file_len_limit
    );
    let mut dec_file = vec![];
    descromble(
        Passphrase(file.pw.into()),
        Box::new(std::io::Cursor::new(&enc_file)),
        Box::new(&mut dec_file),
    )
    .unwrap();
    assert_eq!(file.plaintext, dec_file);
}

    /// Regression tests for the length-field splice in `HmacTable::new`.
    ///
    /// `HmacTable::new` used to splice the trailing encrypted length field
    /// from an offset `T` bytes too early whenever the final data segment `T`
    /// was 1..=7 bytes, so a file `scromble` had just produced either aborted
    /// on the `correct_size` assertion or decrypted short. With
    /// `--max-pad-factor 0` the ciphertext is `plaintext_len + 200` bytes, so
    /// these lengths walk the final data segment `T` through 0..=12.
    #[test]
    fn enc_dec_short_trailing_segment() {
        for plaintext_len in 3960usize..=3972 {
            let plaintext: Vec<u8> =
                (0..plaintext_len).map(|i| (i % 251) as u8).collect();

            let mut enc_file = vec![];
            scromble(
                Passphrase("trailing-segment".to_owned().into()),
                Some(0.0),
                Box::new(&plaintext[..]),
                Box::new(&mut enc_file),
            )
            .unwrap();
            assert_eq!(enc_file.len(), plaintext_len + 200);

            let mut dec_file = vec![];
            descromble(
                Passphrase("trailing-segment".to_owned().into()),
                Box::new(std::io::Cursor::new(&enc_file)),
                Box::new(&mut dec_file),
            )
            .unwrap();

            assert_eq!(plaintext, dec_file, "plaintext_len = {}", plaintext_len);
        }
    }

    /// DESIGN.md's decryption procedure, pass 2, mandates
    /// `length(PT) := min(supposed_len,length(CC)-8)`: the decoded length is
    /// CLAMPED to what the file can actually carry. Decrypting a file
    /// `scromble` itself produced must therefore never abort the process,
    /// whatever the length field decodes to.
    ///
    /// The sizes below put a 1..=7 byte tail on the final data segment, the
    /// window over which the length field straddles two segments, so an
    /// out-of-range length used to trip the `correct_size` assertion.
    #[test]
    fn decoded_length_is_clamped_not_asserted() {
        let pw = "correct horse battery staple";
        for n in 3961..=3967usize {
            let plaintext: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();

            let mut enc_file = vec![];
            scromble(
                Passphrase(pw.to_string().into()),
                Some(0.0),
                Box::new(&plaintext[..]),
                Box::new(&mut enc_file),
            )
            .unwrap();
            assert_eq!(enc_file.len(), n + 200, "n={}: unpadded file size", n);

            let mut dec_file = vec![];
            descromble(
                Passphrase(pw.to_string().into()),
                Box::new(std::io::Cursor::new(&enc_file)),
                Box::new(&mut dec_file),
            )
            .unwrap();
            assert!(
                dec_file.len() <= n,
                "n={}: emitted {} bytes, more than the file can carry",
                n,
                dec_file.len()
            );
        }
    }

    /// `descromble` reads the whole `SB||NB` header out of the first block the
    /// HMAC table hands back, so a block too short to hold it has to come back
    /// as an error and not as an out-of-bounds slice.
    #[test]
    fn first_block_shorter_than_the_header_is_rejected() {
        let salt = Salt([0x5au8; 64]);
        let nonce = Nonce([0x27u8; 24].into());

        let mut header = vec![0u8; HEADER_SIZE];
        header[..64].copy_from_slice(&salt.0);
        header[64..88].copy_from_slice(nonce.0.as_slice());

        // the whole header, followed by three bytes of ciphertext
        let mut full = header.clone();
        full.extend_from_slice(&[1, 2, 3]);
        let stripped = strip_header(&mut full, &salt, &nonce).unwrap();
        assert_eq!(stripped, [1, 2, 3]);

        // one byte short of the header
        let mut short = header[..HEADER_SIZE - 1].to_vec();
        strip_header(&mut short, &salt, &nonce).unwrap_err();

        // shorter than the offsets the header comparison itself indexes at
        let mut tiny = header[..70].to_vec();
        strip_header(&mut tiny, &salt, &nonce).unwrap_err();

        // an empty block
        let mut empty: Vec<u8> = vec![];
        strip_header(&mut empty, &salt, &nonce).unwrap_err();
    }

#[quickcheck]
fn decrypt_authentic(
    corruption_mask: (u8, Vec<u8>),
    corruption_pos: u16,
    file: ScrombleFile,
) {
    let mut enc_file = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        Box::new(&mut enc_file),
    )
    .unwrap();

    let corruption_pos = (corruption_pos as usize) % enc_file.len();
    for (i, x) in core::iter::once(corruption_mask.0 | 1)
        .chain((corruption_mask.1).into_iter())
        .enumerate()
    {
        let ix = corruption_pos + i;
        if ix >= enc_file.len() {
            break;
        }
        enc_file[corruption_pos + i] ^= x;
    }

    let mut dec_file = vec![];
    descromble(
        Passphrase(file.pw.into()),
        Box::new(std::io::Cursor::new(&enc_file)),
        Box::new(&mut dec_file),
    )
    .unwrap_err();
}

#[quickcheck]
fn decrypt_wrong_pw(wrong_pw: String, file: ScrombleFile) {
    let wrong_pw = if wrong_pw == file.pw {
        format!("{wrong_pw}_")
    } else {
        wrong_pw
    };

    let mut enc_file = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        Box::new(&mut enc_file),
    )
    .unwrap();

    let mut dec_file = vec![];
    descromble(
        Passphrase(wrong_pw.into()),
        Box::new(std::io::Cursor::new(&enc_file)),
        Box::new(&mut dec_file),
    )
    .unwrap_err();
}

// TODO: come up with better statistical tests
#[quickcheck]
fn encrypt_uncorrelated(file: ScrombleFile) {
    let mut enc_file1 = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        Box::new(&mut enc_file1),
    )
    .unwrap();
    let mut enc_file2 = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        Box::new(&mut enc_file2),
    )
    .unwrap();

    assert!(enc_file1.len() < u32::MAX as usize);

    let mut hist1 = [0usize; 256];
    let mut hist1_samples = 0usize;
    let mut hist2 = [0usize; 256];
    let mut hist2_samples = 0usize;
    let mut hist_diff = [0usize; 256];
    let mut hist_diff_samples = 0usize;

    for i in 0..max(enc_file1.len(), enc_file2.len()) {
        if i < enc_file1.len() {
            if i < enc_file2.len() {
                hist_diff_samples += 1;
                hist_diff
                    [enc_file1[i].wrapping_sub(enc_file2[i]) as usize] +=
                    1;
            }

            hist1_samples += 1;
            hist1[enc_file1[i] as usize] += 1;
        }

        if i < enc_file2.len() {
            hist2_samples += 1;
            hist2[enc_file2[i] as usize] += 1;
        }
    }

    let hists = vec![
        (hist1_samples, hist1),
        (hist2_samples, hist2),
        (hist_diff_samples, hist_diff),
    ];

    for (i, (n, hist)) in hists.into_iter().enumerate() {
        assert!(n > 0);
        let mut ent = 0f64;
        for c in hist {
            let p = (c as f64) / (n as f64);
            let lg_p = p.log2();
            if lg_p.is_finite() {
                ent += -(p * lg_p / 8f64);
            }
        }

        assert!(ent > 0.85, "{}: ent = {}", i, ent);
    }
}
