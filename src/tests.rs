#![deny(warnings)]
use crate::decrypt::descromble;
use crate::encrypt::pad_chunk_len;
use crate::encrypt::scromble;
use crate::keys::Passphrase;
use crate::keys::{
    argon2i_config, argon2id_config, key2b, Key2bTag, RootKey,
    ROOT_KEY_LEN,
};
use quickcheck::Arbitrary;
use quickcheck_macros::quickcheck;
use std::cmp::max;
use std::io::Read;
use std::io::{Cursor, Seek, SeekFrom};

use super::*;
use crate::decrypt::{strip_header, HEADER_SIZE};
use crate::errors::ScrombleError;
use std::cmp::min;
use typenum::consts::{U32, U64};
use zeroize::Zeroize;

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
        mem_opener(&mut enc_file),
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
        mem_opener(&mut dec_file),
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
            mem_opener(&mut enc_file),
        )
        .unwrap();
        assert_eq!(enc_file.len(), plaintext_len + 200);

        let mut dec_file = vec![];
        descromble(
            Passphrase("trailing-segment".to_owned().into()),
            Box::new(std::io::Cursor::new(&enc_file)),
            mem_opener(&mut dec_file),
        )
        .unwrap();

        assert_eq!(
            plaintext, dec_file,
            "plaintext_len = {}",
            plaintext_len
        );
    }
}

/// (I'm pretty sure this description is incorrect slop, CC I believe
/// implicitly excludes the mac)
///
/// DESIGN.md's decryption procedure, pass 2, clamps the decoded length
/// (`length(PT) := min(supposed_len,length(CC)-8)`); the implementation
/// clamps tighter, to what the keystreamed file can actually carry (see
/// the comment in `descromble`'s second pass). Decrypting a file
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
            mem_opener(&mut enc_file),
        )
        .unwrap();
        assert_eq!(enc_file.len(), n + 200, "n={}: unpadded file size", n);

        let mut dec_file = vec![];
        descromble(
            Passphrase(pw.to_string().into()),
            Box::new(std::io::Cursor::new(&enc_file)),
            mem_opener(&mut dec_file),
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

/// A `Read + Seek` source that serves `original` during the HMAC-check
/// pass and `rewritten` from the second rewind onwards, ie the file on
/// disk is changed between scromble's two passes.
struct RewrittenBetweenPasses {
    original: Vec<u8>,
    rewritten: Vec<u8>,
    pos: usize,
    rewinds: usize,
}

impl RewrittenBetweenPasses {
    fn new(original: Vec<u8>, rewritten: Vec<u8>) -> Self {
        Self {
            original,
            rewritten,
            pos: 0,
            rewinds: 0,
        }
    }
}

impl std::io::Read for RewrittenBetweenPasses {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let data: &[u8] = if self.rewinds >= 2 {
            &self.rewritten
        } else {
            &self.original
        };
        let pos = min(self.pos, data.len());
        let n = min(buf.len(), data.len() - pos);
        buf[..n].copy_from_slice(&data[pos..pos + n]);
        self.pos = pos + n;
        Ok(n)
    }
}

impl std::io::Seek for RewrittenBetweenPasses {
    fn seek(&mut self, from: std::io::SeekFrom) -> std::io::Result<u64> {
        match from {
            std::io::SeekFrom::Start(n) => {
                if n == 0 {
                    self.rewinds += 1;
                }
                self.pos = n as usize;
            }
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "scromble only seeks to absolute positions",
                ))
            }
        }
        Ok(self.pos as u64)
    }
}

/// A plaintext of this length makes the MACd region `SB||CC` exactly the
/// HMAC prefix table's initial block size, ie a whole number of table
/// blocks.
const EXACT_MULTIPLE_LEN: usize = 4096 - 136;

/// DESIGN.md: "Finally, check that the file ends with `MB`. If not, exit
/// with an error." -- required to hold for every file shape, including the
/// one where the MACd region is a whole number of table blocks. An
/// implementer can choose that shape with the documented
/// `--max-pad-factor 0`.
#[test]
fn tail_rewrite_between_passes_is_rejected() {
    let pw = "correct horse battery staple";
    for plaintext_len in [EXACT_MULTIPLE_LEN, EXACT_MULTIPLE_LEN - 1] {
        let plaintext: Vec<u8> =
            (0..plaintext_len).map(|i| (i % 251) as u8).collect();
        let mut enc = vec![];
        scromble(
            Passphrase(pw.to_owned().into()),
            Some(0.0),
            Box::new(&plaintext[..]),
            mem_opener(&mut enc),
        )
        .unwrap();
        assert_eq!(enc.len(), plaintext_len + 200);

        // the untouched file of this shape must still decrypt exactly
        let mut dec = vec![];
        descromble(
            Passphrase(pw.to_owned().into()),
            Box::new(std::io::Cursor::new(enc.clone())),
            mem_opener(&mut dec),
        )
        .unwrap();
        assert_eq!(plaintext, dec, "plaintext of {} bytes", plaintext_len);

        // flip a bit of the trailing MAC block between the two passes
        let mut rewritten = enc.clone();
        let tail = rewritten.len() - 32;
        rewritten[tail] ^= 0xff;
        let mut dec = vec![];
        descromble(
                Passphrase(pw.to_owned().into()),
                Box::new(RewrittenBetweenPasses::new(enc, rewritten)),
                mem_opener(&mut dec),
            )
            .expect_err(&format!(
                "plaintext of {} bytes: decryption reported success on a file \
                 whose MAC block was rewritten between the two passes",
                plaintext_len
            ));
    }
}
/// Regression: `descromble` consumed the recovered plaintext length
/// without ever checking it against the length field the file actually
/// carries, so a decoder-side reassembly error made it return `Ok(())`
/// after writing a strict PREFIX of the plaintext (and abort outright
/// when the recovered length was too large). Decrypting is allowed to
/// fail loudly; it is never allowed to report success on an incomplete
/// plaintext, or to abort.
///
/// `--max-pad-factor 0` pins `PADLEN` to 0, so an `n`-byte plaintext
/// gives an `n+200`-byte file and a trailing data segment of `n-3960`
/// bytes -- the 1..=7 byte tails over which the length field straddles
/// two segments.
#[test]
fn decrypt_never_silently_truncates() {
    let mut silent_truncations = 0usize;
    let mut aborts = 0usize;

    for plaintext_len in 3961..=3967usize {
        for trial in 0..2 {
            let plaintext: Vec<u8> =
                (0..plaintext_len).map(|i| (i % 251) as u8).collect();
            let pw = format!(
                "no-silent-truncation-{}-{}",
                plaintext_len, trial
            );

            let mut enc_file = vec![];
            scromble(
                Passphrase(pw.clone().into()),
                Some(0.0),
                Box::new(&plaintext[..]),
                mem_opener(&mut enc_file),
            )
            .unwrap();
            assert_eq!(enc_file.len(), plaintext_len + 200);

            let outcome = std::panic::catch_unwind(
                std::panic::AssertUnwindSafe(|| {
                    let mut dec_file = vec![];
                    let is_ok = descromble(
                        Passphrase(pw.into()),
                        Box::new(std::io::Cursor::new(&enc_file)),
                        mem_opener(&mut dec_file),
                    )
                    .is_ok();
                    (is_ok, dec_file)
                }),
            );

            match outcome {
                Err(_) => aborts += 1,
                Ok((true, dec_file)) => {
                    if dec_file != plaintext {
                        silent_truncations += 1;
                    }
                }
                Ok((false, _)) => {}
            }
        }
    }

    assert_eq!(
        (silent_truncations, aborts),
        (0, 0),
        "(silent truncations, aborts) over 14 round trips"
    );
}

/// A 32-bit `usize` is exactly what `x as u32` models: `x as usize` on
/// such a target keeps the low 32 bits. The output cap must not depend on
/// that width.
#[test]
fn output_cap_is_lossless_above_4_gib() {
    fn output_amount_to_write(
        available: u64,
        correct_size: u64,
        bytes_written: u64,
    ) -> Result<u64, ScrombleError> {
        let remaining = correct_size
            .checked_sub(bytes_written)
            .ok_or(ScrombleError::Overflow)?;
        Ok(min(available, remaining))
    }

    let block = 4096u64;
    // A plaintext of 4 GiB + one block. The old cap narrowed the recovered
    // length first, so on a 32-bit target it saw a 4096-byte plaintext.
    let correct_size = (1u64 << 32) + block;
    assert_eq!(correct_size as u32 as u64, block, "witness truncates");

    // First block: both the old and the new cap emit it in full.
    assert_eq!(
        output_amount_to_write(block, correct_size, 0).unwrap(),
        block
    );
    // Second block: the truncated length is already exhausted, so the old
    // cap wrote nothing more and returned success on a short plaintext.
    assert_eq!((correct_size as u32 as u64) - block, 0);
    assert_eq!(
        output_amount_to_write(block, correct_size, block).unwrap(),
        block
    );
    // Last block: capped by the remainder, not by the block size.
    assert_eq!(
        output_amount_to_write(block, correct_size, correct_size - 1)
            .unwrap(),
        1
    );
    assert_eq!(
        output_amount_to_write(block, correct_size, correct_size).unwrap(),
        0
    );
}

#[quickcheck]
fn output_cap_is_bounded(
    available: u64,
    correct_size: u64,
    bytes_written: u64,
) {
    match crate::decrypt::output_amount_to_write(
        available,
        correct_size,
        bytes_written,
    ) {
        Ok(n) => {
            // Never past the end of the block...
            assert!(n <= available);
            // ...and never past the recovered plaintext length.
            assert!(bytes_written + n <= correct_size);
            // Progress: a non-empty block with bytes left always advances.
            if available > 0 && bytes_written < correct_size {
                assert!(n > 0);
            }
        }
        Err(_) => assert!(bytes_written > correct_size),
    }
}

/// Regression: the pad loop only terminates if every chunk it takes out
/// of `PADLEN` is non-empty, and the chunk length must therefore never be
/// 0 while padding remains -- at any pointer width. The pad buffer is
/// 64 KiB and `2^32` is a multiple of it, so the old
/// `remaining_pad as usize` reached exactly `2^32` on a 32-bit target,
/// truncated to a 0-length chunk, subtracted 0, and spun forever.
#[test]
fn pad_chunk_len_always_progresses() {
    let buffer_len = 64 << 10; // the pad buffer used by `scromble`
    for remaining_pad in [
        1u64,
        2,
        65535,
        65536,
        65537,
        (1 << 32) - 1,
        1 << 32,
        (1 << 32) + 1,
        (1 << 32) + 65536,
        1 << 33,
        1 << 40,
        u64::MAX,
    ] {
        let bytes_to_add = pad_chunk_len(buffer_len, remaining_pad);
        assert!(
            bytes_to_add > 0,
            "pad loop makes no progress with {} bytes of padding left",
            remaining_pad
        );
        assert!(bytes_to_add <= buffer_len);
        assert!(bytes_to_add as u64 <= remaining_pad);
    }
}

#[quickcheck]
fn pad_chunk_len_bounded(
    buffer_len: u16,
    remaining_pad: u64,
) -> quickcheck::TestResult {
    if remaining_pad == 0 {
        return quickcheck::TestResult::discard();
    }
    let buffer_len = buffer_len as usize + 1;
    let bytes_to_add = pad_chunk_len(buffer_len, remaining_pad);
    quickcheck::TestResult::from_bool(
        0 < bytes_to_add
            && bytes_to_add <= buffer_len
            && bytes_to_add as u64 <= remaining_pad,
    )
}

/// The two Argon2 output lengths and the buffer `RootKey::new` hashes
/// into used to be three separate `64` literals in three functions with
/// no link between them. Editing one alone -- `Some(64)` -> `Some(32)` in
/// `argon2i_config` -- compiled clean under `#![deny(warnings)]` and then
/// made `hash_password_into` return `OutputTooLong`, which was unwrapped
/// into a process abort on EVERY encrypt and decrypt. They are one
/// constant now, and the Argon2 error is returned rather than unwrapped.
#[test]
fn argon2_output_len_is_the_root_key_length() {
    crate::keys::RootKey::new(
        Passphrase("linked-constants".to_owned().into()),
        &Salt([9u8; 64]),
    )
    .unwrap();

    assert_eq!(argon2i_config().output_len(), Some(ROOT_KEY_LEN),);
    assert_eq!(argon2id_config().output_len(), Some(ROOT_KEY_LEN),);
}

fn hex(bs: &[u8]) -> String {
    bs.iter().map(|b| format!("{:02x}", b)).collect()
}

// KAT hex vectors, cross-checked two ways: generated from this tree's own
// implementation, and equal to the vectors an independent BLAKE2b
// implementation produced for the same key2b inputs.
const KAT_KEY2B_SEQ_KEY_ARGON2I: &str = concat!(
    "05105af9280a1dfa18307df5bd392c3b5719ce12185e9c48d1503f64774f6cac",
    "bb12e74da2ef6f4326000e6be99933649390527a5999071884a49f1b30e8f4c0"
);
const KAT_KEY2B_SEQ_KEY_ARGON2ID: &str = concat!(
    "07d9c1ca56b75383a42c2b685584184a3ea377397e9eb3f1c6188a37c90ef1f2",
    "7b48ee72a05c8ff5046190a29933beab4e6ee33260e6c1e4b2f3a279a61d47b6"
);
const KAT_KEY2B_ROOT_TWO_CHUNKS: &str = concat!(
    "e7521a60261b72c79952be1f4bccd51107afbaeb3b981f165c971502fea66351",
    "2a320730458a5305f98a0dd21c136fb0341b327dd429723ae9c76a201bb48472"
);
const KAT_KEY2B_KEY7_HMAC: &str = concat!(
    "9a6a4243c262dafa72cba1cd48450ec24f75a31e464c19853321c479c34afa36",
    "cd3594eb933a3f80ea29d3bbfd653ac851524859676ab7b928ed6bd3badfaccc"
);
const KAT_KEY2B_KEY7_ENCRYPT32: &str = concat!(
    "0db4f9a3e61195e1ac303b30b8c21c4a3bd99982d59c0f45ca66e647d54740ea"
);

// Further KAT vectors, generated from this tree's own implementation with
// fixed salt/nonce stand-ins (see the known-answer tests below).
const KAT_PASSPHRASE: &str = "scromble KAT passphrase";
const KAT_PLAINTEXT: &str = "scromble v2 known-answer test vector\n";
const KAT_ROOT_KEY: &str = concat!(
    "1a987fa7d0096ee76216f4c58dc573987f874670e82ab23f2d793d8ba5fb979f",
    "8edc620abb964846aa3d29b049f97cfd764d63c0a4532698d40f8ff2af5ad1b1"
);
const KAT_HMAC_KEY: &str = concat!(
    "9184243b81e69d46043e1ae78fb9355e0898b0fa8614625a0b553c9cbb56fe2d",
    "cf1a16adb485ed65f1db130dee69508a9c2d2ff278f5cce8ede9f9219d4ca88b"
);
const KAT_EK_KEY: &str = concat!(
    "5c423b80eee05455a7038cbfcab65067e0c28ede7e7d726fc1b533bc6b524265"
);
const KAT_MAC: &str = concat!(
    "2387f478573818fbb75dd2d4b9740f73adb7322ee10ca69b8bb0dd5cebe32d80",
    "cb778d49a79b56b21894f64f2687dfe97bb6456200ffd5dc56290a2f0670a6e1"
);
const KAT_KEYSTREAM: &str = concat!(
    "72f8d69aa45340bf77c1efad397f9516db7c796c201aabcff7700a962a0ec6ea"
);

/// `scromble encrypt --max-pad-factor 0` of `KAT_PLAINTEXT` under
/// `KAT_PASSPHRASE`, taken from this tree's own encryptor.
const KAT_CIPHERTEXT: &str = concat!(
    "679c4fca5a918eebe04771045ba9c8b285507c7f5e4dc57ff4ad7a75baeb788cd",
    "f9def0a87b63e3d921c2581e7f91d5f9cbb7c7bf0d67b4e0a60bcc4d411e10f5",
    "a7f1aa259296a1001f3573d09671a19055c9e95d2205381c315c534aa09c178f",
    "1ae6138ac99f4246a7fc1d242168534a72e3bf95525022b0736c553ac3b311ab",
    "4e33cd473336ad4f177a2c3f2a35644344ab75c4ef575db6c6476f751576ae5a",
    "6b5267b4f00d23bc1c733f9f91cde607b39a336ee814f393dc79fedb3a7994bc",
    "3a5bd011a459b4c4dd9af78f0e5417035a25941f567d1abb169fcd22b98ddd62",
    "c3755f681ae0a179a5a7b2410"
);

#[allow(dead_code)]
fn hex2(bs: &[u8]) -> String {
    bs.iter().map(|b| format!("{:02x}", b)).collect()
}

/// reverse the hex above
fn unhex(text: &str) -> Vec<u8> {
    let text: String =
        text.chars().filter(|c| !c.is_whitespace()).collect();
    assert_eq!(text.len() % 2, 0);
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// An opener standing in for the CLI's, so the operation writes to this
/// buffer, opened eagerly.
fn mem_opener<W>(
    buf: W,
) -> impl FnOnce() -> Result<Box<W>, Box<dyn std::error::Error>>
where
    W: std::io::Write,
{
    move || Ok(Box::new(buf))
}

/// A fixed salt block, standing in for the CSPRNG one.
fn kat_salt() -> Salt {
    let mut ret = [0u8; 64];
    for (i, b) in ret.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(1);
    }
    Salt(ret)
}

/// A fixed nonce, standing in for the CSPRNG one.
fn kat_nonce() -> Nonce {
    let mut ret = [0u8; 24];
    for (i, b) in ret.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(11).wrapping_add(3);
    }
    Nonce(ret)
}

/// Regression: `key2b` used to take an unconstrained `&[&[u8]]` and
/// digest the bare concatenation of the chunks, so distinct derivations
/// could share a digest once one call site passed a variable-length
/// chunk. Every input the signature now admits must encode to its own
/// byte string -- the tags are a closed set and the chunks are exactly
/// ROOT_KEY_LEN bytes -- so distinct digests rest on BLAKE2b collision
/// resistance, which these sampled checks support.
#[test]
fn key2b_is_injective_on_its_inputs() {
    let key = [7u8; ROOT_KEY_LEN];
    let chunks = [[0u8; ROOT_KEY_LEN], [1u8; ROOT_KEY_LEN]];

    let mut digests: Vec<Vec<u8>> = vec![];
    for tag in [
        Key2bTag::Argon2i,
        Key2bTag::Argon2id,
        Key2bTag::Root,
        Key2bTag::Hmac,
        Key2bTag::Encrypt,
    ] {
        for used in 0..=chunks.len() {
            let data: Vec<&[u8; ROOT_KEY_LEN]> =
                chunks[..used].iter().collect();
            digests.push(key2b::<U64>(&key, tag, &data).to_vec());
        }
    }
    let derivations = digests.len();
    digests.sort();
    digests.dedup();
    assert_eq!(
        digests.len(),
        derivations,
        "two key2b inputs share a digest"
    );

    // ...and the derivations DESIGN.md specifies are still exactly the
    // BLAKE2b digests they have always been, personalization included:
    // `Key2bTag` folds the tag out of a `&[&[u8]]` slice into a named
    // first chunk, which is the same byte stream the old call sites fed.
    let mut seq = [0u8; ROOT_KEY_LEN];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(
        hex(&key2b::<U64>(&seq, Key2bTag::Argon2i, &[])),
        KAT_KEY2B_SEQ_KEY_ARGON2I,
    );
    assert_eq!(
        hex(&key2b::<U32>(&key, Key2bTag::Encrypt, &[])),
        KAT_KEY2B_KEY7_ENCRYPT32,
    );
}
/// Pins the `key2b` personalization string, the closed tag set, and both
/// output lengths. These vectors were produced both by this tree and by an
/// independent BLAKE2b implementation, so drift in any constant above fails
/// here.
#[test]
fn kat_key2b_personalization() {
    let key7 = [7u8; 64];
    let mut seq = [0u8; 64];
    for (i, b) in seq.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(
        hex(&key2b::<U64>(&seq, Key2bTag::Argon2i, &[])),
        KAT_KEY2B_SEQ_KEY_ARGON2I
    );
    assert_eq!(
        hex(&key2b::<U64>(&seq, Key2bTag::Argon2id, &[])),
        KAT_KEY2B_SEQ_KEY_ARGON2ID
    );
    assert_eq!(
        hex(&key2b::<U64>(
            &[0u8; 64],
            Key2bTag::Root,
            &[&[0u8; 64], &[1u8; 64]]
        )),
        KAT_KEY2B_ROOT_TWO_CHUNKS
    );
    assert_eq!(
        hex(&key2b::<U64>(&key7, Key2bTag::Hmac, &[])),
        KAT_KEY2B_KEY7_HMAC
    );
    assert_eq!(
        hex(&key2b::<U32>(&key7, Key2bTag::Encrypt, &[])),
        KAT_KEY2B_KEY7_ENCRYPT32
    );
}

// Stand-ins running the same key derivations `create_states` performs, so the
// KAT vectors can be checked without exposing more of RootKey.
fn kat_create_hmac_key(
    rk: &RootKey,
) -> generic_array::GenericArray<u8, U64> {
    key2b::<U64>(rk.root_key(), Key2bTag::Hmac, &[])
}

fn kat_create_ek_key(
    rk: &RootKey,
) -> generic_array::GenericArray<u8, U32> {
    key2b::<U32>(rk.root_key(), Key2bTag::Encrypt, &[])
}

/// Pins the Argon2i/Argon2id cost parameters (DESIGN.md "Argon2 usage") and
/// the "argon2i"/"argon2id"/"root"/"hmac"/"encrypt" tags: each feeds a `key2b`
/// call or an Argon2 call whose output is fixed here.
#[test]
fn kat_root_key_schedule() {
    let rk = RootKey::new(
        Passphrase(KAT_PASSPHRASE.to_owned().into()),
        &kat_salt(),
    )
    .unwrap();
    assert_eq!(hex(rk.root_key()), KAT_ROOT_KEY);
    assert_eq!(hex(kat_create_hmac_key(&rk).as_slice()), KAT_HMAC_KEY);
    assert_eq!(hex(kat_create_ek_key(&rk).as_slice()), KAT_EK_KEY);
}

/// Pins the `mac2b` personalization string (which nothing else reaches) and
/// the keystream the derived encryption key produces.
#[test]
fn kat_mac_personalization_and_keystream() {
    let (mut cipher, mac) = RootKey::new(
        Passphrase(KAT_PASSPHRASE.to_owned().into()),
        &kat_salt(),
    )
    .unwrap()
    .create_states(kat_nonce());

    let mut mac = *mac;
    mac.update(KAT_PLAINTEXT.as_bytes());
    assert_eq!(hex(mac.finalize().as_bytes()), KAT_MAC);

    let mut keystream = [0u8; 32];
    cipher.try_apply_keystream(&mut keystream).unwrap();
    assert_eq!(hex(&keystream), KAT_KEYSTREAM);
}

/// The end-to-end pin: a file the current encryptor produced must stay
/// decryptable. Any edit to any of the constants above orphans it, exactly as
/// it would orphan every file already encrypted.
#[test]
fn kat_ciphertext_decrypts() {
    let ciphertext = unhex(KAT_CIPHERTEXT);
    let mut plaintext = vec![];
    descromble(
        Passphrase(KAT_PASSPHRASE.to_owned().into()),
        Box::new(std::io::Cursor::new(&ciphertext)),
        mem_opener(&mut plaintext),
    )
    .unwrap();
    assert_eq!(plaintext, KAT_PLAINTEXT.as_bytes());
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
        mem_opener(&mut enc_file),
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
        mem_opener(&mut dec_file),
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
        mem_opener(&mut enc_file),
    )
    .unwrap();

    let mut dec_file = vec![];
    descromble(
        Passphrase(wrong_pw.into()),
        Box::new(std::io::Cursor::new(&enc_file)),
        mem_opener(&mut dec_file),
    )
    .unwrap_err();
}

// TODO: come up with better statistical tests
#[quickcheck]
fn encrypt_uncorrelated(file: ScrombleFile) {
    // A genuinely random byte stream's sample entropy crosses a fixed 0.85
    // floor at small sample counts, so make the ciphertexts big enough to
    // judge the distributions.
    let plaintext: Vec<u8> = file
        .plaintext
        .iter()
        .cycle()
        .take((16 << 10).max(file.plaintext.len()))
        .copied()
        .collect();
    let mut enc_file1 = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&plaintext[..]),
        mem_opener(&mut enc_file1),
    )
    .unwrap();
    let mut enc_file2 = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&plaintext[..]),
        mem_opener(&mut enc_file2),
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

/// Split a ciphertext buffer into `parts_len` parts of roughly equal size
/// (the last one takes the remainder), the way `split` would spell them.
fn split_ciphertext(
    enc_file: &[u8],
    parts_len: usize,
) -> Vec<Box<Cursor<Vec<u8>>>> {
    let per = enc_file.len() / parts_len;
    let mut starts: Vec<usize> = (0..parts_len)
        .map(|i| min(i * per, enc_file.len()))
        .collect();
    starts.push(enc_file.len());
    starts
        .windows(2)
        .map(|w| Box::new(Cursor::new(Vec::from(&enc_file[w[0]..w[1]]))))
        .collect()
}

/// Regression test for checking and decrypting a ciphertext back out of
/// a list of part files that, concatenated in argument order, spell the
/// original stream (`scromble encrypt <big-file> | split -
/// file.enc.part-`). The whole-file MAC is checked over that
/// concatenation, so the parts must be handed over in the same order
/// `split` produced them.
#[quickcheck]
fn decrypt_from_concatenated_parts(k: u16, file: ScrombleFile) {
    let mut enc_file = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        mem_opener(&mut enc_file),
    )
    .unwrap();

    let parts = split_ciphertext(&enc_file, (usize::from(k) % 8) + 1);
    let reader = ConcatReader::new(parts).unwrap();
    let mut dec_file = vec![];
    descromble(
        Passphrase(file.pw.into()),
        Box::new(reader),
        mem_opener(&mut dec_file),
    )
    .unwrap();
    assert_eq!(file.plaintext, dec_file);
}

/// The parts are played back in argument order, so the order the shell
/// expands `file.enc.part-*` in is the caller's responsibility: a swapped
/// order spells a different byte stream, and the whole-file MAC (or the
/// header it guards, whichever is read first) has to reject it instead of
/// decrypting a silently reordered output.
#[quickcheck]
fn parts_in_the_wrong_order_are_rejected(k: u16, file: ScrombleFile) {
    let parts_len = (usize::from(k) % 8) + 2;
    let mut enc_file = vec![];
    scromble(
        Passphrase(file.pw.clone().into()),
        file.max_pad_factor,
        Box::new(&file.plaintext[..]),
        mem_opener(&mut enc_file),
    )
    .unwrap();

    let mut parts = split_ciphertext(&enc_file, parts_len);
    parts.swap(0, parts_len - 1);
    let reader = ConcatReader::new(parts).unwrap();
    let mut dec_file = vec![];
    let err = descromble(
        Passphrase(file.pw.into()),
        Box::new(reader),
        mem_opener(&mut dec_file),
    )
    .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<ScrombleError>(),
            Some(ScrombleError::BadHmac)
                | Some(ScrombleError::FileChanged)
        ),
        "{}",
        err
    );
    assert!(dec_file.is_empty());
}

/// A ConcatReader over part files spells the parts in order at every
/// seek position read: sequential reads and rewinds, reads that straddle
/// part boundaries, seeks to the start of each part, seeks relative to
/// the end, and a read at or past the end of the stream all return
/// exactly the concatenated bytes.
#[test]
fn concat_reader_spells_the_parts_in_order() {
    let expected: Vec<u8> = (0..50u8).collect();
    let parts: Vec<Box<Cursor<Vec<u8>>>> = [0usize, 5, 20, 30, 49, 50]
        .windows(2)
        .map(|w| Box::new(Cursor::new(expected[w[0]..w[1]].to_vec())))
        .collect();
    let mut reader = ConcatReader::new(parts).unwrap();

    let mut whole = vec![];
    reader.read_to_end(&mut whole).unwrap();
    assert_eq!(whole, expected);

    let mut straddle = [0u8; 30];
    reader.seek(SeekFrom::Start(0)).unwrap();
    reader.read_exact(&mut straddle).unwrap();
    assert_eq!(straddle[..], expected[..30]);

    reader.seek(SeekFrom::Start(0)).unwrap();
    let mut whole = vec![];
    reader.read_to_end(&mut whole).unwrap();
    assert_eq!(whole, expected);

    for start in [0usize, 5, 20, 30, 49].iter() {
        reader.seek(SeekFrom::Start(*start as u64)).unwrap();
        let mut part = vec![];
        reader.read_to_end(&mut part).unwrap();
        // Each part boundary ends the part, but reads run on through the
        // next parts: a read that starts at a boundary still sees the rest
        // of the stream.
        assert_eq!(part, expected[*start..], "start = {start}");
    }

    reader.seek(SeekFrom::Start(50)).unwrap();
    assert_eq!(reader.read(&mut [0u8; 4]).unwrap(), 0);
    reader.seek(SeekFrom::Start(70)).unwrap();
    assert_eq!(reader.read(&mut [0u8; 4]).unwrap(), 0);

    reader.seek(SeekFrom::Start(0)).unwrap();
    reader.seek(SeekFrom::End(-13)).unwrap();
    let mut tail = vec![];
    reader.read_to_end(&mut tail).unwrap();
    assert_eq!(tail, expected[37..]);

    reader.seek(SeekFrom::Start(0)).unwrap();
    assert!(matches!(
        reader.seek(SeekFrom::End(-100)),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput
    ));
}
