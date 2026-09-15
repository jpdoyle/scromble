use crate::errors::ScrombleError;
use core::cmp::min;
use secrecy::{ExposeSecret, SecretBox};

use std::convert::TryInto;

use zeroize::DefaultIsZeroes;

#[derive(Default, Clone, Copy)]
struct ChaChaKey(pub [u32; 8]);
impl DefaultIsZeroes for ChaChaKey {}

#[derive(Default, Clone, Copy)]
struct ChaChaState(pub [u32; 16]);
impl DefaultIsZeroes for ChaChaState {}

#[derive(Default, Clone, Copy)]
struct ChaChaNonce(pub [u32; 2]);
impl DefaultIsZeroes for ChaChaNonce {}

#[derive(Default, Clone, Copy)]
struct HChaChaNonce(pub [u32; 4]);
impl zeroize::DefaultIsZeroes for HChaChaNonce {}

/// State initialization constant ("expand 32-byte k")

const CONSTANTS: [u32; 4] =
    [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// The ChaCha20 quarter round function
#[allow(dead_code)]
#[inline(always)]
/// The ChaCha20 quarter round function
#[inline(always)]
fn quarter_rounds3<const WIDTH: usize, const HEIGHT: usize>(
    mut a: [[u32; WIDTH]; HEIGHT],
    mut b: [[u32; WIDTH]; HEIGHT],
    mut c: [[u32; WIDTH]; HEIGHT],
    mut d: [[u32; WIDTH]; HEIGHT],
) -> [[[u32; WIDTH]; HEIGHT]; 4] {
    for i in 0..WIDTH {
        for j in 0..HEIGHT {
            a[j][i] = a[j][i].wrapping_add(b[j][i]);
            d[j][i] ^= a[j][i];
            d[j][i] = d[j][i].rotate_left(16);

            c[j][i] = c[j][i].wrapping_add(d[j][i]);
            b[j][i] ^= c[j][i];
            b[j][i] = b[j][i].rotate_left(12);

            a[j][i] = a[j][i].wrapping_add(b[j][i]);
            d[j][i] ^= a[j][i];
            d[j][i] = d[j][i].rotate_left(8);

            c[j][i] = c[j][i].wrapping_add(d[j][i]);
            b[j][i] ^= c[j][i];
            b[j][i] = b[j][i].rotate_left(7);
        }
    }
    [a, b, c, d]
}

#[inline(always)]
fn run_rounds_inner_batch_transpose<
    const DOUBLE_ROUNDS: usize,
    const BATCH_SIZE: usize,
>(
    mut res: [ChaChaState; BATCH_SIZE],
) -> [ChaChaState; BATCH_SIZE] {
    let mut s = [[0u32; BATCH_SIZE]; 16];
    for i in 0..BATCH_SIZE {
        for j in 0..16 {
            s[j][i] = res[i].0[j];
        }
    }

    let [mut x00, mut x01, mut x02, mut x03, mut x04, mut x05, mut x06, mut x07, mut x08, mut x09, mut x10, mut x11, mut x12, mut x13, mut x14, mut x15] =
        s;
    for _ in 0..DOUBLE_ROUNDS {
        // column rounds
        [
            [x00, x01, x02, x03],
            [x04, x05, x06, x07],
            [x08, x09, x10, x11],
            [x12, x13, x14, x15],
        ] = quarter_rounds3::<BATCH_SIZE, 4>(
            [x00, x01, x02, x03],
            [x04, x05, x06, x07],
            [x08, x09, x10, x11],
            [x12, x13, x14, x15],
        );
        // diagonal rounds
        [
            [x00, x01, x02, x03],
            [x05, x06, x07, x04],
            [x10, x11, x08, x09],
            [x15, x12, x13, x14],
        ] = quarter_rounds3::<BATCH_SIZE, 4>(
            [x00, x01, x02, x03],
            [x05, x06, x07, x04],
            [x10, x11, x08, x09],
            [x15, x12, x13, x14],
        );
    }
    s = [
        x00, x01, x02, x03, x04, x05, x06, x07, x08, x09, x10, x11, x12,
        x13, x14, x15,
    ];

    for i in 0..BATCH_SIZE {
        for j in 0..16 {
            res[i].0[j] = s[j][i];
        }
    }
    res
}

#[inline(always)]
fn run_rounds_batch<
    const DOUBLE_ROUNDS: usize,
    const BATCH_SIZE: usize,
>(
    state: [ChaChaState; BATCH_SIZE],
) -> [ChaChaState; BATCH_SIZE] {
    let mut res = run_rounds_inner_batch_transpose::<
        DOUBLE_ROUNDS,
        BATCH_SIZE,
    >(state.clone());

    for (i, s) in IntoIterator::into_iter(state).enumerate() {
        for (s1, s0) in
            res[i].0.iter_mut().zip(IntoIterator::into_iter(s.0))
        {
            *s1 = s1.wrapping_add(s0);
        }
    }
    res
}

/// The HChaCha function: adapts the ChaCha core function in the same
/// manner that HSalsa adapts the Salsa function.
///
/// HChaCha takes 384 bits of input:
///
/// - Key: `u32` x 8
/// - Nonce: `u32` x 4
///
/// It produces 256-bits of output suitable for use as a ChaCha key
///
/// For more information on HSalsa on which HChaCha is based, see:
///
/// <http://cr.yp.to/snuffle/xsalsa-20110204.pdf>
fn hchacha(key: ChaChaKey, nonce: HChaChaNonce) -> ChaChaKey {
    let mut state = ChaChaState::default();
    state.0[..4].copy_from_slice(&CONSTANTS);

    state.0[4..12].copy_from_slice(&key.0[..]);
    state.0[12..16].copy_from_slice(&nonce.0[..]);

    [state] = run_rounds_inner_batch_transpose::<10, 1>([state]);

    let mut output = ChaChaKey::default();

    output.0[0..4].copy_from_slice(&state.0[..4]);
    output.0[4..8].copy_from_slice(&state.0[12..16]);

    output
}

#[inline(always)]
fn chacha20_apply_blocks<const N_BLOCKS: usize>(
    key: &ChaChaKey,
    nonce: &ChaChaNonce,
    block_ixs: [u64; N_BLOCKS],
    pt: &mut [[u8; 64]; N_BLOCKS],
) {
    let mut states = [ChaChaState::default(); N_BLOCKS];

    for i in 0..N_BLOCKS {
        states[i].0[..4].copy_from_slice(&CONSTANTS);

        states[i].0[4..12].copy_from_slice(&key.0[..]);

        states[i].0[12] = (block_ixs[i] & 0xffff_ffff) as u32;
        states[i].0[13] = ((block_ixs[i] >> 32) & 0xffff_ffff) as u32;
        states[i].0[14] = nonce.0[0];
        states[i].0[15] = nonce.0[1];
    }

    states = run_rounds_batch::<10, N_BLOCKS>(states);

    for i in 0..N_BLOCKS {
        for j in 0..states[i].0.len() {
            let w = states[i].0[j];
            let mask = w.to_le_bytes();
            for k in 0..mask.len() {
                pt[i][4 * j + k] ^= mask[k];
            }
        }
    }
}

pub struct CipherState {
    key: SecretBox<ChaChaKey>,
    nonce: SecretBox<ChaChaNonce>,
    block_ix: u64,
    offset: u8,
}

impl CipherState {
    pub fn new(key_bytes: &[u8; 32], nonce_bytes: &[u8; 24]) -> Self {
        let nonce = SecretBox::<ChaChaNonce>::init_with_mut(|n| {
            n.0[0] = u32::from_le_bytes(
                nonce_bytes[16..20].try_into().unwrap(),
            );
            n.0[1] = u32::from_le_bytes(
                nonce_bytes[20..24].try_into().unwrap(),
            );
        });
        let key = SecretBox::<ChaChaKey>::init_with_mut(|k| {
            for (k, val) in k.0.iter_mut().zip(
                key_bytes
                    .chunks_exact(4)
                    .map(|b| b.try_into().unwrap())
                    .map(u32::from_le_bytes),
            ) {
                *k = val;
            }

            let nonce: HChaChaNonce = HChaChaNonce([
                u32::from_le_bytes(nonce_bytes[0..4].try_into().unwrap()),
                u32::from_le_bytes(nonce_bytes[4..8].try_into().unwrap()),
                u32::from_le_bytes(nonce_bytes[8..12].try_into().unwrap()),
                u32::from_le_bytes(
                    nonce_bytes[12..16].try_into().unwrap(),
                ),
            ]);

            *k = hchacha(*k, nonce);
        });

        Self {
            key,
            nonce,
            block_ix: 0,
            offset: 0,
        }
    }

    pub fn try_seek<U: Into<u128>>(
        &mut self,
        pos: U,
    ) -> Result<(), ScrombleError> {
        let pos: u128 = pos.into();
        let offset = (pos & 0x3F) as u8;
        let block_ix: u64 =
            (pos >> 6).try_into().map_err(|_| ScrombleError::Overflow)?;
        self.block_ix = block_ix;
        self.offset = offset;
        Ok(())
    }

    #[allow(unused)]
    pub fn try_current_pos<U: std::convert::TryFrom<u128>>(
        &self,
    ) -> Result<U, ScrombleError> {
        U::try_from((self.block_ix as u128) * 64 + (self.offset as u128))
            .map_err(|_| ScrombleError::Overflow)
    }

    pub fn try_apply_keystream(
        &mut self,
        mut buffer: &mut [u8],
    ) -> Result<(), ScrombleError> {
        let final_pos: u128 = ((self.block_ix as u128) * 64
            + (self.offset as u128))
            .saturating_add(buffer.len() as u128);
        if final_pos > (1u128 << (64 + 6)) {
            return Err(ScrombleError::Overflow);
        }

        if buffer.len() == 0 {
            return Ok(());
        }

        let mut offset = self.offset;
        let mut block_ix = self.block_ix;

        let key = self.key.expose_secret();
        let nonce = self.nonce.expose_secret();

        if offset > 0 {
            let num_bytes = min(buffer.len(), 64 - (offset as usize));
            let mut block = [[0u8; 64]; 1];
            let off = offset as usize;
            block[0][off..off + num_bytes]
                .copy_from_slice(&buffer[..num_bytes]);

            chacha20_apply_blocks::<1>(key, nonce, [block_ix], &mut block);

            buffer[..num_bytes]
                .copy_from_slice(&block[0][off..off + num_bytes]);

            offset += num_bytes as u8;
            buffer = &mut buffer[num_bytes..];
        }

        if offset == 64 {
            match block_ix.checked_add(1) {
                Some(new_ix) => {
                    offset = 0;
                    block_ix = new_ix;
                }
                None => {
                    assert!(buffer.len() == 0);
                }
            }
        }

        const N_CHUNKS: usize = 4;
        while buffer.len() >= N_CHUNKS * 64 {
            let mut ixs = [0u64; N_CHUNKS];
            for i in 0..N_CHUNKS {
                ixs[i] = block_ix
                    .checked_add(i as u64)
                    .ok_or(ScrombleError::Overflow)?;
            }

            let mut block = [[0u8; 64]; N_CHUNKS];
            for i in 0..N_CHUNKS {
                block[i][..]
                    .copy_from_slice(&buffer[i * 64..64 * (i + 1)]);
            }

            chacha20_apply_blocks::<N_CHUNKS>(key, nonce, ixs, &mut block);

            for i in 0..N_CHUNKS {
                buffer[i * 64..64 * (i + 1)]
                    .copy_from_slice(&block[i][..]);
            }

            match block_ix.checked_add(N_CHUNKS as u64) {
                Some(ix) => {
                    block_ix = ix;
                }
                None => {
                    block_ix = u64::MAX;
                    offset = 64;
                }
            }

            buffer = &mut buffer[N_CHUNKS * 64..];
        }

        while buffer.len() >= 64 {
            let mut block = [[0u8; 64]; 1];
            block[0][..].copy_from_slice(&buffer[..64]);

            chacha20_apply_blocks::<1>(key, nonce, [block_ix], &mut block);

            buffer[..64].copy_from_slice(&block[0][..]);

            match block_ix.checked_add(1) {
                Some(ix) => {
                    block_ix = ix;
                }
                None => {
                    block_ix = u64::MAX;
                    offset = 64;
                }
            }

            buffer = &mut buffer[64..];
        }

        if buffer.len() > 0 {
            assert!(buffer.len() <= 63);
            assert_eq!(offset, 0);

            let mut block = [[0u8; 64]; 1];
            block[0][..buffer.len()].copy_from_slice(&buffer[..]);

            chacha20_apply_blocks::<1>(key, nonce, [block_ix], &mut block);

            let buflen = buffer.len();
            buffer[..].copy_from_slice(&block[0][..buflen]);

            offset = buffer.len() as u8;
        }

        self.block_ix = block_ix;
        self.offset = offset;

        return Ok(());
    }
}

#[cfg(test)]
mod chacha20_tests {
    use super::*;

    #[test]
    fn chacha_known_answer() {
        let mut state = CipherState {
            key: SecretBox::new(Box::new(ChaChaKey::default())),
            nonce: SecretBox::new(Box::new(ChaChaNonce::default())),
            block_ix: 0,
            offset: 0,
        };

        let mut expected_answer = [
            0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d,
            0x6a, 0xe5, 0x53, 0x86, 0xbd, 0x28, 0xbd, 0xd2, 0x19, 0xb8,
            0xa0, 0x8d, 0xed, 0x1a, 0xa8, 0x36, 0xef, 0xcc, 0x8b, 0x77,
            0x0d, 0xc7, 0xda, 0x41, 0x59, 0x7c, 0x51, 0x57, 0x48, 0x8d,
            0x77, 0x24, 0xe0, 0x3f, 0xb8, 0xd8, 0x4a, 0x37, 0x6a, 0x43,
            0xb8, 0xf4, 0x15, 0x18, 0xa1, 0x1c, 0xc3, 0x87, 0xb6, 0x69,
            0xb2, 0xee, 0x65, 0x86,
        ];

        state.try_apply_keystream(&mut expected_answer[..]).unwrap();
        let mut i = 0;
        for x in expected_answer {
            assert_eq!(x, 0, "{}", i);
            i += 1;
        }
    }

    #[test]
    fn xchacha_known_answer() {
        let key = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
            0x8a, 0x8b, 0x8c, 0x8d, 0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93,
            0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d,
            0x9e, 0x9f,
        ];
        let nonce = [
            0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
            0x4a, 0x4b, 0x4c, 0x4d, 0x4e, 0x4f, 0x50, 0x51, 0x52, 0x53,
            0x54, 0x55, 0x56, 0x58,
        ];
        let mut state = CipherState::new(&key, &nonce);

        let mut expected_answers = [
            vec![
                0x29, 0x62, 0x4b, 0x4b, 0x1b, 0x14, 0x0a, 0xce, 0x53,
                0x74, 0x0e, 0x40, 0x5b, 0x21, 0x68,
            ],
            vec![0x54, 0x0f],
        ];

        state.try_seek(64u64).unwrap();
        let mut i = 0;
        for expected_answer in expected_answers.iter_mut() {
            state.try_apply_keystream(&mut expected_answer[..]).unwrap();
            for x in expected_answer {
                assert_eq!(*x, 0, "{}", i);
                i += 1;
            }
        }
    }

    mod overflow {
        use super::*;

        const OFFSET_256GB: u64 = 256u64 << 30;
        const OFFSET_256PB: u64 = 256u64 << 50;
        const OFFSET_1ZB: u128 = (64u128) << 64;

        #[test]
        fn xchacha_256gb() {
            let mut cipher =
                CipherState::new(&Default::default(), &Default::default());
            cipher
                .try_seek(OFFSET_256GB - 1)
                .expect("Couldn't seek to nearly 256GB");
            let mut data = [0u8; 1];
            cipher
                .try_apply_keystream(&mut data)
                .expect("Couldn't encrypt the last byte of 256GB");
            assert_eq!(
                cipher.try_current_pos::<u64>().unwrap(),
                OFFSET_256GB
            );
            let mut data = [0u8; 1];
            cipher
                .try_apply_keystream(&mut data)
                .expect("Couldn't encrypt past the last byte of 256GB");
        }

        #[test]
        fn xchacha_upper_limit() {
            let mut cipher =
                CipherState::new(&Default::default(), &Default::default());
            cipher
                .try_seek(OFFSET_1ZB - 1)
                .expect("Couldn't seek to nearly 1 zebibyte");
            let mut data = [0u8; 1];
            cipher
                .try_apply_keystream(&mut data)
                .expect("Couldn't encrypt the last byte of 1 zebibyte");
            let mut data = [0u8; 1];
            cipher
                .try_apply_keystream(&mut data)
                .expect_err("Could encrypt past 1 zebibyte");
        }

        #[test]
        fn xchacha_has_a_big_counter() {
            let mut cipher =
                CipherState::new(&Default::default(), &Default::default());
            cipher.try_seek(OFFSET_256PB).expect("Could seek to 256PB");
            let mut data = [0u8; 1];
            cipher
                .try_apply_keystream(&mut data)
                .expect("Couldn't encrypt the next byte after 256PB");
        }
    }
}

#[cfg(test)]
mod hchacha20_tests {
    use super::*;

    //
    // Test vectors from:
    // https://tools.ietf.org/id/draft-arciszewski-xchacha-03.html#rfc.section.2.2.1
    //

    const KEY: [u8; 32] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
        0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15,
        0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
    ];

    const INPUT: [u8; 16] = [
        0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x00, 0x4a, 0x00, 0x00, 0x00,
        0x00, 0x31, 0x41, 0x59, 0x27,
    ];

    const OUTPUT: [u8; 32] = [
        0x82, 0x41, 0x3b, 0x42, 0x27, 0xb2, 0x7b, 0xfe, 0xd3, 0xe, 0x42,
        0x50, 0x8a, 0x87, 0x7d, 0x73, 0xa0, 0xf9, 0xe4, 0xd5, 0x8a, 0x74,
        0xa8, 0x53, 0xc1, 0x2e, 0xc4, 0x13, 0x26, 0xd3, 0xec, 0xdc,
    ];

    #[test]
    fn test_vector() {
        let key: [u32; 8] = KEY
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let nonce: [u32; 4] = INPUT
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let output: [u32; 8] = OUTPUT
            .chunks_exact(4)
            .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let actual = hchacha(ChaChaKey(key), HChaChaNonce(nonce));
        assert_eq!(actual.0, output);
    }
}
