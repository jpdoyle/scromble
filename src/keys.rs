use crate::chacha::CipherState;
use generic_array::{ArrayLength, GenericArray};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use typenum::{
    consts::{U32, U64},
    IsLessOrEqual, LeEq, NonZero,
};
pub(crate) fn argon2i_config() -> argon2::Params {
    argon2::Params::new(1 << 14, 1, 2, Some(64)).unwrap()
}

pub(crate) fn argon2id_config() -> argon2::Params {
    argon2::Params::new(1 << 13, 2, 2, Some(64)).unwrap()
}

pub(crate) fn key2b<N>(k: &[u8; 64], data: &[&[u8]]) -> GenericArray<u8, N>
where
    N: ArrayLength<u8> + IsLessOrEqual<U64>,
    LeEq<N, U64>: NonZero,
{
    // let mut hasher = Blake2bMac::<N>::new_with_salt_and_personal(
    //     k,
    //     &[],
    //     "sCrOmB2EnCrYpToR".as_bytes(),
    // )

    let mut hasher = blake2b_simd::Params::new()
        .hash_length(N::to_usize())
        .key(k)
        .personal("sCrOmB2EnCrYpToR".as_bytes())
        .to_state();
    for d in data {
        hasher.update(d);
    }
    <&GenericArray<u8, N>>::from(hasher.finalize().as_bytes()).clone()
}

#[derive(Clone, Copy)]
struct RootKeyInner([u8; 64]);
impl Default for RootKeyInner {
    fn default() -> Self {
        Self([0u8; 64])
    }
}
impl zeroize::DefaultIsZeroes for RootKeyInner {}
pub(crate) struct RootKey(SecretBox<RootKeyInner>);

pub(crate) struct Passphrase(pub(crate) SecretString);
#[derive(Clone)]
pub(crate) struct Nonce(pub(crate) [u8; 24]);
#[derive(Clone)]
pub(crate) struct NonceBlock(pub(crate) Nonce, pub(crate) [u8; 40]);
pub(crate) struct Salt(pub(crate) [u8; 64]);

// TODO: figure out how to zeroize these and pin them in place.
//       It isn't obvious that we can even pin all these.
pub(crate) type HmacState = Box<blake2b_simd::State>;

impl RootKey {
    pub(crate) fn new(pass: Passphrase, salt: &Salt) -> Self {
        // NOTE: I have no idea how to determine if this
        // local-to-a-function use of secrets is safe. Without clear
        // guarantees from LLVM, the compiler or the OS can write these out
        // to a random spot in memory and never clear it.

        let hash_with_tag = |a2: argon2::Argon2, tag: &'static str| {
            let mut ret = [0u8; 64];
            a2.hash_password_into(
                pass.0.expose_secret().as_bytes(),
                &key2b::<U64>(&salt.0, &[tag.as_bytes().as_ref()]),
                &mut ret,
            )
            .unwrap();
            ret
        };

        let rk_i = {
            let a2i = argon2::Argon2::new(
                argon2::Algorithm::Argon2i,
                argon2::Version::V0x13,
                argon2i_config(),
            );
            hash_with_tag(a2i, "argon2i")
        };

        let rk_id = {
            let a2id = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2id_config(),
            );
            hash_with_tag(a2id, "argon2id")
        };

        Self(SecretBox::<RootKeyInner>::init_with_mut(|rk| {
            rk.0.copy_from_slice(
                key2b::<U64>(
                    &[0u8; 64],
                    &["root".as_bytes(), &rk_i, &rk_id],
                )
                .as_slice(),
            )
        }))
    }

    pub(crate) fn create_states(
        self,
        nonce: Nonce,
    ) -> (Box<CipherState>, HmacState) {
        let hmac_key =
            key2b::<U64>(&self.0.expose_secret().0, &["hmac".as_bytes()]);
        let hmac = Box::new(
            blake2b_simd::Params::new()
                .hash_length(64)
                .key(&hmac_key)
                .personal("sCrOmB2AuThEnTiC".as_bytes())
                .to_state(),
        );
        let cipher_key = key2b::<U32>(
            &self.0.expose_secret().0,
            &["encrypt".as_bytes()],
        );

        // let cipher = Box::new(<chacha20::XChaCha20 as cipher::KeyIvInit>::new(

        let cipher = Box::new(CipherState::new(
            &<[u8; 32]>::from(cipher_key),
            &nonce.0,
        ));
        (cipher, hmac)
    }
}
