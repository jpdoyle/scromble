#![deny(warnings)]
use crate::chacha::CipherState;
use crate::errors::ScrombleError;
use generic_array::{ArrayLength, GenericArray};
use secrecy::{ExposeSecret, SecretBox, SecretString};
use typenum::{
    consts::{U32, U64},
    IsLessOrEqual, LeEq, NonZero,
};
use zeroize::Zeroize;

/// The length of each Argon2 root-key half, in bytes.
pub(crate) const ROOT_KEY_LEN: usize = 64;

pub(crate) fn argon2i_config() -> argon2::Params {
    argon2::Params::new(1 << 14, 1, 2, Some(ROOT_KEY_LEN)).unwrap()
}

pub(crate) fn argon2id_config() -> argon2::Params {
    argon2::Params::new(1 << 13, 2, 2, Some(ROOT_KEY_LEN)).unwrap()
}

pub(crate) fn key2b<N>(
    k: &[u8; 64],
    data: &[&[u8]],
) -> GenericArray<u8, N>
where
    N: ArrayLength<u8> + IsLessOrEqual<U64>,
    LeEq<N, U64>: NonZero,
{
    let mut hasher = blake2b_simd::Params::new()
        .hash_length(N::to_usize())
        .key(k)
        .personal("sCrOmB2EnCrYpToR".as_bytes())
        .to_state();
    for d in data {
        hasher.update(&d[..]);
    }
    <&GenericArray<u8, N>>::from(hasher.finalize().as_bytes()).clone()
}

/// An root-key sized buffer that is zeroized on drop. TODO: figure out if
/// Rust actually can guarantee anything at all about this pattern.
struct KeyChunk([u8; ROOT_KEY_LEN]);
impl Drop for KeyChunk {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::ops::Deref for KeyChunk {
    type Target = [u8; ROOT_KEY_LEN];
    fn deref(&self) -> &[u8; ROOT_KEY_LEN] {
        &self.0
    }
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
    pub(crate) fn new(
        pass: Passphrase,
        salt: &Salt,
    ) -> Result<Self, ScrombleError> {
        // NOTE: I have no idea how to determine if this
        // local-to-a-function use of secrets is safe. Without clear
        // guarantees from LLVM, the compiler or the OS can write these out
        // to a random spot in memory and never clear it.

        let hash_with_tag = |a2: argon2::Argon2, tag: &'static str|
         -> Result<KeyChunk, ScrombleError> {
            let mut ret = KeyChunk([0u8; ROOT_KEY_LEN]);
            a2.hash_password_into(
                pass.0.expose_secret().as_bytes(),
                &key2b::<U64>(&salt.0, &[tag.as_bytes().as_ref()]),
                &mut ret.0,
            )
            .map_err(ScrombleError::KeyDerivation)?;
            Ok(ret)
        };

        let rk_i = {
            let a2i = argon2::Argon2::new(
                argon2::Algorithm::Argon2i,
                argon2::Version::V0x13,
                argon2i_config(),
            );
            hash_with_tag(a2i, "argon2i")?
        };

        let rk_id = {
            let a2id = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2id_config(),
            );
            hash_with_tag(a2id, "argon2id")?
        };

        let mut rk =
            key2b::<U64>(&[0u8; 64], &["root".as_bytes(), &rk_i.0, &rk_id.0]);
        let ret = Self(SecretBox::<RootKeyInner>::init_with_mut(|r| {
            r.0.copy_from_slice(rk.as_slice());
        }));

        // best-effort scrub of the local copy of the root key. Can't use
        // KeyChunk bc it's a GenericArray
        rk.as_mut_slice().zeroize();

        Ok(ret)
    }

    /// The root key itself, for the known-answer tests that pin it.
    #[cfg(test)]
    pub(crate) fn root_key(&self) -> &[u8; 64] {
        &self.0.expose_secret().0
    }

    pub(crate) fn create_states(
        self,
        nonce: Nonce,
    ) -> (Box<CipherState>, HmacState) {
        let mut hmac_key =
            key2b::<U64>(&self.0.expose_secret().0, &["hmac".as_bytes()]);
        let hmac = Box::new(
            blake2b_simd::Params::new()
                .hash_length(64)
                .key(&hmac_key)
                .personal("sCrOmB2AuThEnTiC".as_bytes())
                .to_state(),
        );
        hmac_key.as_mut_slice().zeroize();

        let mut cipher_key = key2b::<U32>(
            &self.0.expose_secret().0,
            &["encrypt".as_bytes()],
        );
        let cipher = Box::new(CipherState::new(
            &<[u8; ROOT_KEY_LEN / 2]>::from(cipher_key),
            &nonce.0,
        ));
        cipher_key.as_mut_slice().zeroize();

        (cipher, hmac)
    }
}
