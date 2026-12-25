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
///
/// This is the ONE place the size is written: both Argon2 configurations
/// below and the buffer `RootKey::new` hashes into are sized from it. Three
/// independent `64` literals in three functions used to do that job, and
/// `hash_password_into` rejects the pair the moment they disagree -- with the
/// unwrap at the call site, that turnt every encrypt and decrypt into a
/// process abort.
pub(crate) const ROOT_KEY_LEN: usize = 64;

/// The BLAKE2b personalization strings DESIGN.md fixes normatively ("BLAKE2b
/// usage"). Hoisted out of the inline call sites so one spelling feeds every
/// fringe of the key schedule.
pub(crate) const AUTH_PERSONALIZATION: &[u8] =
    "sCrOmB2AuThEnTiC".as_bytes();
pub(crate) const KDF_PERSONALIZATION: &[u8] =
    "sCrOmB2EnCrYpToR".as_bytes();

/// The closed set of `key2b` domain-separation tags (DESIGN.md, "Root key
/// derivation" and "Subkeys").
///
/// `key2b` digests `tag||chunks` with no separator and no length prefix, so
/// distinct (tag, chunks) inputs must encode to distinct byte strings: an
/// injective ENCODING, not an injective digest (a fixed-output-length
/// hash maps an input space far larger than its output, so no digest can
/// be injective on unbounded inputs). The encoding is unique here because
/// the tag comes from this closed set and every chunk passed via
/// `key2b`'s `data: &[&[u8; ROOT_KEY_LEN]]` parameter is exactly 64
/// bytes; BLAKE2b collision resistance carries the rest. As
/// `&[&[u8]]`, one added variable-length chunk used to make
/// `["argon2i","d"]` and `["argon2id"]` encode the same byte string and
/// so derive the same subkey.
#[derive(Clone, Copy)]
pub(crate) enum Key2bTag {
    Argon2i,
    Argon2id,
    Root,
    Hmac,
    Encrypt,
}

impl Key2bTag {
    fn as_bytes(self) -> &'static [u8] {
        match self {
            Key2bTag::Argon2i => "argon2i".as_bytes(),
            Key2bTag::Argon2id => "argon2id".as_bytes(),
            Key2bTag::Root => "root".as_bytes(),
            Key2bTag::Hmac => "hmac".as_bytes(),
            Key2bTag::Encrypt => "encrypt".as_bytes(),
        }
    }
}

pub(crate) fn argon2i_config() -> argon2::Params {
    // these cost parameters are DESIGN.md's ("Argon2 usage": M = 1<<14,
    // T = 1, P = 2, 64-byte output) and are pinned by the known-answer tests;
    // the unwrap is infallible for validated parameters.
    argon2::Params::new(1 << 14, 1, 2, Some(ROOT_KEY_LEN)).unwrap()
}

pub(crate) fn argon2id_config() -> argon2::Params {
    argon2::Params::new(1 << 13, 2, 2, Some(ROOT_KEY_LEN)).unwrap()
}

pub(crate) fn key2b<N>(
    k: &[u8; 64],
    tag: Key2bTag,
    data: &[&[u8; ROOT_KEY_LEN]],
) -> GenericArray<u8, N>
where
    N: ArrayLength<u8> + IsLessOrEqual<U64>,
    LeEq<N, U64>: NonZero,
{
    let mut hasher = blake2b_simd::Params::new()
        .hash_length(N::to_usize())
        .key(k)
        .personal(KDF_PERSONALIZATION)
        .to_state();
    hasher.update(tag.as_bytes());
    for d in data {
        hasher.update(&d[..]);
    }
    <&GenericArray<u8, N>>::from(hasher.finalize().as_bytes()).clone()
}

/// An Argon2 root-key half that scrubs itself on drop.
struct KeyHalf([u8; ROOT_KEY_LEN]);
impl Drop for KeyHalf {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::ops::Deref for KeyHalf {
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

        let hash_with_tag = |a2: argon2::Argon2,
                             tag: Key2bTag|
         -> Result<KeyHalf, ScrombleError> {
            let mut ret = KeyHalf([0u8; ROOT_KEY_LEN]);
            a2.hash_password_into(
                pass.0.expose_secret().as_bytes(),
                &key2b::<U64>(&salt.0, tag, &[]),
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
            hash_with_tag(a2i, Key2bTag::Argon2i)?
        };

        let rk_id = {
            let a2id = argon2::Argon2::new(
                argon2::Algorithm::Argon2id,
                argon2::Version::V0x13,
                argon2id_config(),
            );
            hash_with_tag(a2id, Key2bTag::Argon2id)?
        };

        let rk =
            key2b::<U64>(&[0u8; 64], Key2bTag::Root, &[&rk_i, &rk_id]);
        let ret = Self(SecretBox::<RootKeyInner>::init_with_mut(|r| {
            r.0.copy_from_slice(rk.as_slice());
        }));
        // the root key itself has been copied under `Secret`; scrub the copy.
        let mut rk = rk;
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
            key2b::<U64>(&self.0.expose_secret().0, Key2bTag::Hmac, &[]);
        let hmac = Box::new(
            blake2b_simd::Params::new()
                .hash_length(64)
                .key(&hmac_key)
                .personal(AUTH_PERSONALIZATION)
                .to_state(),
        );
        hmac_key.as_mut_slice().zeroize();

        let mut cipher_key = key2b::<U32>(
            &self.0.expose_secret().0,
            Key2bTag::Encrypt,
            &[],
        );
        let cipher = Box::new(CipherState::new(
            &<[u8; ROOT_KEY_LEN / 2]>::from(cipher_key),
            &nonce.0,
        ));
        cipher_key.as_mut_slice().zeroize();

        (cipher, hmac)
    }
}
