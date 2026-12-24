# zero-sketch.md (investigation only -- nothing implemented)

What it would take to do BEST-EFFORT zeroization of all the key
material scromble handles. The premise is right, and the interesting
finding is that for several key materials the longest-lived copy is
inside a dependency that never clears it, not in scromble's own code
at all.

Everything below is verified against dependency source in the local
cargo registry and against scromble at HEAD 3d1c3fb, except where a
line is explicitly marked unverified or an assumption.

## What this layer protects, and what it does not

DESIGN.md commits to a formal security definition for the cryptosystem
itself; memory hygiene is not part of it. The goal here is the ordinary
hygiene layer. An honest "zeroized" claim is: every owned buffer that
holds key material is wiped before or at its last borrow, and copies
inside dependencies are bounded by the scope they live in. It is NOT a
claim that the key material exists nowhere else. It cannot protect
against swaps, core dumps, cold-boot remanence, ptrace, or the page
cache, and landing all of this work does not change DESIGN.md's
security definition even slightly.

## Key material inventory

### A. Public material (zeroing would be pointless)

| Material | Where it lives |
|---|---|
| Salt [u8; 64], the SB | written to the file in the clear (src/encrypt.rs, write_data(&salt.0)); read back in the clear on decrypt (src/decrypt.rs strip_header) |
| Nonce [u8; 24] + 40 extra bytes, the NB | written to the file in the clear (src/encrypt.rs) |
| Ciphertext, pad, encrypted length, MAC | all written to the file; every buffer holding them held ciphertext first |

Keying material that the salt and nonce feed into is what gets zeroed.
Note one subtlety: everything the PRNG PRODUCED for the file is public
(salt, nonce, pad bytes), but the PRNG's own core state is not (see
C.2) -- it is key material.

### B. Secret material, already zeroized on drop

1. Passphrase. rpassword 5.0.1 reads the password into its own
   ZeroOnDrop String (zero_on_drop.rs: ptr::write_volatile wipe plus
   SeqCst fence and compiler_fence on Drop) and returns it by value with
   into_inner() (mem::replace -- the String's heap buffer pointer
   moves; no content copy). scromble wraps it in Passphrase(SecretString),
   and secrecy-0.10.3's SecretBox zeroes on Drop and is ZeroizeOnDrop
   (secrecy-0.10.3 lib.rs:62-74). Two copies are NOT zeroized, and are
   NOT fixable from scromble's side:
   - std's stdin buffer: rpassword reads with
     `stdin.read_line(&mut password)` (rpassword lib.rs:64-113), a
     buffered Stdin reader whose internal 8 KiB buffer is a
     process-global singleton and is never zeroed. The passphrase (and
     whatever else was piped into stdin) sits there until exit.
     Fixable only by re-reading with an unbuffered raw fd read.
   - the tty line-discipline buffer while the password is typed
     (kernel side; not touchable in userspace at all).
   Both are this file's only passphrase gap; scromble's own handling
   already zeroizes.

2. RootKey. SecretBox<RootKeyInner> (src/keys.rs:119), zeroized on
   drop by SecretBox's Drop impl. scromble scrubs its working copies:
   the rk buffer it copied from (src/keys.rs:180), the KeyHalf
   argon2i/argon2id buffers on Drop (src/keys.rs:100), and the hmac_key
   and cipher_key subkeys after use (src/keys.rs:203 and 214).
   scromble's own code is already honest here; the gap is in the
   hasher that the root key keyed (see C.1).

3. CipherState key and nonce. SecretBox<ChaChaKey>/<ChaChaNonce>
   (src/chacha.rs:201-202) with DefaultIsZeroes on the inner types
   (src/chacha.rs:8-23), so Drop wipes them. The ChaCha internals
   under C.3 are the gap.

### C. Secret material NOT zeroized today (the actual work)

1. blake2b_simd keyed hashers -- the longest-lived copies in the whole
   program. Verified against blake2b_simd-1.0.3 lib.rs:
   - `Params::key(k)` copies the key into `Params.key_block`
     ([u8; 128], lib.rs:148-149 and 251-255).
   - `Params::to_state()` copies that key_block into `State.buf`
     (lib.rs:417-419), where it lives for the ENTIRE lifetime of the
     State.
   - `State` derives Clone and has NO Drop and NO Zeroize: the keyed
     key bytes stay in `.buf` after finalize() and long after the hash
     computed with them.
   Concrete copies at HEAD 3d1c3fb:
   - keys.rs:128's TODO ("figure out how to zeroize these and pin them
     in place") already names the boxed `HmacState`: the hmac_key is
     scrubbed (keys.rs:203), but `create_states` has already copied it
     into the boxed State's buf (keys.rs:139-144), and that Box lives
     for the whole run and dies unzeroized. For decrypt, the same
     HmacState is MOVED into the HmacTable (src/decrypt.rs:229 ->
     src/hmac_table.rs), so it lives for the whole decrypt run too,
     and dies unzeroized either way.
   - every key2b() call (three in RootKey::new, two in create_states):
     the local Params with its key_block dies unzeroized at the end of
     the key2b statement, and the hasher State it produced dies
     unzeroized at the end of each function. The derived keys those
     hashes produced are scrubbed afterwards, but the keying COPY of
     the root key in key_block is not.
   Note: key2b() key_material copies are bounded by function scope, so
   they sit in memory only through the call -- they are still key
   material, but the ones under item (2) are the worst.

2. The PRNG. `ChaCha20Rng::from_entropy()` (src/encrypt.rs:57):
   rand_chacha-0.3.1 has NO zeroize dependency (verified: its deps are
   ppv-lite86, rand_core, serde), and the ChaCha core state it keeps is
   private to the crate. The core state IS key material: knowing it
   regenerates the entire keystream (and therefore the whole decrypted
   output, given SB and NB) -- i.e., everything a ChaCha20Rng's core
   state can produce includes the plaintext. scromble cannot zeroize
   the private core at all (no API surface reaches it).
   Simplest fix: generate the salt, nonce, and pad from a scromble-
   owned keystream source instead, so nothing outside scromble's
   ownership holds a state that can regenerate anything. Either:
   - seed scromble's own vendored CipherState (scromble owns
     CipherState: SecretBox<ChaChaKey>, zeroized on drop) with a raw
     `getrandom` seed and derive the salt/nonce/pad from a
     try_apply_keystream over a private buffer, or
   - wrap the CSPRNG in a newtype that exposes only what scromble
     needs AND zeroizes its inner state on drop -- but the inner state
     is private to rand_chacha, so this only works with a vendored
     fork, not a wrapper.

3. scromble's vendored ChaCha internals (src/chacha.rs). These are the
   register-copy reality in miniature:
   - `chacha20_apply_blocks`: the `states` array
     (constants || key || nonce || block index, i.e. exactly the key
     material that produces the keystream) is local to each call and is
     dropped unzeroized. Ownable and zeroizable: zero it at the
     call's end.
   - `hchacha`: the intermediate ChaChaState, and the HChaCha output
     (which IS the ChaCha key itself). Zeroizable at the call's end.
   - `run_rounds_inner_batch_transpose` / `run_rounds_batch`: the
     transposed x00..x15 bindings are Copy values in registers and on
     the stack. They are not zeroizable from scromble's side: no owned
     buffer holds them through their whole life, and an end-of-call
     zeroize of the outer `states` array covers only the array, not
     the register and stack copies the optimizer made of its bytes.
   The `pt` copies are plaintext, not key material; the `states` array
   IS key material (it contains the key, and the compiler is free to
   reuse its bytes).

4. argon2 work memory. Verified against argon2-0.4.1:
   - scromble's Cargo.toml does NOT enable argon2's `zeroize` feature
     (default features are alloc, password-hash, rand; block.rs:178-181
     gates `impl Zeroize for Block` behind the feature).
   - `hash_password_into` allocates
     `vec![Block::default(); block_count()]` (lib.rs:177) = 16 MiB for
     argon2i and 8 MiB for argon2id with the pinned cost parameters.
     The blocks hold password-derived material throughout
     fill_memory_blocks and are dropped UNZEROIZED at every drop --
     success and error.
   - `initial_hash.zeroize()` is itself gated behind
     `#[cfg(feature = "zeroize")]` (instance.rs new():
     `#[cfg(feature = "zeroize")] initial_hash.zeroize()`), so WITHOUT
     the feature the BLAKE2b initial hash -- which embeds pwd||salt,
     i.e. password-derived key material -- is ALSO dropped unzeroized.
   The fix is ONE feature flag: turn argon2's `zeroize` feature on in
   Cargo.toml and BOTH the work memory and the initial hash zeroize on
   drop (both faces), or alternatively switch to
   `hash_password_into_with_memory` with a scromble-owned Block array
   that scromble zeroes itself.
   Verified against blake2-0.10.6 (argon2's blake2, resolved at 0.10.6
   with default-features = false): it has NO zeroize at all -- no
   zeroize dependency, no Zeroize usage, no Drop -- so the digest's
   internal state in the initial-hash path dies unzeroized and is not
   clearable from scromble (`Output<Blake2b512>` zeroize, with the
   feature on, clears the main copy; the crate's own state does not).
   Bounded by the initial-hash computation's scope, so per-call.

5. Public material already handled: the `Salt`/`Nonce`/`NonceBlock` (A)
   and the `pt` copies in the encrypt buffer (public once keystreamed)
   need no zeroing; they exist written out.

### D. What can't be fixed (and why "best-effort" is the honest answer)

- Registers and optimizer copies: everything with Copy semantics lives
  in registers at some point, and LLVM is free to keep a key in any
  register across a scope, spill it to the stack, or reuse a spill
  slot. zeroize's volatile store makes the STORE not optimized away;
  it cannot make the register never hold the value.
- The OS: the page cache holds the plaintext (written to the outfile in
  the clear) and the ciphertext (the input file); the tty line
  discipline holds the password as it is typed; the outfile holds the
  plaintext at rest on disk. None of it is touchable from userspace.

## What to do per item, cheapest first

1. argon2 `zeroize` feature ON: one Cargo.toml line; wipes the 16+8 MiB
   work-memory pools AND clears the BLAKE2b initial hash at every drop
   (success AND error).
2. blake2b_simd keyed State and Params wrappers: a newtype wrapper
   implementing Drop that zeroes the private `buf`/`key_block` after
   the hash is done -- this is the work the TODO at keys.rs:128
   names. The `buf` is private, so the wrapper has to be a newtype or
   a vendored fork, not something reachable through the State's own
   public API: the same pattern as scromble's vendored chacha, which
   scromble owns through SecretBox already.
3. A scromble-owned CSPRNG for salt/nonce/pad: replaces
   `ChaCha20Rng::from_entropy`, so the generator's core state is either
   zeroizable on drop or not needed at all (the vendored CipherState
   approach generates the salt/nonce/pad from a keystream scromble
   owns, and the raw `getrandom` seed is the only secret, zeroized on
   drop).
4. scromble's vendored chacha: zeroize the owned arrays at their
   last-use boundaries (`states`, the block arrays, hchacha's
   intermediate state), so the key material decays at least at scromble's
   own boundary.
5. No work: the Salt/Nonce/NonceBlock (public), the encrypt buffer
   (holds ciphertext), and the already-zeroized KeyHalf/RootKey/
   Passphrase/CipherState drop paths.
6. Unfixable from scromble: the std stdin buffer (a re-implementation
   of the read path or a newer rpassword is the only option) and the
   tty line discipline.

## Open questions

- Does the compiler ever keep a key in registers across a scope
  boundary? Assumption: yes, it can -- unregisterable without
  guarantees from LLVM. zeroize's write_volatile makes the STORE not
  optimized away; it cannot make the register never hold the value.
- Does the std::io::stdin() 8 KiB buffer hold piped password bytes for
  the whole process? Verified for the buffered reader's pattern
  (rpassword 5.0.1 reads through it and its buffer is a process-global
  singleton); assumed the same for the piped path -- rpassword's piped
  read is the same read_line.
- Should the vendored chacha's `pt` copies (plaintext, not key
  material) be zeroed too? Assumption: no -- but it is a one-line
  change per call site if wanted. Out of scope for "key material".
- Should `finalize()`'s result (the MAC/derived hash) be zeroized
  after it is written out? It is written to the plaintext/ciphertext
  file in the clear; assumption: no.
