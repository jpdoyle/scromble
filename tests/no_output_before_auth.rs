//! Nothing may reach the output sink before authentication succeeds.
//!
//! DESIGN.md states it as a design principle ("No data inconsistent with
//! the MAC will be output to stdout"), and README.md documents the promise
//! ("should fail, leaving mydata3.txt empty").
//!
//! A decryptor that streams plaintext out and only compares the MAC
//! afterwards still exits nonzero, so a test that merely asserts an error
//! cannot see the difference. These cases pin the ORDER instead: on any
//! file that must be rejected, the output sink stays empty. Well past the
//! HMAC prefix table's buffers, so the multi-block path is exercised, too.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const PASSWORD: &str = "correct horse battery staple";

const PLAINTEXT_LEN: usize = 256 * 1024;

fn scratch_dir(tag: &str) -> PathBuf {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "scromble-auth-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn plaintext() -> Vec<u8> {
    (0..PLAINTEXT_LEN).map(|i| (i % 251) as u8).collect()
}

/// Run the shipped CLI with the passphrase on stdin, as README.md shows.
fn run(
    subcmd: &str,
    infile: &Path,
    outfile: &Path,
    password: &str,
) -> bool {
    // encrypt takes its outfile positionally; decrypt takes it as an
    // --outfile flag, because a files list in front of an optional
    // positional is ambiguous in argv.
    let mut args = vec![std::ffi::OsStr::new(subcmd), infile.as_os_str()];
    if subcmd == "decrypt" {
        args.push(std::ffi::OsStr::new("--outfile"));
    }
    args.push(outfile.as_os_str());
    let mut child = Command::new(env!("CARGO_BIN_EXE_scromble"))
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(format!("{}\n", password).as_bytes())
        .unwrap();
    child.wait_with_output().unwrap().status.success()
}

fn encrypt_fixture(dir: &Path) -> Vec<u8> {
    let pt = dir.join("pt.bin");
    let ct = dir.join("ct.bin");
    fs::write(&pt, plaintext()).unwrap();
    assert!(run("encrypt", &pt, &ct, PASSWORD), "encrypt failed");
    fs::read(&ct).unwrap()
}

fn assert_rejected_and_empty(
    dir: &Path,
    ciphertext: &[u8],
    password: &str,
    case: &str,
) {
    let ct = dir.join("bad.bin");
    let out = dir.join("out.bin");
    fs::write(&ct, ciphertext).unwrap();

    let accepted = run("decrypt", &ct, &out, password);
    assert!(
        !accepted,
        "{}: decrypt accepted a file it must reject",
        case
    );

    let released = fs::metadata(&out).map(|m| m.len()).unwrap_or(0);
    assert_eq!(
        released, 0,
        "{}: {} bytes of unauthenticated plaintext reached the output sink",
        case, released
    );
    // The destination is opened for writing only after the whole input is
    // verified, so a rejected decryptor must not have opened it at all.
    assert!(
        !out.exists(),
        "{}: the output file was opened before the failure",
        case
    );
}

#[test]
fn roundtrip_still_works() {
    let dir = scratch_dir("roundtrip");
    let ciphertext = encrypt_fixture(&dir);
    assert!(ciphertext.len() >= PLAINTEXT_LEN);

    let ct = dir.join("good.bin");
    let out = dir.join("out.bin");
    fs::write(&ct, &ciphertext).unwrap();
    assert!(
        run("decrypt", &ct, &out, PASSWORD),
        "decrypt rejected its own output"
    );
    assert_eq!(fs::read(&out).unwrap(), plaintext());

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn corrupt_data_block_releases_nothing() {
    let dir = scratch_dir("data");
    let mut ciphertext = encrypt_fixture(&dir);
    // A body byte, far enough in that a streaming decryptor would already
    // have flushed everything before it.
    let pos = ciphertext.len() / 2;
    ciphertext[pos] ^= 0xff;
    assert_rejected_and_empty(
        &dir,
        &ciphertext,
        PASSWORD,
        "corrupt data block",
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn corrupt_mac_block_releases_nothing() {
    let dir = scratch_dir("mac");
    let mut ciphertext = encrypt_fixture(&dir);
    // The trailing MAC block: every plaintext byte precedes the only thing
    // that proves the file is authentic.
    let pos = ciphertext.len() - 1;
    ciphertext[pos] ^= 0xff;
    assert_rejected_and_empty(
        &dir,
        &ciphertext,
        PASSWORD,
        "corrupt MAC block",
    );

    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn wrong_password_releases_nothing() {
    let dir = scratch_dir("pw");
    let ciphertext = encrypt_fixture(&dir);
    assert_rejected_and_empty(
        &dir,
        &ciphertext,
        "not the password",
        "wrong password",
    );

    fs::remove_dir_all(&dir).unwrap();
}

/// A destination written before the decryptor was invoked holds content the
/// failed operation was never asked to replace. The opener must not open
/// it, so its content survives exactly.
#[test]
fn failed_decrypt_leaves_a_preexisting_outfile_untouched() {
    let dir = scratch_dir("pw-existing");
    let ciphertext = encrypt_fixture(&dir);
    let out = dir.join("out.bin");
    let old_contents = b"content the operation must not touch\n";
    fs::write(&out, old_contents).unwrap();
    fs::write(dir.join("bad.bin"), &ciphertext).unwrap();
    assert!(!run(
        "decrypt",
        &dir.join("bad.bin"),
        &out,
        "not the password"
    ));
    assert_eq!(
        fs::read(&out).unwrap(),
        old_contents,
        "a failed decrypt truncated the preexisting outfile"
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn truncated_file_releases_nothing() {
    let dir = scratch_dir("trunc");
    let mut ciphertext = encrypt_fixture(&dir);
    // Drop the MAC block entirely: there is no tag left to authenticate
    // against, so no byte of the body may be released.
    ciphertext.truncate(ciphertext.len() - 64);
    assert_rejected_and_empty(
        &dir,
        &ciphertext,
        PASSWORD,
        "truncated file",
    );

    fs::remove_dir_all(&dir).unwrap();
}
