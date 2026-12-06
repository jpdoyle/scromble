//! Regression tests: an output path that resolves to the input file must be
//! refused, not silently created on top of the still-open input.
//!
//! `File::create` truncates, and the input handle was opened as a sibling
//! call argument evaluated before the writer, so `encrypt orig.txt out.enc`
//! with `out.enc` hardlinked to `orig.txt` destroyed the plaintext and then
//! fed the freshly written header back into the reader, growing the file
//! without bound.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

const PASSPHRASE: &[u8] = b"correct horse battery staple\n";
const PLAINTEXT: &[u8] = b"PLAINTEXT-SECRET-DATA-12345\n";

/// Kill the run once the watched file passes this size: the unpatched binary
/// grows it until the filesystem is full.
const RUNAWAY_LIMIT: u64 = 2 << 20;

fn workdir(tag: &str) -> PathBuf {
    let unique = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut dir = std::env::temp_dir();
    dir.push(format!(
        "scromble-{}-{}-{}",
        tag,
        std::process::id(),
        unique
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// Run the CLI, aborting it if `watch` starts growing without bound. Returns
/// the exit code, or `None` if the run had to be killed.
fn run(args: &[&Path], watch: &Path) -> Option<i32> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_scromble"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(PASSPHRASE).unwrap();

    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status.code().unwrap_or(-1));
        }
        let runaway = fs::metadata(watch).map(|m| m.len()).unwrap_or(0)
            > RUNAWAY_LIMIT;
        if runaway || Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn encrypt_refuses_an_outfile_hardlinked_to_its_input() {
    let dir = workdir("hardlink");
    let orig = dir.join("orig.txt");
    let out = dir.join("out.enc");
    fs::write(&orig, PLAINTEXT).unwrap();
    // Two textually distinct paths in their two documented roles, one inode.
    fs::hard_link(&orig, &out).unwrap();

    let rc = run(&[Path::new("encrypt"), &orig, &out], &orig);

    assert_ne!(
        rc,
        Some(0),
        "encrypt accepted an outfile that is its own input"
    );
    let survivor = fs::read(&orig).unwrap();
    assert!(
        survivor == PLAINTEXT,
        "the input plaintext was destroyed ({} bytes remain)",
        survivor.len()
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn encrypt_refuses_an_outfile_symlinked_to_its_input() {
    let dir = workdir("symlink");
    let orig = dir.join("orig.txt");
    let out = dir.join("out.enc");
    fs::write(&orig, PLAINTEXT).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&orig, &out).unwrap();
    #[cfg(not(unix))]
    fs::hard_link(&orig, &out).unwrap();

    let rc = run(&[Path::new("encrypt"), &orig, &out], &orig);

    assert_ne!(
        rc,
        Some(0),
        "encrypt accepted an outfile that is its own input"
    );
    let survivor = fs::read(&orig).unwrap();
    assert!(
        survivor == PLAINTEXT,
        "the input plaintext was destroyed ({} bytes remain)",
        survivor.len()
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn encrypt_refuses_an_outfile_spelled_identically_to_its_input() {
    // No link needed at all: the same name given twice is the same inode.
    let dir = workdir("same-name");
    let orig = dir.join("orig.txt");
    fs::write(&orig, PLAINTEXT).unwrap();

    let rc = run(&[Path::new("encrypt"), &orig, &orig], &orig);

    assert_ne!(
        rc,
        Some(0),
        "encrypt accepted an outfile that is its own input"
    );
    let survivor = fs::read(&orig).unwrap();
    assert!(
        survivor == PLAINTEXT,
        "the input plaintext was destroyed ({} bytes remain)",
        survivor.len()
    );
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn decrypt_refuses_an_outfile_that_is_the_ciphertext() {
    let dir = workdir("decrypt");
    let plain = dir.join("plain.txt");
    let ciphertext = dir.join("plain.enc");
    fs::write(&plain, PLAINTEXT).unwrap();

    // Control: distinct paths still encrypt.
    assert_eq!(
        run(&[Path::new("encrypt"), &plain, &ciphertext], &ciphertext),
        Some(0)
    );
    let encrypted = fs::read(&ciphertext).unwrap();

    let rc = run(
        &[Path::new("decrypt"), Path::new("--outfile"), &ciphertext],
        &ciphertext,
    );
    assert_ne!(
        rc,
        Some(0),
        "decrypt accepted an outfile that is its own input"
    );
    let survivor = fs::read(&ciphertext).unwrap();
    assert!(
        survivor == encrypted,
        "the ciphertext was destroyed ({} bytes remain, was {})",
        survivor.len(),
        encrypted.len()
    );

    // Control: distinct paths still round-trip.
    let recovered = dir.join("plain.out");
    assert_eq!(
        run(
            &[
                Path::new("decrypt"),
                Path::new("--outfile"),
                &recovered,
                &ciphertext,
            ],
            &recovered,
        ),
        Some(0)
    );
    assert_eq!(fs::read(&recovered).unwrap(), PLAINTEXT);
    fs::remove_dir_all(&dir).unwrap();
}
