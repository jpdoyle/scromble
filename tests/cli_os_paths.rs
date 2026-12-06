//! Regression test: path arguments are OS strings, not UTF-8 strings.
//!
//! The `outfile` declarations used to carry a single `parse(from_os_str)`
//! attribute ahead of only the Windows-only field, so the non-Windows
//! `outfile: Option<PathBuf>` -- the declaration that actually compiles here
//! -- was parsed as UTF-8 and a perfectly legal POSIX filename aborted the
//! process with exit 101 on both the encrypt and decrypt subcommands.

#![cfg(unix)]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::Write;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::SystemTime;

const PASSPHRASE: &[u8] = b"correct horse battery staple\n";
const PLAINTEXT: &[u8] = b"PLAINTEXT-SECRET-DATA-12345\n";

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

/// A legal POSIX filename that is not valid UTF-8.
fn non_utf8_path(dir: &PathBuf, suffix: &str) -> PathBuf {
    let mut name = b"\xff\xfe-".to_vec();
    name.extend_from_slice(suffix.as_bytes());
    dir.join(OsString::from_vec(name))
}

fn run(args: &[&OsStr]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_scromble"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .and_then(|mut child| {
            let mut stdin = child.stdin.take().unwrap();
            match stdin.write_all(PASSPHRASE) {
                // The child may already have died parsing its arguments.
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
                other => other?,
            }
            drop(stdin);
            child.wait_with_output()
        })
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn encrypt_accepts_a_non_utf8_outfile() {
    let dir = workdir("osout");
    let infile = dir.join("plain.in");
    fs::write(&infile, PLAINTEXT).unwrap();
    let outfile = non_utf8_path(&dir, "out.enc");
    // The name is legal on this host: prove it before blaming the binary.
    fs::write(&outfile, b"probe").unwrap();
    fs::remove_file(&outfile).unwrap();

    let (rc, stderr) = run(&[
        OsStr::new("encrypt"),
        infile.as_os_str(),
        outfile.as_os_str(),
    ]);

    assert!(!stderr.contains("panicked"), "encrypt panicked: {}", stderr);
    assert_eq!(
        rc, 0,
        "encrypt rejected a non-UTF-8 output path: {}",
        stderr
    );
    assert!(fs::metadata(&outfile).unwrap().len() > 0);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn decrypt_accepts_a_non_utf8_outfile() {
    let dir = workdir("osdec");
    let infile = dir.join("plain.in");
    fs::write(&infile, PLAINTEXT).unwrap();
    let ciphertext = dir.join("plain.enc");
    assert_eq!(
        run(&[
            OsStr::new("encrypt"),
            infile.as_os_str(),
            ciphertext.as_os_str()
        ])
        .0,
        0
    );

    let recovered = non_utf8_path(&dir, "out.dec");
    let (rc, stderr) = run(&[
        OsStr::new("decrypt"),
        OsStr::new("--outfile"),
        recovered.as_os_str(),
        ciphertext.as_os_str(),
    ]);

    assert!(!stderr.contains("panicked"), "decrypt panicked: {}", stderr);
    assert_eq!(
        rc, 0,
        "decrypt rejected a non-UTF-8 output path: {}",
        stderr
    );
    assert!(fs::read(&recovered).unwrap() == PLAINTEXT);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn outfile_is_documented_in_help() {
    // The same mis-binding swallowed the doc comment: it landed on the
    // Windows-only declaration, so `outfile` rendered with no help text.
    for subcommand in ["encrypt", "decrypt"] {
        let out = Command::new(env!("CARGO_BIN_EXE_scromble"))
            .args([subcommand, "--help"])
            .output()
            .unwrap();
        let help = String::from_utf8_lossy(&out.stdout).into_owned();
        let help_lower = help.to_lowercase();
        assert!(
            help_lower.contains("outfile"),
            "{}:\n{}",
            subcommand,
            help
        );
        assert!(
            help.contains("The output file"),
            "{} leaves outfile undocumented:\n{}",
            subcommand,
            help
        );
    }
}

#[test]
fn encrypt_accepts_a_non_utf8_infile() {
    // Control: the input declaration already carries `parse(from_os_str)`, so
    // the same byte class must keep working there.
    let dir = workdir("osin");
    let infile = non_utf8_path(&dir, "plain.in");
    fs::write(&infile, PLAINTEXT).unwrap();
    let outfile = dir.join("out.enc");

    let (rc, stderr) = run(&[
        OsStr::new("encrypt"),
        infile.as_os_str(),
        outfile.as_os_str(),
    ]);

    assert!(!stderr.contains("panicked"), "encrypt panicked: {}", stderr);
    assert_eq!(
        rc, 0,
        "encrypt rejected a non-UTF-8 input path: {}",
        stderr
    );
    assert!(fs::metadata(&outfile).unwrap().len() > 0);
    fs::remove_dir_all(&dir).unwrap();
}
