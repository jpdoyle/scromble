//! Regression tests for the subcommands the binary advertises in its own
//! `--help`.
//!
//! Earlier revisions dispatched only `encrypt` and `decrypt` and routed every
//! other declared `Command` variant to a not-implemented panic, so
//! `explain-design` and `gen-completion` — both declared, both printed by
//! `--help`, both accepted by argv parsing — aborted the process after the
//! user had already been prompted for their passphrase. They also used to
//! prompt for a passphrase first, since the read ran before the dispatch.

use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_scromble");

struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn panicked(&self) -> bool {
        self.code == Some(101) || self.stderr.contains("panicked")
    }
}

/// Runs the binary with `args`, feeds `stdin_bytes`, then closes stdin.
fn run(args: &[&str], stdin_bytes: &[u8]) -> Run {
    let mut child = Command::new(BIN)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    if let Some(mut sin) = child.stdin.take() {
        // The process may already have exited without reading stdin; a broken
        // pipe here is not a test failure.
        let _ = sin.write_all(stdin_bytes);
    }

    let out = child.wait_with_output().unwrap();
    Run {
        code: out.status.code(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

fn scratch_path(name: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    p.push(format!("scromble-cli-test-{}-{}", std::process::id(), name));
    p
}

/// Both operations the `--help` text names must be advertised there, so that
/// the tests below are testing an obligation the binary itself makes.
#[test]
fn help_advertises_both_operations() {
    let r = run(&["--help"], b"");
    assert!(!r.panicked(), "--help aborted: {}", r.stderr);
    let help = format!("{}{}", r.stdout, r.stderr);
    assert!(
        help.contains("explain-design"),
        "--help omits explain-design:\n{}",
        help
    );
    assert!(
        help.contains("gen-completion"),
        "--help omits gen-completion:\n{}",
        help
    );
}

#[test]
fn explain_design_prints_the_design_document() {
    let r = run(&["explain-design"], b"passphrase\n");
    assert!(
        !r.panicked(),
        "explain-design aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_eq!(r.code, Some(0), "explain-design failed: {}", r.stderr);
    assert!(
        r.stdout.contains("Intended security properties")
            && r.stdout.contains("HMAC prefix table"),
        "explain-design did not print DESIGN.md (got {} bytes)",
        r.stdout.len()
    );
}

/// `explain-design` needs no key material, so it must not consume a
/// passphrase first: with stdin closed immediately it still has to work.
#[test]
fn explain_design_does_not_demand_a_passphrase() {
    let r = run(&["explain-design"], b"");
    assert!(
        !r.panicked(),
        "explain-design aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_eq!(
        r.code,
        Some(0),
        "explain-design failed on closed stdin: {}",
        r.stderr
    );
    assert!(r.stdout.contains("Intended security properties"));
}

#[test]
fn gen_completion_emits_a_script_for_a_known_shell() {
    let r = run(&["gen-completion", "bash"], b"");
    assert!(
        !r.panicked(),
        "gen-completion aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_eq!(r.code, Some(0), "gen-completion failed: {}", r.stderr);
    assert!(
        r.stdout.contains("scromble"),
        "gen-completion produced no completion script (got {} bytes)",
        r.stdout.len()
    );
}

#[test]
fn gen_completion_writes_a_script_into_the_outdir() {
    let dir = scratch_path("completion-outdir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let r = run(&["gen-completion", "zsh", dir.to_str().unwrap()], b"");
    assert!(
        !r.panicked(),
        "gen-completion aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_eq!(r.code, Some(0), "gen-completion failed: {}", r.stderr);

    let mut contents = String::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_file() {
            contents.push_str(
                &std::fs::read_to_string(&path).unwrap_or_default(),
            );
        }
    }
    assert!(
        contents.contains("scromble"),
        "outdir has no completion script"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// The `which_shell` doc comment says "leave empty to list the available
/// options", so the empty form must list them rather than abort.
#[test]
fn gen_completion_without_a_shell_lists_the_options() {
    let r = run(&["gen-completion"], b"");
    assert!(
        !r.panicked(),
        "gen-completion aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_eq!(r.code, Some(0), "gen-completion failed: {}", r.stderr);
    assert!(
        r.stdout.contains("bash"),
        "shell list omits bash: {:?}",
        r.stdout
    );
}

/// An unsupported shell is a user error, not a crash.
#[test]
fn gen_completion_rejects_an_unknown_shell_gracefully() {
    let r = run(&["gen-completion", "not-a-shell"], b"");
    assert!(
        !r.panicked(),
        "gen-completion aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_ne!(
        r.code,
        Some(0),
        "an unknown shell must not report success"
    );
}

/// CONTROL: a name the CLI does NOT declare is rejected by argv parsing with
/// a usage error and no panic. This is what "absent" looks like in this
/// program, and it is what the declared subcommands above must not be worse
/// than.
#[test]
fn an_undeclared_subcommand_is_rejected_without_a_panic() {
    let r = run(&["frobnicate"], b"");
    assert!(
        !r.panicked(),
        "undeclared subcommand aborted: rc={:?}\n{}",
        r.code,
        r.stderr
    );
    assert_ne!(
        r.code,
        Some(0),
        "an undeclared subcommand must not succeed"
    );
}

/// Decrypting out of a list of part files concatenates the parts in
/// argument order, so a ciphertext split into parts (the `scromble
/// encrypt <big-file> | split - file.enc.part-` pattern) decrypts back to
/// one stream when the parts are handed over in `split`'s order, whether
/// it goes to stdout or an `--outfile`.
#[test]
fn decrypt_concatenates_part_files() {
    let dir = scratch_path("concat-parts");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let plaintext: Vec<u8> =
        (0..1024usize).map(|i| (i % 251) as u8).collect();
    let plain = dir.join("plain.txt");
    let ct = dir.join("plain.enc");
    std::fs::write(&plain, &plaintext).unwrap();

    assert_eq!(
        run(
            &["encrypt", plain.to_str().unwrap(), ct.to_str().unwrap(),],
            b"mypassword\n"
        )
        .code,
        Some(0),
        "encrypt failed"
    );

    // Split the ciphertext into three parts at uncrossed boundaries.
    let data = std::fs::read(&ct).unwrap();
    let per = data.len() / 3;
    let mut starts: Vec<usize> = (0..3).map(|i| i * per).collect();
    starts.push(data.len());
    let mut parts = vec![];
    for (i, w) in starts.windows(2).enumerate() {
        let p = dir.join(format!("part-{i}"));
        std::fs::write(&p, &data[w[0]..w[1]]).unwrap();
        parts.push(p);
    }

    let expected = String::from_utf8_lossy(&plaintext).into_owned();

    // In order, through stdout.
    let in_order = run(
        &[
            "decrypt",
            parts[0].to_str().unwrap(),
            parts[1].to_str().unwrap(),
            parts[2].to_str().unwrap(),
        ],
        b"mypassword\n",
    );
    assert_eq!(
        in_order.code,
        Some(0),
        "decrypt failed: {}",
        in_order.stderr
    );
    assert_eq!(in_order.stdout, expected);

    // Any other order spells a different byte stream, and the whole-file
    // MAC has to reject it with an empty output sink, not decrypt a
    // silently reordered output.
    let swapped = run(
        &[
            "decrypt",
            parts[2].to_str().unwrap(),
            parts[0].to_str().unwrap(),
            parts[1].to_str().unwrap(),
        ],
        b"mypassword\n",
    );
    assert_ne!(swapped.code, Some(0), "a reversed order must not decrypt");
    assert!(swapped.stdout.is_empty());

    // The same parts also decrypt through `--outfile`.
    let out = dir.join("out.bin");
    let through_flag = run(
        &[
            "decrypt",
            parts[0].to_str().unwrap(),
            parts[1].to_str().unwrap(),
            parts[2].to_str().unwrap(),
            "--outfile",
            out.to_str().unwrap(),
        ],
        b"mypassword\n",
    );
    assert_eq!(
        through_flag.code,
        Some(0),
        "decrypt failed: {}",
        through_flag.stderr
    );
    assert_eq!(std::fs::read(&out).unwrap(), plaintext);

    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed decrypt must not destroy the outfile it was about to replace:
/// the output file is written to a temporary file and renamed into place
/// only after the whole operation succeeded.
#[test]
fn decrypt_failure_leaves_a_preexisting_outfile_untouched() {
    let dir = std::env::temp_dir()
        .join(format!("scromble-cli-outfile-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let plain = dir.join("plain.txt");
    let ct = dir.join("plain.enc");
    std::fs::write(&plain, b"PLAINTEXT-SECRET-DATA-12345\n").unwrap();

    assert_eq!(
        run(
            &["encrypt", plain.to_str().unwrap(), ct.to_str().unwrap()],
            b"mypassword\n"
        )
        .code,
        Some(0),
        "encrypt failed"
    );

    // An old decrypt result sits at the destination.
    let out = dir.join("plain.out");
    std::fs::write(&out, b"OLD DECRYPT RESULT\n").unwrap();

    let r = run(
        &[
            "decrypt",
            ct.to_str().unwrap(),
            "--outfile",
            out.to_str().unwrap(),
        ],
        b"notmypassword\n",
    );
    assert_ne!(r.code, Some(0), "a wrong password must not decrypt");

    let survivor = std::fs::read(&out).unwrap();
    assert!(
        survivor == b"OLD DECRYPT RESULT\n",
        "the failed decrypt truncated the outfile it was about to replace \
         ({} bytes remain)",
        survivor.len()
    );

    // A good decrypt must still replace it.
    let r = run(
        &[
            "decrypt",
            ct.to_str().unwrap(),
            "--outfile",
            out.to_str().unwrap(),
        ],
        b"mypassword\n",
    );
    assert_eq!(r.code, Some(0), "decrypt failed: {}", r.stderr);
    assert_eq!(
        std::fs::read(&out).unwrap(),
        b"PLAINTEXT-SECRET-DATA-12345\n"
    );

    // No temp files left behind.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let name =
            entry.unwrap().file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains("scromble-tmp"),
            "a temp file was left behind: {}",
            name
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
