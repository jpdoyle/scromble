#![deny(warnings)]
#![allow(unused)]

#[cfg(test)]
extern crate quickcheck_macros;

mod chacha;
mod decrypt;
mod encrypt;
mod errors;
mod hmac_table;
mod keys;
#[cfg(test)]
mod tests;

use clap::{StructOpt, ValueEnum};
use clap_complete::{generate, generate_to, Shell};
use std::fs::File;
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};

use crate::decrypt::descromble;
use crate::encrypt::scromble;
use crate::errors::ScrombleError;
use crate::keys::Passphrase;

#[derive(Debug, clap::StructOpt)]
#[structopt(name = "scromble",
about = concat!(
"Symmetric, randomized, authenticated encryption/decryption\n\n",
"Passphrases are read from stdin (until newline or eof).\n",
"Outputs are written to stdout (non-windows only) or `outfile`.\n",
"Algorithms: argon2 (pbkdf), xchacha20 (stream cipher), blake2b (kdf,hmac).\n",
"Run with `explain-design` for more details\n\n",
)
)]
enum Command {
    /// Encrypt and MAC with fresh randomness.
    Encrypt {
        /// Maximum pad/file-size ratio. Defaults somewhere between 0.2 and
        /// 1.0 (see `explain-design`)
        #[structopt(long)]
        max_pad_factor: Option<f32>,

        /// The file to be encrypted and MACd
        #[structopt(parse(from_os_str))]
        file: PathBuf,

        /// The output file (required; stdout output is not offered on
        /// windows)
        #[cfg(target_os = "windows")]
        #[structopt(parse(from_os_str))]
        outfile: PathBuf,
        /// The output file (stdout if not provided)
        #[cfg(not(target_os = "windows"))]
        #[structopt(parse(from_os_str))]
        outfile: Option<PathBuf>,
    },

    /// Check the MAC and decrypt. Returns a nonzero error if anything
    /// fails.
    Decrypt {
        /// The file to be checked and decrypted
        #[structopt(parse(from_os_str))]
        file: PathBuf,

        /// The output file (required; stdout output is not offered on
        /// windows)
        #[cfg(target_os = "windows")]
        #[structopt(parse(from_os_str))]
        outfile: PathBuf,
        /// The output file (stdout if not provided)
        #[cfg(not(target_os = "windows"))]
        #[structopt(parse(from_os_str))]
        outfile: Option<PathBuf>,
    },

    /// Print the `scromble` DESIGN.md document.
    ExplainDesign,

    /// Generate a shell completion file.
    GenCompletion {
        /// Which shell to generate completions for (leave empty to list
        /// the available options)
        which_shell: Option<String>,

        /// Where to put the completions
        #[structopt(parse(from_os_str))]
        outdir: Option<PathBuf>,
    },
}

/// Refuse an `outfile` that spells, resolves, or links to the open input
/// file. The operation's opener calls this right before the destination
/// is opened for writing, so `File::create` can never truncate the
/// still-open input. Same path spelled two ways and symlinks via
/// canonicalization; on Unix, also hardlinks via the device and inode
/// numbers.
fn check_outfile_is_not_infile(
    in_meta: &std::fs::Metadata,
    infile_path: &Path,
    outfile: &Path,
) -> Result<(), Box<dyn std::error::Error>> {
    let out_meta = match std::fs::metadata(outfile) {
        Ok(meta) => meta,
        // Nothing there to destroy: `File::create` will make a new file.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    let same_path = match (
        std::fs::canonicalize(infile_path),
        std::fs::canonicalize(outfile),
    ) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    };

    #[cfg(unix)]
    let same_inode = {
        use std::os::unix::fs::MetadataExt;
        in_meta.dev() == out_meta.dev() && in_meta.ino() == out_meta.ino()
    };
    #[cfg(not(unix))]
    let same_inode = {
        let _ = (&in_meta, &out_meta);
        false
    };

    if same_path || same_inode {
        return Err(ScrombleError::OutfileIsInfile.into());
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Command::from_args();

    match &args {
        Command::ExplainDesign => {
            let design_str = include_str!("../DESIGN.md");
            print!("{design_str}");
            return Ok(());
        }

        Command::GenCompletion {
            which_shell: None, ..
        } => {
            for x in Shell::value_variants() {
                println!("{x}");
            }
            return Ok(());
        }

        Command::GenCompletion {
            which_shell: Some(shell),
            outdir,
        } => {
            let shell = Shell::from_str(shell.as_str(), true)?;
            match outdir {
                None => {
                    generate(
                        shell,
                        &mut Command::clap(),
                        "scromble",
                        &mut std::io::stdout(),
                    );
                }
                Some(outdir) => {
                    generate_to(
                        shell,
                        &mut Command::clap(),
                        "scromble",
                        outdir,
                    )?;
                }
            }
            return Ok(());
        }

        _ => {}
    }

    let stdout = std::io::stdout();

    let password = Passphrase(rpassword::read_password()?.into());


    let setup_file = |file,outfile| {
        let infile = File::open(&file)?;
        #[cfg(target_os = "windows")]
        let outfile = Some(outfile.as_path());
        #[cfg(not(target_os = "windows"))]
        let outfile = outfile.as_deref();

        let in_meta = infile.metadata()?;
        #[cfg(target_os = "windows")]
        let outfile = Some(outfile.as_path());
        #[cfg(not(target_os = "windows"))]
        let outfile = outfile.as_deref();
        (infile, || -> Result<
            Box<dyn Write>,
            Box<dyn std::error::Error>,
        > {
            match outfile {
                Some(outfile) => {
                    check_outfile_is_not_infile(
                        &in_meta,
                        file.as_ref(),
                        outfile,
                    )?;
                    Ok(Box::new(File::create(outfile)?))
                }
                None => Ok(Box::new(stdout.lock())),
            }
        })
    };

    match args {
        Command::Encrypt {
            max_pad_factor,
            file,
            outfile,
        } => {
            let (infile,open_outfile) = setup_file(file,outfile);
            scromble(
                password,
                max_pad_factor,
                Box::new(infile),
                setup_file(file,outfile),
            )?;
        }

        Command::Decrypt { file, outfile } => {
            let (infile,open_outfile) = setup_file(file,outfile);
            descromble(password, Box::new(infile), open_outfile)?;
        }

        // all other cases should already have been handled
        _ => {
            unimplemented!();
        }
    }
    Ok(())
}
