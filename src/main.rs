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
use std::io::Write;
use std::path::PathBuf;

use crate::decrypt::descromble;
use crate::encrypt::scromble;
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

        /// The output file (stdout if not provided)
        #[structopt(parse(from_os_str))]
        #[cfg(target_os = "windows")]
        outfile: PathBuf,
        #[cfg(not(target_os = "windows"))]
        outfile: Option<PathBuf>,
    },

    /// Check the MAC and decrypt with the older encryption scheme. Returns
    /// a nonzero error if anything fails.
    Decrypt {
        /// The file to be checked and decrypted
        #[structopt(parse(from_os_str))]
        file: PathBuf,

        /// The output file (stdout if not provided)
        #[structopt(parse(from_os_str))]
        #[cfg(target_os = "windows")]
        outfile: PathBuf,
        #[cfg(not(target_os = "windows"))]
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
            let shell = Shell::from_str(shell, true)?;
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

    let password = Passphrase(rpassword::read_password()?.into());

    let stdout = std::io::stdout();
    let open_outfile =
        |outfile: _| -> Result<Box<dyn Write>, std::io::Error> {
            #[cfg(target_os = "windows")]
            let outfile = Some(outfile);

            let ret: Box<dyn Write> = if let Some(outfile) = outfile {
                Box::new(File::create(outfile)?) as Box<dyn Write>
            } else {
                Box::new(stdout.lock()) as Box<dyn Write>
            };
            Ok(ret)
        };

    match args {
        Command::Encrypt {
            max_pad_factor,
            file,
            outfile,
        } => {
            scromble(
                password,
                max_pad_factor,
                Box::new(File::open(&file)?),
                open_outfile(outfile)?,
            )?;
        }

        Command::Decrypt { file, outfile } => {
            descromble(
                password,
                Box::new(File::open(&file)?),
                open_outfile(outfile)?,
            )?;
        }

        _ => {
            unimplemented!();
        }
    }
    Ok(())
}
