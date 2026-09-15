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
use std::time::{Duration, SystemTime};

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

        /// The output file (stdout if not provided)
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

        /// The output file (stdout if not provided)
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

/// A unique temporary file next to the destination, so that renaming it
/// into place is atomic (same directory, same filesystem).
fn temp_output_path(final_path: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = final_path.parent().unwrap_or_else(|| Path::new("."));
    let mut name =
        final_path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".scromble-tmp-{}-{}", std::process::id(), nanos));
    dir.join(name)
}

/// The output file is written to a temporary file next to the destination
/// and renamed into place only after the whole operation succeeded, so a
/// failed encrypt or decrypt never truncates the file it was about to
/// replace.
struct OutfileHandle {
    writer: Option<Box<dyn Write>>,
    temp_path: Option<PathBuf>,
    final_path: PathBuf,
}

impl OutfileHandle {
    /// The sink borrowed for as long as the operation writes to it.
    #[allow(dead_code)]
    fn writer(&mut self) -> &mut dyn Write {
        self.writer.as_mut().unwrap()
    }

    /// Persist the temporary file into place. Call only after the whole
    /// operation succeeded.
    fn finish(mut self) -> Result<(), std::io::Error> {
        let temp = match self.temp_path.take() {
            None => return Ok(()),
            Some(temp) => temp,
        };
        // Flush inside the drop is too late: drop the handle first, then
        // rename.
        let _ = self.writer.take();
        match std::fs::rename(&temp, &self.final_path) {
            Ok(()) => Ok(()),
            Err(e) => {
                #[cfg(windows)]
                {
                    // Windows cannot rename over an existing file.
                    std::fs::remove_file(&self.final_path)?;
                    std::fs::rename(&temp, &self.final_path)?;
                    return Ok(());
                }
                #[cfg(not(windows))]
                {
                    // Unix rename replaces atomically; a failure is a
                    // filesystem-level problem, and the temp file is
                    // removed by the handle's drop below.
                    Err(e)
                }
            }
        }
    }
}

impl Write for OutfileHandle {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer.as_mut().unwrap().write(buf)
    }
    fn write_all(&mut self, buf: &[u8]) -> std::io::Result<()> {
        self.writer.as_mut().unwrap().write_all(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.as_mut().unwrap().flush()
    }
}

impl Drop for OutfileHandle {
    /// Unfinished: the temporary file never becomes the output, so a failed
    /// operation leaves the destination exactly as it was.
    fn drop(&mut self) {
        if let Some(temp) = self.temp_path.take() {
            let _ = std::fs::remove_file(&temp);
        }
    }
}

/// `File::create` truncates its destination and the input handle is opened
/// first, so an `outfile` naming the input file erases the input before a
/// byte of it is read. Refuse that rather than destroy the user's data:
/// catch the same path spelled two ways and symlinks via canonicalization,
/// and hardlinks via the device and inode numbers.
fn check_outfile_is_not_infile<P: AsRef<Path>>(
    infile: &File,
    infile_path: &Path,
    outfile: P,
) -> Result<(), Box<dyn std::error::Error>> {
    let outfile = outfile.as_ref();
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
        let in_meta = infile.metadata()?;
        in_meta.dev() == out_meta.dev() && in_meta.ino() == out_meta.ino()
    };
    #[cfg(not(unix))]
    let same_inode = {
        let _ = (&infile, &out_meta);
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
    let open_outfile = |infile: &File,
                        infile_path: &Path,
                        outfile: Option<&Path>|
     -> Result<
        OutfileHandle,
        Box<dyn std::error::Error>,
    > {
        if let Some(outfile) = outfile {
            check_outfile_is_not_infile(infile, infile_path, outfile)?;
            let temp_path = temp_output_path(outfile);
            let writer =
                Box::new(File::create(&temp_path)?) as Box<dyn Write>;
            Ok(OutfileHandle {
                writer: Some(writer),
                temp_path: Some(temp_path),
                final_path: outfile.to_path_buf(),
            })
        } else {
            Ok(OutfileHandle {
                writer: Some(Box::new(stdout.lock()) as Box<dyn Write>),
                temp_path: None,
                final_path: PathBuf::from("/dev/stdout"),
            })
        }
    };

    // No catch-all arm: every declared subcommand is advertised by `--help`,
    // so a variant with no arm must be a compile error, not a runtime panic.
    // The passphrase is read inside the arms that need one, so the
    // subcommands that handle no key material never prompt for a secret.
    match args {
        Command::Encrypt {
            max_pad_factor,
            file,
            outfile,
        } => {
            let password = Passphrase(rpassword::read_password()?.into());
            let infile = File::open(&file)?;
            #[cfg(target_os = "windows")]
            let outfile = Some(outfile.as_path());
            #[cfg(not(target_os = "windows"))]
            let outfile = outfile.as_deref();
            let mut writer =
                open_outfile(&infile, file.as_ref(), outfile)?;
            let result = scromble(
                password,
                max_pad_factor,
                Box::new(infile),
                Box::new(writer.writer()),
            );
            if let Err(e) = result {
                drop(writer);
                return Err(e);
            }
            // The operation succeeded: the complete new ciphertext becomes
            // the destination. On any error the handle drops out of the arm's
            // control flow above and removes the temp file instead, leaving
            // the old destination exactly as it was.
            writer.finish()?;
        }

        Command::Decrypt { file, outfile } => {
            let password = Passphrase(rpassword::read_password()?.into());
            let infile = File::open(&file)?;
            #[cfg(target_os = "windows")]
            let outfile = Some(outfile.as_path());
            #[cfg(not(target_os = "windows"))]
            let outfile = outfile.as_deref();
            let mut writer = open_outfile(&infile, &file, outfile)?;
            let result = descromble(
                password,
                Box::new(infile),
                Box::new(writer.writer()),
            );
            if let Err(e) = result {
                drop(writer);
                return Err(e);
            }
            writer.finish()?;
        }

        Command::ExplainDesign => {
            let design_str = include_str!("../DESIGN.md");
            print!("{design_str}");
        }

        Command::GenCompletion {
            which_shell: None, ..
        } => {
            for x in Shell::value_variants() {
                println!("{x}");
            }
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
        }
    }
    Ok(())
}
