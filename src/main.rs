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

use crate::decrypt::{descromble, ConcatReader};
use crate::encrypt::scromble;
use crate::errors::ScrombleError;
use crate::keys::Passphrase;

/// A seekable reader over a list of files, concatenated in argument order.
pub(crate) struct ConcatReader<R: std::io::Read + std::io::Seek + ?Sized> {
    parts: Vec<Box<R>>,
    // The offset for each file in the overall stream
    starts: Vec<u64>,
    pos: u64,
    idx: usize,
    total: u64,
}

impl<R: std::io::Read + std::io::Seek + ?Sized> ConcatReader<R> {
    pub(crate) fn new(
        mut parts: Vec<Box<R>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut starts = Vec::with_capacity(parts.len());
        let mut final_parts = Vec::with_capacity(parts.len());
        let mut total = 0u64;
        for part in parts.into_iter_mut() {
            let len = part.seek(SeekFrom::End(0))?;
            part.seek(SeekFrom::Start(0))?;
            if len > 0 {
                starts.push(total);
                total += len;
                final_parts.push(part);
            }
        }
        Ok(Self {
            parts: final_parts,
            starts,
            total,
            pos: 0,
            idx: 0,
        })
    }

    fn idx_for(&self, pos: u64) -> usize {
        self.starts.partition_point(|&v| v <= pos).unwrap()
    }
}

impl<R: std::io::Read + std::io::Seek + ?Sized> std::io::Read
    for ConcatReader<R>
{
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() || self.pos >= self.total {
            return Ok(0);
        }
        if self.idx < self.parts.len()-1 && self.pos >= self.starts[self.idx+1] {
            self.seek(SeekFrom::Start(self.idx))?;
        }
        let part = &mut self.parts[self.idx];
        let ret = part.read(&mut buf[filled..]);
        if let Ok(filled) = ret.as_ref() {
            self.idx += filled;
        }
        ret
    }
}

impl<R: std::io::Read + std::io::Seek + ?Sized> std::io::Seek
    for ConcatReader<R>
{
    fn seek(&mut self, from: SeekFrom) -> std::io::Result<u64> {
        let target: i128 = match from {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::End(n) => self.total as i128 + n as i128,
            SeekFrom::Current(n) => self.pos as i128 + n as i128,
        };
        if target < 0 {
            return Err(std::io::Error::new(
                ErrorKind::InvalidInput,
                "seek before the start of the stream",
            ));
        }
        let pos = target as u64;
        let idx = self.idx_for(self);
        self.parts[idx].seek(SeekFrom::Start(self.pos - self.starts[idx]))?;
        self.pos = pos;
        self.idx = idx;

        Ok(self.pos)
    }
}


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

    /// Concatenate the given files, check the MAC over the concatenation,
    /// and decrypt it. Returns a nonzero error if anything fails.
    /// A use pattern is `split`-part ciphertexts:
    /// `scromble encrypt <big-file> | split - file.enc.part-`, then
    /// `scromble decrypt-concat file.enc.part-*`.
    DecryptConcat {
        /// The files to be checked and decrypted, concatenated in
        /// argument order
        #[structopt(parse(from_os_str))]
        files: Vec<PathBuf>,

        /// The output file (required; stdout output is not offered on
        /// windows)
        #[cfg(target_os = "windows")]
        #[structopt(long, short = 'o', parse(from_os_str))]
        outfile: PathBuf,
        /// The output file (stdout if not provided)
        #[cfg(not(target_os = "windows"))]
        #[structopt(long, short = 'o', parse(from_os_str))]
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
fn check_outfile_is_not_infile<'a, I>(
    in_paths: I,
    outfile: &Path,
) -> Result<(), Box<dyn std::error::Error>>
where
    I: IntoIterator<Item = (&'a Path, &'a std::fs::Metadata)>,
{
    let out_meta = match std::fs::metadata(outfile) {
        Ok(meta) => meta,
        // Nothing there to destroy: `File::create` will make a new file.
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };

    for (infile_path, in_meta) in in_paths {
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
            in_meta.dev() == out_meta.dev()
                && in_meta.ino() == out_meta.ino()
        };
        #[cfg(not(unix))]
        let same_inode = {
            let _ = (&in_meta, &out_meta);
            false
        };

        if same_path || same_inode {
            return Err(ScrombleError::OutfileIsInfile.into());
        }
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

        Command::DecryptConcat { files, outfile } => {

            let mut parts = Vec::with_capacity(files.len());
            let mut in_paths = Vec::with_capacity(files.len());
            for path in &files {
                let infile = File::open(path)?;
                in_paths.push((path.as_path(), infile.metadata()?));
                parts.push(Box::new(infile));
            }
            #[cfg(target_os = "windows")]
            let outfile = Some(outfile.as_path());
            #[cfg(not(target_os = "windows"))]
            let outfile = outfile.as_deref();

            let open_outfile = || -> Result<
                Box<dyn Write>,
                Box<dyn std::error::Error>,
            > {
                match outfile {
                    Some(outfile) => {
                        check_outfile_is_not_infile(
                            in_paths.iter().map(|(path, meta)| (*path, meta)),
                            outfile,
                        )?;
                        Ok(Box::new(File::create(outfile)?))
                    }
                    None => Ok(Box::new(stdout.lock())),
                }
            };
            let reader = ConcatReader::new(parts)?;
            descromble(password, Box::new(reader), open_outfile)?;
        }

        // all other cases should already have been handled
        _ => {
            unimplemented!();
        }
    }
    Ok(())
}
