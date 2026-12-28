#![deny(warnings)]
use std::io::{SeekFrom,ErrorKind,Seek};
use core::cmp::min;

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
        parts: Vec<Box<R>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mut starts = Vec::with_capacity(parts.len());
        let mut final_parts = Vec::with_capacity(parts.len());
        let mut total = 0u64;
        for mut part in parts.into_iter() {
            let len = part.seek(SeekFrom::End(0))?;
            part.seek(SeekFrom::Start(0))?;
            if len > 0 {
                starts.push(total);
                total += len;
                final_parts.push(part);
            }
        }
        assert_eq!(final_parts.len(),starts.len());
        Ok(Self {
            parts: final_parts,
            starts,
            total,
            pos: 0,
            idx: 0,
        })
    }

    fn idx_for(&self, pos: u64) -> usize {

        min(self.starts.len()-1,self.starts.partition_point(|&v| v <= pos))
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
            self.seek(SeekFrom::Start(self.pos))?;
        }
        let part = &mut self.parts[self.idx];
        let ret = part.read(buf);
        if let Ok(filled) = ret.as_ref() {
            self.pos += *filled as u64;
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
        let idx = self.idx_for(pos);
        self.parts[idx].seek(SeekFrom::Start(self.pos - self.starts[idx]))?;
        self.pos = pos;
        self.idx = idx;

        Ok(self.pos)
    }
}

