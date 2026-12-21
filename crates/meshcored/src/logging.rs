//! Log output: stderr, or a file with size-based rotation (`meshcored.log`, `.1` ... `.N`).
//! No new dependency; the writer is small and has tests.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

struct Inner {
    path: PathBuf,
    file: Option<File>,
    written: u64,
    max_bytes: u64,
    keep: usize,
}

#[derive(Clone)]
pub struct RotatingFile(Arc<Mutex<Inner>>);

fn numbered(path: &Path, n: usize) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(format!(".{n}"));
    PathBuf::from(s)
}

impl Inner {
    fn open(&mut self) -> io::Result<()> {
        let f = OpenOptions::new().create(true).append(true).open(&self.path)?;
        self.written = f.metadata()?.len();
        self.file = Some(f);
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        self.file = None;
        if self.keep == 0 {
            std::fs::remove_file(&self.path)?;
        } else {
            let _ = std::fs::remove_file(numbered(&self.path, self.keep));
            for n in (1..self.keep).rev() {
                let from = numbered(&self.path, n);
                if from.exists() {
                    std::fs::rename(&from, numbered(&self.path, n + 1))?;
                }
            }
            std::fs::rename(&self.path, numbered(&self.path, 1))?;
        }
        self.open()
    }
}

impl RotatingFile {
    pub fn new(path: &Path, max_bytes: u64, keep: usize) -> io::Result<RotatingFile> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut inner = Inner { path: path.to_path_buf(), file: None, written: 0, max_bytes: max_bytes.max(1024), keep };
        inner.open()?;
        Ok(RotatingFile(Arc::new(Mutex::new(inner))))
    }
}

impl Write for RotatingFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut g = self.0.lock().unwrap();
        if g.written + buf.len() as u64 > g.max_bytes && g.written > 0 {
            // A failed rotation must not take the daemon down; keep appending to the old file.
            if let Err(e) = g.rotate() {
                eprintln!("meshcored: log rotation failed: {e}");
                if g.file.is_none() {
                    g.open()?;
                }
            }
        }
        let n = g.file.as_mut().ok_or_else(|| io::Error::other("log file closed"))?.write(buf)?;
        g.written += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.0.lock().unwrap().file.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for RotatingFile {
    type Writer = RotatingFile;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotates_by_size_and_keeps_n_files() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("m.log");
        let mut w = RotatingFile::new(&p, 1024, 2).unwrap();
        let line = [b'x'; 400];
        for _ in 0..12 {
            w.write_all(&line).unwrap();
        }
        assert!(p.exists() && numbered(&p, 1).exists() && numbered(&p, 2).exists());
        assert!(!numbered(&p, 3).exists(), "only two rotated files are kept");
        assert!(std::fs::metadata(&p).unwrap().len() <= 1024);
        // A restart appends to the existing file instead of truncating it.
        let before = std::fs::metadata(&p).unwrap().len();
        drop(w);
        let mut w = RotatingFile::new(&p, 1 << 20, 2).unwrap();
        w.write_all(b"more").unwrap();
        assert_eq!(std::fs::metadata(&p).unwrap().len(), before + 4);
    }
}
