//! An IPA held as an index over the source ZIP plus in-memory replacements.
//! Nothing is unpacked to disk, so Windows path limits, case-insensitive names
//! and lost Unix permissions never come into play.

use anyhow::{bail, Context, Result};
use sha1::Digest;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;
use zip::{write::SimpleFileOptions, ZipArchive, ZipWriter};

const S_IFMT: u32 = 0o170000;
const S_IFLNK: u32 = 0o120000;

enum Source {
    Archive(usize),
    Memory(Vec<u8>),
}

struct Entry {
    source: Source,
    mode: Option<u32>,
}

pub struct Package {
    zip: ZipArchive<BufReader<File>>,
    entries: BTreeMap<String, Entry>,
}

pub struct Hashes {
    pub sha1: Vec<u8>,
    pub sha256: Vec<u8>,
}

impl Package {
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).with_context(|| format!("Cannot open {}", path.display()))?;
        let mut zip = ZipArchive::new(BufReader::new(file))
            .context("This file is not a valid IPA (it cannot be read as a ZIP archive)")?;
        let mut entries = BTreeMap::new();
        for i in 0..zip.len() {
            let f = zip.by_index_raw(i)?;
            // Some Mac tools write UTF-8 names without setting the ZIP flag for it.
            let name = match std::str::from_utf8(f.name_raw()) {
                Ok(s) => s.to_string(),
                Err(_) => f.name().to_string(),
            }
            .replace('\\', "/");
            if name.starts_with('/') || name.split('/').any(|p| p == "..") {
                bail!("The IPA contains an unsafe path: {name}");
            }
            let mode = f.unix_mode();
            entries.insert(name, Entry { source: Source::Archive(i), mode });
        }
        Ok(Self { zip, entries })
    }

    /// Names of all files (not directories) that start with `prefix`.
    pub fn files(&self, prefix: &str) -> Vec<String> {
        self.entries
            .range(prefix.to_string()..)
            .take_while(|(k, _)| k.starts_with(prefix))
            .filter(|(k, _)| !k.ends_with('/'))
            .map(|(k, _)| k.clone())
            .collect()
    }

    pub fn contains(&self, name: &str) -> bool {
        self.entries.contains_key(name)
    }

    pub fn is_symlink(&self, name: &str) -> bool {
        self.entries
            .get(name)
            .and_then(|e| e.mode)
            .is_some_and(|m| m & S_IFMT == S_IFLNK)
    }

    pub fn read(&mut self, name: &str) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.stream(name, |chunk| out.extend_from_slice(chunk), None)?;
        Ok(out)
    }

    /// Read at most the first `n` bytes.
    pub fn head(&mut self, name: &str, n: usize) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.stream(name, |chunk| out.extend_from_slice(chunk), Some(n))?;
        Ok(out)
    }

    pub fn hash(&mut self, name: &str) -> Result<Hashes> {
        let mut h1 = sha1::Sha1::new();
        let mut h2 = sha2::Sha256::new();
        self.stream(
            name,
            |chunk| {
                h1.update(chunk);
                h2.update(chunk);
            },
            None,
        )?;
        Ok(Hashes { sha1: h1.finalize().to_vec(), sha256: h2.finalize().to_vec() })
    }

    fn stream(&mut self, name: &str, mut sink: impl FnMut(&[u8]), limit: Option<usize>) -> Result<()> {
        let entry = self.entries.get(name).with_context(|| format!("{name} is missing from the IPA"))?;
        match &entry.source {
            Source::Memory(data) => sink(&data[..limit.unwrap_or(data.len()).min(data.len())]),
            Source::Archive(i) => {
                let mut f = self
                    .zip
                    .by_index(*i)
                    .with_context(|| format!("Cannot read {name} from the IPA"))?;
                let mut left = limit.unwrap_or(usize::MAX);
                let mut buf = vec![0u8; left.min(256 * 1024)];
                while left > 0 {
                    let want = left.min(buf.len());
                    let n = f.read(&mut buf[..want]).with_context(|| format!("{name} is damaged"))?;
                    if n == 0 {
                        break;
                    }
                    sink(&buf[..n]);
                    left -= n;
                }
            }
        }
        Ok(())
    }

    pub fn put(&mut self, name: &str, data: Vec<u8>, executable: bool) {
        let mode = if executable { 0o100755 } else { 0o100644 };
        self.entries
            .insert(name.to_string(), Entry { source: Source::Memory(data), mode: Some(mode) });
    }

    pub fn remove(&mut self, name: &str) {
        self.entries.remove(name);
    }

    pub fn remove_tree(&mut self, prefix: &str) {
        self.entries.retain(|k, _| !k.starts_with(prefix));
    }

    /// Write the package. Unchanged files are copied without recompressing them.
    pub fn save(mut self, path: &Path, mut progress: impl FnMut(usize, usize)) -> Result<()> {
        let file = File::create(path).with_context(|| format!("Cannot write to {}", path.display()))?;
        let mut out = ZipWriter::new(BufWriter::new(file));
        let total = self.entries.len();
        for (n, (name, entry)) in self.entries.iter().enumerate() {
            match &entry.source {
                Source::Archive(i) => {
                    let f = self.zip.by_index_raw(*i)?;
                    out.raw_copy_file_rename(f, name.as_str())?;
                }
                Source::Memory(data) => {
                    let opts = SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Deflated)
                        .unix_permissions(entry.mode.unwrap_or(0o644) & 0o777);
                    out.start_file(name.as_str(), opts)?;
                    out.write_all(data)?;
                }
            }
            progress(n + 1, total);
        }
        out.finish()?.flush()?;
        Ok(())
    }
}
