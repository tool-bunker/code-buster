//! Reuse local comment counts, never the decision relative to the project median.
use super::{FileCache, MAX_FILES, hash_entry, write_snapshot};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::PathBuf;

const MAX_BYTES: usize = 16 * 1024 * 1024;
type Entry = ([usize; 4], String);

#[derive(Default)]
pub(crate) struct CommentCache {
    snapshot: Option<PathBuf>,
    seed: Sha256,
    previous: BTreeMap<String, Entry>,
    next: BTreeMap<String, Entry>,
}

impl CommentCache {
    pub(crate) fn load(cache: Option<&FileCache>, checks: [bool; 3]) -> Self {
        let Some(cache) = cache else {
            return Self::default();
        };
        let snapshot = cache.directory.join("comment-counts-v1.json");
        let mut seed = cache.seed.clone();
        seed.update(checks.map(u8::from));
        Self {
            previous: read_counts(&snapshot).unwrap_or_default(),
            snapshot: Some(snapshot),
            seed,
            next: BTreeMap::new(),
        }
    }

    fn digest(&self, path: &str, source: &str, counts: [usize; 4]) -> String {
        let mut digest = self.seed.clone();
        hash_entry(
            &mut digest,
            b"comment-counts-v1",
            path.as_bytes(),
            source.as_bytes(),
        );
        for count in counts {
            digest.update(count.to_le_bytes());
        }
        hex::encode(digest.finalize())
    }

    pub(crate) fn lookup(&mut self, path: &str, source: &str) -> Option<[usize; 4]> {
        let (counts, digest) = self.previous.remove(path)?;
        if self.digest(path, source, counts) != digest {
            return None;
        }
        if self.next.len() < MAX_FILES {
            self.next.insert(path.to_owned(), (counts, digest));
        }
        Some(counts)
    }

    pub(crate) fn record(&mut self, path: &str, source: &str, counts: [usize; 4]) {
        if self.snapshot.is_some() && self.next.len() < MAX_FILES {
            let digest = self.digest(path, source, counts);
            self.next.insert(path.to_owned(), (counts, digest));
        }
    }

    pub(crate) fn save(self) {
        if let Some(path) = self.snapshot
            && let Ok(bytes) = serde_json::to_vec(&self.next)
            && bytes.len() <= MAX_BYTES
        {
            let _ = write_snapshot(&path, &bytes);
        }
    }
}

fn read_counts(path: &std::path::Path) -> Option<BTreeMap<String, Entry>> {
    if !path.is_file() {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take((MAX_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() > MAX_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}
