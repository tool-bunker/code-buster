//! One replaceable snapshot per pack. CleanFiles only reuses negative results.
//! Comment counts are cached separately to recompute the project median.
mod comments;
pub(crate) use comments::CommentCache;

use super::{AnalysisCache, cache_material, hash_bytes, hash_entry};
use crate::config::Config;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::path::PathBuf;

const MAX_FILES: usize = 100_000;
type Fingerprint = [u8; 32];

pub(crate) struct FileCache {
    directory: PathBuf,
    seed: Sha256,
}

impl AnalysisCache<'_> {
    pub(crate) fn file_cache(&self, config: &Config) -> Option<FileCache> {
        self.enabled.then(|| {
            let mut seed = Sha256::new();
            hash_bytes(
                &mut seed,
                cache_material(config, "clean-files-v1").as_bytes(),
            );
            hash_bytes(
                &mut seed,
                &[config.include_tests as u8, config.include_all as u8],
            );
            FileCache {
                directory: self.directory.clone(),
                seed,
            }
        })
    }
}

#[derive(Default)]
pub(crate) struct CleanFiles<'a> {
    snapshot: Option<PathBuf>,
    hits: BTreeSet<&'a str>,
    current: BTreeMap<&'a str, Fingerprint>,
}

impl<'a> CleanFiles<'a> {
    pub(crate) fn for_sources(
        context: &'a crate::source_analysis_context::SourceAnalysisContext<'_>,
        pack: &str,
    ) -> Self {
        Self::load(
            context.file_cache.as_ref(),
            pack,
            context
                .sources()
                .iter()
                .map(|(path, source)| (path.as_str(), source.as_str(), false)),
        )
    }

    pub(crate) fn load(
        cache: Option<&FileCache>,
        pack: &str,
        files: impl Iterator<Item = (&'a str, &'a str, bool)>,
    ) -> Self {
        let Some(cache) = cache else {
            return Self::default();
        };
        let path = cache.directory.join(format!("clean-{pack}-v1.bin"));
        let previous = read_snapshot(&path).unwrap_or_default();
        let mut fileset = Self {
            snapshot: Some(path),
            ..Self::default()
        };
        for (path, source, inherited_policy) in files.take(MAX_FILES) {
            let mut digest = cache.seed.clone();
            hash_entry(
                &mut digest,
                pack.as_bytes(),
                path.as_bytes(),
                source.as_bytes(),
            );
            digest.update([inherited_policy as u8]);
            let key = digest.finalize().into();
            if previous.contains(&key) {
                fileset.hits.insert(path);
            }
            fileset.current.insert(path, key);
        }
        fileset
    }

    pub(crate) fn contains(&self, path: &str) -> bool {
        self.hits.contains(path)
    }

    pub(crate) fn save<'b>(mut self, flagged: impl Iterator<Item = &'b str>) {
        let Some(path) = self.snapshot else { return };
        for path in flagged {
            self.current.remove(path);
        }
        let bytes: Vec<u8> = self.current.into_values().flatten().collect();
        let _ = write_snapshot(&path, &bytes);
    }
}

fn read_snapshot(path: &std::path::Path) -> std::io::Result<BTreeSet<Fingerprint>> {
    if !path.is_file() {
        return Ok(BTreeSet::new());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((MAX_FILES * 32 + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() % 32 != 0 {
        return Ok(BTreeSet::new());
    }
    Ok(bytes
        .chunks_exact(32)
        .filter_map(|chunk| chunk.try_into().ok())
        .collect())
}

fn write_snapshot(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(directory) = path.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    temporary.write_all(bytes)?;
    temporary.persist(path)?;
    Ok(())
}
