//! Best-effort maintenance for a single analysis cache directory.
use std::fs::{self, File};
use std::io::{BufReader, Read, Seek, Write};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

use serde::Deserialize;
use serde::de::IgnoredAny;

use super::AnalysisCache;

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const RETENTION: Duration = Duration::from_secs(30 * DAY.as_secs());
const PASS_TIME: Duration = Duration::from_millis(20);
const MAX_REMOVALS: usize = 32;
const MARKER: &str = ".cb-prune-v1";

impl Drop for AnalysisCache<'_> {
    fn drop(&mut self) {
        // Wait until all reads have completed so even a long-idle cache can
        // serve its current entries before we expire unused ones.
        if !self.enabled {
            return;
        }
        let Some((mut marker, offset)) = start_pass(&self.directory.join(MARKER)) else {
            return;
        };
        if let Some(next) = self.prune(offset) {
            // A nonempty marker schedules another batch on the next cached scan.
            let _ = write!(marker, "resume:{next}");
        }
    }
}

impl AnalysisCache<'_> {
    fn prune(&self, offset: usize) -> Option<usize> {
        let entries = fs::read_dir(&self.directory).ok()?;
        let started = Instant::now();
        let mut removed = 0;
        // Directory order can change between scans. This position is a hint
        // only. Every daily sweep starts over and rechecks every candidate.
        for (index, entry) in entries.flatten().enumerate().skip(offset) {
            // Finish validating a file before yielding, even for large graphs.
            if removed >= MAX_REMOVALS || (index > offset && started.elapsed() >= PASS_TIME) {
                return Some(index - removed);
            }
            if self.prune_entry(entry) {
                removed += 1;
            }
        }
        None
    }

    fn prune_entry(&self, entry: fs::DirEntry) -> bool {
        let name = entry.file_name();
        let Some(kind) = name.to_str().and_then(entry_kind) else {
            return false;
        };
        let path = entry.path();
        if self.graph_path.as_ref() == Some(&path)
            || self.finding_paths.values().any(|active| active == &path)
            || !older_than(&path, RETENTION)
            || !matches_cache(&path, kind)
        {
            return false;
        }
        // Another process may have replaced or refreshed the entry while
        // we checked its contents.
        older_than(&path, RETENTION) && fs::remove_file(path).is_ok()
    }
}

fn older_than(path: &Path, age: Duration) -> bool {
    fs::symlink_metadata(path)
        .ok()
        .filter(|metadata| metadata.is_file())
        .and_then(|metadata| metadata.modified().ok())
        .and_then(|modified| modified.elapsed().ok())
        .is_some_and(|elapsed| elapsed >= age)
}

fn start_pass(path: &Path) -> Option<(File, usize)> {
    match File::create_new(path) {
        Ok(marker) => return Some((marker, 0)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(_) => return None,
    }
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > 32 {
        return None;
    }
    // A pending batch still needs to resume if scans are days apart.
    if metadata.len() == 0 && metadata.modified().ok()?.elapsed().ok()? < DAY {
        return None;
    }
    let mut marker = File::options().read(true).write(true).open(path).ok()?;
    let mut state = String::new();
    (&mut marker).take(33).read_to_string(&mut state).ok()?;
    let offset = if state.is_empty() {
        0
    } else {
        state.strip_prefix("resume:")?.parse().ok()?
    };
    marker.rewind().ok()?;
    marker.set_len(0).ok()?;
    marker.set_modified(SystemTime::now()).ok()?;
    Some((marker, offset))
}

// Filesystems need not track access times. Update the modification time on
// successful reads, at most once per day, without rewriting the payload.
pub(super) fn refresh(path: &Path) {
    if older_than(path, DAY) {
        let _ = File::options()
            .write(true)
            .open(path)
            .and_then(|file| file.set_modified(SystemTime::now()));
    }
}

fn entry_kind(name: &str) -> Option<&str> {
    let (kind, key) = name.strip_suffix(".json")?.split_once('-')?;
    (matches!(kind, "graph" | "findings")
        && key.len() == 64
        && key
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')))
    .then_some(kind)
}

// A custom directory can contain unrelated files. Check the envelope without
// materializing the potentially large graph or findings in memory.
fn matches_cache(path: &Path, kind: &str) -> bool {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Envelope {
        kind: String,
        schema_version: u64,
        edges: Option<IgnoredAny>,
        entries: Option<IgnoredAny>,
    }

    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(entry) = serde_json::from_reader::<_, Envelope>(BufReader::new(file)) else {
        return false;
    };
    entry.kind == kind
        && match kind {
            "graph" => {
                entry.schema_version <= super::GRAPH_CACHE_SCHEMA_VERSION && entry.edges.is_some()
            }
            "findings" => {
                entry.schema_version <= super::FINDINGS_CACHE_SCHEMA_VERSION
                    && entry.entries.is_some()
            }
            _ => false,
        }
}
