use super::{TempDirectory, run_summary};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

const DAY: Duration = Duration::from_secs(86_400);
const MARKER: &str = ".cb-prune-v1";
const GRAPH: &[u8] =
    br#"{"schemaVersion":6,"kind":"graph","edges":{},"cycleEdges":{},"dependencyLines":{}}"#;

fn age(path: &Path, days: u32) {
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - DAY * days)
        .unwrap();
}

fn scan(root: &TempDirectory, cache: &TempDirectory) -> serde_json::Value {
    let output = run_summary(
        &root.path,
        &[
            "--format",
            "json",
            "--verbose",
            "--cache-dir",
            cache.path.to_str().unwrap(),
        ],
    );
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn cache_pruning_preserves_hits_and_runs_once_per_day() {
    let root = TempDirectory::new("pruning-root");
    let cache = TempDirectory::new("pruning-cache");
    root.write("main.js", b"import './b';");
    root.write("b.js", b"import './main';");
    let first = scan(&root, &cache);
    let stale = format!("graph-{}.json", "a".repeat(64));
    cache.write(&stale, GRAPH);
    age(&cache.path.join(&stale), 31);
    scan(&root, &cache);
    assert!(cache.path.join(&stale).exists());

    let mut active = Vec::new();
    for entry in fs::read_dir(&cache.path).unwrap().flatten() {
        let path = entry.path();
        age(&path, 31);
        if path != cache.path.join(&stale)
            && entry
                .file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("graph-") || name.starts_with("findings-"))
        {
            active.push(path);
        }
    }
    let warm = scan(&root, &cache);
    assert_eq!(
        warm["manifest"]["cache"],
        serde_json::json!({"graphHit":true,"findingsHit":true})
    );
    assert_eq!(warm["findings"], first["findings"]);
    assert!(!cache.path.join(&stale).exists());
    assert_eq!(active.len(), 2);
    for path in active {
        assert!(
            path.metadata()
                .unwrap()
                .modified()
                .unwrap()
                .elapsed()
                .unwrap()
                < DAY
        );
    }
}

#[test]
fn cache_pruning_only_expires_recognized_old_regular_files() {
    let root = TempDirectory::new("pruning-root");
    let cache = TempDirectory::new("pruning-cache");
    root.write("main.js", b"export const value = 42;");
    let key = "b".repeat(64);
    let findings = format!("findings-{key}.json");
    cache.write(
        &findings,
        br#"{"schemaVersion":5,"kind":"findings","entries":[]}"#,
    );
    age(&cache.path.join(&findings), 31);
    let keep = [
        (format!("graph-{key}.json"), GRAPH, 29),
        (format!("graph-{}.json", "c".repeat(64)), b"unrelated", 31),
        (format!("findings-{}.json", "d".repeat(64)), GRAPH, 31),
        (format!("graph-{key}.json.42.tmp"), GRAPH, 31),
        (format!("nested/graph-{key}.json"), GRAPH, 31),
        ("graph-short.json".to_owned(), GRAPH, 31),
    ];
    for (name, bytes, days) in &keep {
        cache.write(name, bytes);
        age(&cache.path.join(name), *days);
    }
    #[cfg(unix)]
    let link = cache.path.join(format!("graph-{}.json", "e".repeat(64)));
    #[cfg(unix)]
    std::os::unix::fs::symlink(cache.path.join("graph-short.json"), &link).unwrap();
    scan(&root, &cache);
    assert!(!cache.path.join(findings).exists());
    for (name, bytes, _) in keep {
        assert_eq!(fs::read(cache.path.join(name)).unwrap(), bytes);
    }
    #[cfg(unix)]
    assert!(link.is_symlink());
}

#[test]
fn cache_pruning_resumes_backlogs_then_returns_to_daily_checks() {
    let root = TempDirectory::new("pruning-root");
    let cache = TempDirectory::new("pruning-cache");
    root.write("a.js", b"import './b';");
    root.write("b.js", b"import './a';");
    let first = scan(&root, &cache);
    let marker = cache.path.join(MARKER);
    age(&marker, 2);
    let mut stale = Vec::new();
    for index in 0..73 {
        let name = format!("graph-{index:064x}.json");
        cache.write(&name, GRAPH);
        let path = cache.path.join(name);
        age(&path, 31);
        stale.push(path);
    }

    for _ in 0..100 {
        let before = stale.len();
        let warm = scan(&root, &cache);
        assert_eq!(
            warm["manifest"]["cache"],
            serde_json::json!({"graphHit":true,"findingsHit":true})
        );
        assert_eq!(warm["findings"], first["findings"]);
        stale.retain(|path| path.exists());
        assert!(before - stale.len() <= 32);
        if fs::read(&marker).unwrap().is_empty() {
            break;
        }
        if stale.len() > 32 {
            age(&marker, 2);
        }
    }
    assert!(stale.is_empty());
    assert!(fs::read(&marker).unwrap().is_empty());
    let name = format!("graph-{}.json", "d".repeat(64));
    cache.write(&name, GRAPH);
    age(&cache.path.join(&name), 31);
    scan(&root, &cache);
    assert!(cache.path.join(name).exists());
}

#[test]
fn cache_pruning_leaves_unrecognized_marker_contents_alone() {
    let root = TempDirectory::new("pruning-root");
    let cache = TempDirectory::new("pruning-cache");
    root.write("main.js", b"export const value = 42;");
    cache.write(MARKER, b"unrelated");
    age(&cache.path.join(MARKER), 31);
    scan(&root, &cache);
    assert_eq!(fs::read(cache.path.join(MARKER)).unwrap(), b"unrelated");
}
