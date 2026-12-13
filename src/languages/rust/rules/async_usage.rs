use super::syntax::{brace_delta, enclosing_block_end, skip_ascii_whitespace, token_at};
use super::{RUST_FUNCTION_DECLARATION, RustFile, finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_async_blocking(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    let mut async_scopes = ASYNC_SCOPE.find_iter(&file.masked);
    let Some(first_scope) = async_scopes.next() else {
        return;
    };
    let mut reported = BTreeSet::new();
    let boundaries = AsyncBlockingBoundaries::new(file);
    for scope in std::iter::once(first_scope).chain(async_scopes) {
        if file.excluded(scope.start()) {
            continue;
        }
        let Some(open) = file.masked[scope.start()..]
            .find('{')
            .map(|offset| scope.start() + offset)
        else {
            continue;
        };
        let Some(close) = file.matching(open, b'{', b'}') else {
            continue;
        };
        let body_start = open + 1;
        for call in BLOCKING_CALL.find_iter(&file.masked[body_start..close]) {
            let absolute = body_start + call.start();
            if !file.excluded(absolute)
                && !boundaries.excludes_call(body_start, absolute)
                && reported.insert(absolute)
            {
                findings.push(finding(
                    "rust-blocking-call-in-async",
                    path,
                    file.line_at(absolute),
                    "known blocking API is called directly from async code",
                ));
            }
        }
    }
}

struct AsyncBlockingBoundaries {
    functions: Vec<(usize, usize)>,
    offloads: Vec<(usize, usize)>,
}

impl AsyncBlockingBoundaries {
    fn new(file: &RustFile<'_>) -> Self {
        let functions = RUST_FUNCTION_DECLARATION
            .find_iter(&file.masked)
            .filter_map(|declaration| {
                let open = declaration.end() + file.masked[declaration.end()..].find('{')?;
                if file.masked[declaration.end()..open].contains(';') {
                    return None;
                }
                Some((open, file.matching(open, b'{', b'}')?))
            })
            .collect();
        Self {
            functions,
            offloads: blocking_offload_ranges(file),
        }
    }

    fn excludes_call(&self, scope_start: usize, offset: usize) -> bool {
        self.functions
            .iter()
            .any(|(start, end)| scope_start <= *start && *start < offset && offset < *end)
            || self
                .offloads
                .iter()
                .any(|(start, end)| scope_start <= *start && *start <= offset && offset < *end)
    }
}

fn blocking_offload_ranges(file: &RustFile<'_>) -> Vec<(usize, usize)> {
    let mut imported = BTreeSet::new();
    for import in OFFLOAD_IMPORT.captures_iter(&file.masked) {
        let whole = import.get(0).unwrap();
        if brace_delta(&file.masked[..whole.start()]) != 0 {
            continue;
        }
        let name = import
            .get(3)
            .or_else(|| import.get(1))
            .or_else(|| import.get(2))
            .unwrap()
            .as_str();
        if !OFFLOAD_SHADOW_BINDING
            .captures_iter(&file.masked)
            .any(|binding| {
                binding
                    .get(1)
                    .or_else(|| binding.get(2))
                    .is_some_and(|bound| bound.as_str() == name)
            })
        {
            imported.insert(name);
        }
    }
    OFFLOAD
        .captures_iter(&file.masked)
        .filter_map(|call| {
            let whole = call.get(0)?;
            if file.masked[..whole.start()]
                .trim_end()
                .ends_with(['.', ':'])
                || call
                    .get(1)
                    .is_some_and(|name| !imported.contains(name.as_str()))
            {
                return None;
            }
            let open = whole.end() - 1;
            let close = file.matching(open, b'(', b')')?;
            let mut argument = skip_ascii_whitespace(&file.masked, open + 1);
            if token_at(&file.masked, argument, "move") {
                argument = skip_ascii_whitespace(&file.masked, argument + 4);
            }
            if !file.masked[argument..].starts_with("||") {
                return None;
            }
            let body = skip_ascii_whitespace(&file.masked, argument + 2);
            let end = if file.masked.as_bytes().get(body) == Some(&b'{') {
                file.matching(body, b'{', b'}')?
            } else {
                close
            };
            Some((body, end))
        })
        .collect()
}

pub(super) fn analyze_sync_lock_across_await(
    path: &str,
    file: &RustFile<'_>,
    findings: &mut Vec<Finding>,
) {
    let parking_lot = PARKING_LOT_MUTEX.is_match(&file.masked);
    let async_bodies = ASYNC_SCOPE
        .find_iter(&file.masked)
        .filter_map(|scope| {
            let open = scope.start() + file.masked[scope.start()..].find('{')?;
            Some((open, file.matching(open, b'{', b'}')?))
        })
        .collect::<Vec<_>>();
    for lock in SYNC_LOCK_GUARD.captures_iter(&file.masked) {
        let whole = lock.get(0).unwrap();
        let absolute = whole.start();
        if file.excluded(absolute) || (!parking_lot && lock.name("poison").is_none()) {
            continue;
        }
        let Some((open, _)) = async_bodies
            .iter()
            .rev()
            .find(|(open, close)| *open < absolute && absolute < *close)
        else {
            continue;
        };
        let guard = &lock["guard"];
        if guard_suspends(file, &async_bodies, *open, absolute, whole.end(), guard) {
            findings.push(finding(
                "rust-sync-lock-across-await",
                path,
                file.line_at(absolute),
                &format!("synchronous lock guard `{guard}` remains in scope across await"),
            ));
        }
    }
}

fn guard_suspends(
    file: &RustFile<'_>,
    async_bodies: &[(usize, usize)],
    scope_open: usize,
    binding: usize,
    search_start: usize,
    guard: &str,
) -> bool {
    let Some(block_end) = enclosing_rust_block_end(file, scope_open, binding) else {
        return false;
    };
    let Some(awaited) = AWAIT_POINT
        .find_iter(&file.masked[search_start..block_end])
        .find(|awaited| {
            let offset = search_start + awaited.start();
            !async_bodies
                .iter()
                .any(|(open, close)| binding < *open && *open < offset && offset < *close)
        })
    else {
        return false;
    };
    let await_offset = search_start + awaited.start();
    !EXPLICIT_GUARD_DROP
        .captures_iter(&file.masked[search_start..await_offset])
        .any(|dropped| &dropped["guard"] == guard)
}

fn enclosing_rust_block_end(
    file: &RustFile<'_>,
    scope_open: usize,
    offset: usize,
) -> Option<usize> {
    enclosing_block_end(&file.masked, scope_open, offset)
}

pub(super) fn analyze_unbounded_channels(
    path: &str,
    file: &RustFile<'_>,
    findings: &mut Vec<Finding>,
) {
    for matched in UNBOUNDED_CHANNEL.find_iter(&file.masked) {
        if !file.excluded(matched.start()) {
            findings.push(finding(
                "rust-unbounded-channel",
                path,
                file.line_at(matched.start()),
                "unbounded channel permits unlimited queued messages",
            ));
        }
    }
}

static ASYNC_SCOPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\basync\s+(?:move\s+)?(?:fn\s+[A-Za-z_]\w*[^;{]*|)\{").unwrap()
});

static BLOCKING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:std::thread::sleep|reqwest::blocking(?:::[A-Za-z_]\w*)?|std::fs::(?:read|read_to_string|write|copy|create_dir|create_dir_all|remove_file|remove_dir|remove_dir_all|rename)|std::process::Command::new)\s*\(").unwrap()
});

static OFFLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:tokio::task::spawn_blocking|async_std::task::spawn_blocking|smol::unblock|(?:deno_core::unsync|deno_unsync)::spawn_blocking|(?:[A-Za-z_]\w*::)*asyncify|([A-Za-z_]\w*))\s*\(",
    )
    .unwrap()
});

static OFFLOAD_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\buse\s+(?:(?:tokio::task|async_std::task|deno_core::unsync|deno_unsync)::(spawn_blocking)|smol::(unblock))(?:\s+as\s+([A-Za-z_]\w*))?\s*;").unwrap()
});

static OFFLOAD_SHADOW_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:let\s+(?:mut\s+)?|fn\s+)([A-Za-z_]\w*)\b|\b([A-Za-z_]\w*)\s*:[^:]").unwrap()
});

static EXPLICIT_GUARD_DROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:std::mem::)?drop\s*\(\s*(?P<guard>[A-Za-z_]\w*)\s*\)").unwrap()
});

static SYNC_LOCK_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\blet\s+(?:mut\s+)?(?P<guard>[A-Za-z_]\w*)\s*=\s*[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\s*\.\s*lock\s*\(\s*\)\s*(?:\.\s*(?P<poison>unwrap|expect)\s*\([^;]*?\))?\s*;",
    )
    .unwrap()
});

static PARKING_LOT_MUTEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:use\s+)?parking_lot(?:::|\b)").unwrap());

static AWAIT_POINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.await\b").unwrap());

static UNBOUNDED_CHANNEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:tokio::sync::mpsc::unbounded_channel|async_channel::unbounded|crossbeam_channel::unbounded|std::sync::mpsc::channel)\s*(?:::<[^;{}()]*>)?\s*\(").unwrap()
});
