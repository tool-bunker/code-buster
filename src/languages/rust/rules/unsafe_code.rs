use super::lexical::scan_rust;
use super::lint_policy::{
    attributed_allowed_ranges, attributed_policy_ranges, file_allows_rule, lint_list_contains,
};
use super::syntax::brace_delta;
use super::{RustFile, finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const UNSAFE_DOCUMENTATION_LINTS: &[&str] = &[
    "clippy::undocumented_unsafe_blocks",
    "undocumented_unsafe_blocks",
];

pub(super) fn inherited_unsafe_policy_files(
    sources: &BTreeMap<String, String>,
) -> BTreeSet<String> {
    let mut inherited = BTreeSet::new();
    for (path, source) in sources {
        let (directory, name) = path.rsplit_once('/').unwrap_or(("", path.as_str()));
        if !matches!(name, "lib.rs" | "main.rs") || !source.contains("undocumented_unsafe_blocks") {
            continue;
        }
        let sibling = if name == "lib.rs" {
            "main.rs"
        } else {
            "lib.rs"
        };
        if sources.contains_key(&module_candidate(directory, sibling)) {
            continue;
        }
        let masked = scan_rust(source).0;
        if file_allows_rule(&masked, UNSAFE_DOCUMENTATION_LINTS)
            && !file_denies_unsafe_policy(&masked)
        {
            inherit_unsafe_module_policy(sources, path, &masked, &mut inherited);
        }
    }
    inherited
}

fn inherit_unsafe_module_policy(
    sources: &BTreeMap<String, String>,
    path: &str,
    masked: &str,
    inherited: &mut BTreeSet<String>,
) {
    if CUSTOM_MODULE_PATH.is_match(masked) {
        return;
    }
    let base = rust_module_directory(path);
    let mut previous = 0;
    let mut depth = 0;
    let denied_ranges = denied_unsafe_ranges(masked);
    for capture in OUT_OF_LINE_MODULE.captures_iter(masked) {
        let declaration = capture.get(0).unwrap();
        depth += brace_delta(&masked[previous..declaration.start()]);
        previous = declaration.end();
        if depth != 0
            || denied_ranges
                .iter()
                .any(|(start, end)| *start <= declaration.start() && declaration.start() < *end)
        {
            continue;
        }
        let module = &capture[1];
        let flat = module_candidate(base, &format!("{module}.rs"));
        let nested = module_candidate(base, &format!("{module}/mod.rs"));
        let child = match (sources.contains_key(&flat), sources.contains_key(&nested)) {
            (true, false) => flat,
            (false, true) => nested,
            _ => continue,
        };
        let child_masked = scan_rust(&sources[&child]).0;
        if !file_denies_unsafe_policy(&child_masked) && inherited.insert(child.clone()) {
            inherit_unsafe_module_policy(sources, &child, &child_masked, inherited);
        }
    }
}

fn rust_module_directory(path: &str) -> &str {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        directory
    } else {
        path.strip_suffix(".rs").unwrap_or(directory)
    }
}

fn module_candidate(directory: &str, relative: &str) -> String {
    if directory.is_empty() {
        relative.to_owned()
    } else {
        format!("{directory}/{relative}")
    }
}

fn file_denies_unsafe_policy(masked: &str) -> bool {
    UNSAFE_POLICY_DENY.captures_iter(masked).any(|capture| {
        let attribute = capture.get(0).unwrap();
        attribute.as_str().starts_with("#!")
            && brace_delta(&masked[..attribute.start()]) == 0
            && UNSAFE_DOCUMENTATION_LINTS
                .iter()
                .any(|lint| lint_list_contains(&capture[1], lint))
    })
}

fn denied_unsafe_ranges(masked: &str) -> Vec<(usize, usize)> {
    attributed_policy_ranges(masked, UNSAFE_DOCUMENTATION_LINTS, &[&UNSAFE_POLICY_DENY])
}

struct UnsafeDocumentationPolicy {
    file_allowed: bool,
    allowed: Vec<(usize, usize)>,
    denied: Vec<(usize, usize)>,
}

impl UnsafeDocumentationPolicy {
    fn new(masked: &str, inherited_policy: bool) -> Self {
        let file_allowed = inherited_policy || file_allows_rule(masked, UNSAFE_DOCUMENTATION_LINTS);
        Self {
            file_allowed,
            allowed: if file_allowed {
                Vec::new()
            } else {
                attributed_allowed_ranges(masked, UNSAFE_DOCUMENTATION_LINTS)
            },
            denied: denied_unsafe_ranges(masked),
        }
    }

    fn allows(&self, offset: usize) -> bool {
        if self
            .denied
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
        {
            return false;
        }
        self.file_allowed
            || self
                .allowed
                .iter()
                .any(|(start, end)| *start <= offset && offset < *end)
    }
}

pub(super) fn analyze_unsafe_blocks(
    path: &str,
    file: &RustFile<'_>,
    inherited_policy: bool,
    findings: &mut Vec<Finding>,
) {
    let policy = UnsafeDocumentationPolicy::new(&file.masked, inherited_policy);
    if policy.file_allowed && policy.denied.is_empty() {
        return;
    }
    for matched in UNSAFE_BLOCK.find_iter(&file.masked) {
        let Some(open) = file.masked[matched.start()..]
            .find('{')
            .map(|offset| matched.start() + offset)
        else {
            continue;
        };
        if file.excluded(matched.start())
            || policy.allows(matched.start())
            || file.has_safety_rationale(matched.start(), open)
        {
            continue;
        }
        findings.push(finding(
            "rust-undocumented-unsafe-block",
            path,
            file.line_at(matched.start()),
            "unsafe block has no attached SAFETY rationale",
        ));
    }
}

pub(super) fn analyze_static_mut(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    for matched in STATIC_MUT.find_iter(&file.masked) {
        if matched.start() > 0 && file.masked.as_bytes()[matched.start() - 1] == b'\'' {
            continue;
        }
        if !file.excluded(matched.start()) {
            findings.push(finding(
                "rust-static-mut",
                path,
                file.line_at(matched.start()),
                "mutable static requires unsafe synchronization discipline",
            ));
        }
    }
}

pub(super) fn analyze_raw_ownership(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    for matched in RAW_OWNERSHIP.find_iter(&file.masked) {
        if !file.excluded(matched.start())
            && standard_ownership_path(&file.masked, matched.start())
            && !ownership_roundtrip_is_invariant(file, matched.start(), matched.end() - 1)
        {
            findings.push(finding(
                "rust-raw-ownership-reconstruction",
                path,
                file.line_at(matched.start()),
                "raw pointer is converted back into an owning Rust value",
            ));
        }
    }
}

fn standard_ownership_path(masked: &str, start: usize) -> bool {
    let prefix = masked[..start].trim_end();
    !prefix.ends_with("::")
        || prefix.strip_suffix("::").is_some_and(|path| {
            path.trim_end()
                .as_bytes()
                .last()
                .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
        })
}

fn ownership_roundtrip_is_invariant(file: &RustFile<'_>, start: usize, open: usize) -> bool {
    let Some(close) = file.matching(open, b'(', b')') else {
        return false;
    };
    let owner = file.masked[start..open].rsplit("::").nth(1).unwrap_or("");
    let argument = &file.masked[open + 1..close];
    let Some(origin) = RAW_ORIGIN.captures(argument) else {
        return false;
    };
    if origin.get(1).unwrap().as_str() != owner {
        return false;
    }
    let origin_open = open + 1 + origin.get(0).unwrap().end() - 1;
    let Some(origin_close) = file.matching(origin_open, b'(', b')') else {
        return false;
    };
    if origin_close >= close {
        return false;
    }
    let conversion = file.masked[origin_close + 1..close].trim();
    if conversion.is_empty() || OWNERSHIP_UNSIZING_CAST.is_match(conversion) {
        // The same owner consumes its own fresh pointer exactly once. A direct
        // trait-object cast is a compiler-checked unsizing coercion, not a
        // reinterpretation of an unrelated concrete allocation layout.
        return true;
    }
    OWNERSHIP_POINTER_CAST.is_match(conversion)
        && enclosing_unsafe_rationale(file, start)
            .is_some_and(|rationale| TRANSPARENT_LAYOUT.is_match(rationale))
}

fn enclosing_unsafe_rationale<'a>(file: &'a RustFile<'_>, offset: usize) -> Option<&'a str> {
    let matched = UNSAFE_BLOCK
        .find_iter(&file.masked[..offset])
        .filter(|matched| {
            file.matching(matched.end() - 1, b'{', b'}')
                .is_some_and(|close| offset < close)
        })
        .last()?;
    file.safety_rationale(matched.start(), matched.end() - 1)
}

pub(super) fn analyze_manual_send_sync(
    path: &str,
    file: &RustFile<'_>,
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    let mut documented_pair = None::<(String, usize)>;
    for capture in MANUAL_SEND_SYNC.captures_iter(&file.masked) {
        let (Some(matched), Some(safety_trait), Some(type_name)) =
            (capture.get(0), capture.get(1), capture.get(2))
        else {
            continue;
        };
        if file.excluded(matched.start()) {
            continue;
        }
        let open = file.masked[matched.end()..]
            .find('{')
            .map_or(file.masked.len(), |offset| matched.end() + offset);
        let close = file
            .matching(open, b'{', b'}')
            .map_or(open, |offset| offset + 1);
        let type_name = type_name.as_str();
        if file.has_safety_rationale(matched.start(), open) {
            documented_pair = Some((type_name.to_owned(), close));
            continue;
        }
        let paired = documented_pair.take().is_some_and(|(documented, end)| {
            documented == type_name && file.masked[end..matched.start()].trim().is_empty()
        });
        if paired || !reported.insert(type_name.to_owned()) {
            continue;
        }
        findings.push(finding(
            "rust-manual-send-sync-impl",
            path,
            file.line_at(matched.start()),
            &format!(
                "manual {} implementation has no attached SAFETY rationale",
                safety_trait.as_str()
            ),
        ));
    }
}

static OUT_OF_LINE_MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+(?:r#)?([A-Za-z_]\w*)\s*;").unwrap());

static CUSTOM_MODULE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*\[\s*(?:path\b|cfg_attr\s*\([^]]*\bpath\b)").unwrap());

static UNSAFE_POLICY_DENY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*!?\s*\[\s*(?:deny|forbid)\s*\(([^)]*)\)\s*\]").unwrap());

static UNSAFE_BLOCK: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bunsafe\s*\{").unwrap());

static STATIC_MUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bstatic\s+mut\s+[A-Za-z_]\w*").unwrap());

static RAW_OWNERSHIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:std|alloc)::(?:boxed::Box|vec::Vec|string::String|ffi::CString|rc::Rc|sync::Arc)|Box|Vec|String|CString|Rc|Arc)::from_raw(?:_parts)?\s*\(").unwrap()
});

static RAW_ORIGIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:std|alloc)::(?:boxed|rc|sync)::)?(Box|Rc|Arc)::into_raw\s*\(").unwrap()
});

static OWNERSHIP_POINTER_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:as\s+\*(?:mut|const)\s+[A-Za-z_\[\]][A-Za-z0-9_:<>,\[\];\s]*|\.\s*cast\s*(?:::\s*<[^(){}]+>)?\s*\(\s*\))?\s*$").unwrap()
});

static OWNERSHIP_UNSIZING_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^as\s+\*(?:mut|const)\s+(?:dyn\s+[A-Za-z_][A-Za-z0-9_:<>+,'()\s]*|\(\s*dyn\s+[A-Za-z_][A-Za-z0-9_:<>+,'()\s]*\))$").unwrap()
});

static TRANSPARENT_LAYOUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:transparent\s+wrapper|repr\s*\(\s*transparent\s*\))").unwrap()
});

static MANUAL_SEND_SYNC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\bunsafe\s+impl(?:\s*<[^>{}]*>)?[^{};]*?\b(Send|Sync)\s+for\s+([A-Za-z_]\w*)")
        .unwrap()
});
