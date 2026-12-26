mod guards;

use regex::Regex;
use std::sync::LazyLock;

static ANY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?P<context>:|<|\bas\s+|\btype\s+[\w$]+\s*=)\s*any\b").unwrap());
static ALIAS_LIST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:import|export)\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?(?:\{[^{}]*|\*)$").unwrap()
});

pub(super) fn uses_explicit_any(line: &str, previous: &[&str]) -> bool {
    line.contains("any")
        && ANY.captures_iter(line).any(|capture| {
            let Some(token) = capture.get(0) else {
                return false;
            };
            let suffix = &line[token.end()..];
            if suffix.starts_with('$') {
                return false;
            }
            let tail = suffix.trim_start();
            match capture["context"].trim() {
                "<" => tail.starts_with(['>', ',', '[', '&', '|']),
                ":" => !tail.starts_with(['(', '.', '?']),
                "as" => !module_alias(&line[..token.start()], previous),
                _ => true,
            }
        })
}

// Import and export lists can span lines. Stop at a statement or block
// boundary so a preceding declaration cannot suppress a later cast.
fn module_alias(prefix: &str, previous: &[&str]) -> bool {
    for part in std::iter::once(prefix).chain(previous.iter().rev().copied()) {
        if ALIAS_LIST.is_match(part.trim_end()) {
            return true;
        }
        if part.contains(['{', '}', ';', '=', '(', ')']) {
            break;
        }
    }
    false
}

static ASSERTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([\w$]+|[)\]}])!\s*(?:[.);,}\](\[]|$)").unwrap());
pub(super) fn uses_non_null_assertion(line: &str, previous: &[&str], tsx: bool) -> bool {
    line.contains('!')
        && ASSERTION.captures_iter(line).any(|capture| {
            let Some(value) = capture.get(1) else {
                return false;
            };
            let prefix = &line[..value.start()];
            if tsx && looks_like_prose(prefix, value.as_str(), &line[value.end() + 1..], previous) {
                return false;
            }
            !matches!(
                value.as_str(),
                "return" | "throw" | "yield" | "void" | "typeof" | "await" | "case"
            ) && !guards::checked_read(&line[..value.end()], previous)
        })
}

// A bare word followed by punctuation in TSX may be rendered text.
// Require expression evidence for ambiguous line endings and prose.
fn looks_like_prose(prefix: &str, value: &str, tail: &str, previous: &[&str]) -> bool {
    if matches!(value, ")" | "]") || tail.starts_with(['.', '[', '(', '}']) {
        return false;
    }
    if value == "}" {
        return true;
    }
    let before = prefix.trim_end();
    if before.is_empty() {
        return (tail.trim().is_empty() || tail.starts_with(','))
            && !previous
                .last()
                .is_some_and(|s| s.trim_end().ends_with(['(', '[', ',', '=', ':', '?']));
    }
    if before.ends_with('>') {
        return !before.ends_with("=>");
    }
    !before.ends_with([
        '.', '=', '(', '[', '{', ':', ',', '?', '+', '-', '*', '/', '&', '|',
    ]) && !matches!(
        before.split_whitespace().next_back(),
        Some("return" | "throw" | "yield" | "await")
    )
}
