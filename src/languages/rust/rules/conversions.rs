use super::lint_policy::{attributed_allowed_ranges, file_allows_rule};
use super::syntax::{matching_angle_bracket, skip_ascii_whitespace, token_at};
use super::{RustFile, finding};
use crate::findings::Finding;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_impl_into(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    const ALLOWED_LINTS: &[&str] = &["clippy::from_over_into", "from_over_into"];

    if file_allows_rule(&file.masked, ALLOWED_LINTS) {
        return;
    }
    let allowed_ranges = attributed_allowed_ranges(&file.masked, ALLOWED_LINTS);
    for matched in IMPL_KEYWORD.find_iter(&file.masked) {
        let line = file.line_at(matched.start());
        if file.excluded(matched.start())
            || allowed_ranges
                .iter()
                .any(|(start, end)| *start <= matched.start() && matched.start() < *end)
            || !implements_into(&file.masked, matched.end())
        {
            continue;
        }
        findings.push(finding(
            "rust-impl-into-instead-of-from",
            path,
            line,
            "implement From instead; Rust supplies Into automatically",
        ));
    }
}

fn implements_into(source: &str, impl_end: usize) -> bool {
    let mut cursor = skip_ascii_whitespace(source, impl_end);
    if source.as_bytes().get(cursor) == Some(&b'<') {
        let Some(end) = matching_angle_bracket(source, cursor) else {
            return false;
        };
        cursor = skip_ascii_whitespace(source, end + 1);
    }

    if token_at(source, cursor, "std") {
        cursor = skip_ascii_whitespace(source, cursor + 3);
        if !source[cursor..].starts_with("::") {
            return false;
        }
        cursor = skip_ascii_whitespace(source, cursor + 2);
        if !token_at(source, cursor, "convert") {
            return false;
        }
        cursor = skip_ascii_whitespace(source, cursor + 7);
        if !source[cursor..].starts_with("::") {
            return false;
        }
        cursor = skip_ascii_whitespace(source, cursor + 2);
    }

    if !token_at(source, cursor, "Into") {
        return false;
    }
    cursor = skip_ascii_whitespace(source, cursor + 4);
    if source.as_bytes().get(cursor) != Some(&b'<') {
        return false;
    }
    let Some(end) = matching_angle_bracket(source, cursor) else {
        return false;
    };
    cursor = skip_ascii_whitespace(source, end + 1);
    token_at(source, cursor, "for") && impl_header_has_body(source, cursor + 3)
}

fn impl_header_has_body(source: &str, start: usize) -> bool {
    let header = &source[start..];
    let Some(boundary) = header.find(['{', '}', ';']) else {
        return false;
    };
    header.as_bytes()[boundary] == b'{' && !header[..boundary].trim().is_empty()
}

static IMPL_KEYWORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bimpl\b").unwrap());
