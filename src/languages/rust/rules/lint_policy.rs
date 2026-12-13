use super::syntax::{brace_delta, enclosing_block_end, matching_delimiter, skip_ascii_whitespace};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn file_allows_rule(source: &str, allowed_lints: &[&str]) -> bool {
    if allowed_lints.is_empty() {
        return false;
    }
    CRATE_ALLOW.captures_iter(source).any(|capture| {
        let attribute = capture.get(0).unwrap();
        brace_delta(&source[..attribute.start()]) == 0
            && allowed_lints
                .iter()
                .any(|lint| lint_list_contains(&capture[1], lint))
    })
}

pub(super) fn attributed_allowed_ranges(
    masked: &str,
    allowed_lints: &[&str],
) -> Vec<(usize, usize)> {
    attributed_policy_ranges(masked, allowed_lints, &[&ITEM_ALLOW, &CRATE_ALLOW])
}

pub(super) fn attributed_policy_ranges(
    masked: &str,
    allowed_lints: &[&str],
    patterns: &[&Regex],
) -> Vec<(usize, usize)> {
    let mut result = Vec::new();
    if allowed_lints.is_empty() {
        return result;
    }
    for capture in patterns
        .iter()
        .flat_map(|pattern| pattern.captures_iter(masked))
    {
        if !allowed_lints
            .iter()
            .any(|lint| lint_list_contains(&capture[1], lint))
        {
            continue;
        }
        let attribute = capture.get(0).unwrap();
        let mut cursor = skip_ascii_whitespace(masked, attribute.end());
        while masked[cursor..].starts_with("#[") {
            let Some(close) = matching_delimiter(masked, cursor + 1, b'[', b']') else {
                break;
            };
            cursor = skip_ascii_whitespace(masked, close + 1);
        }
        let end = if attribute.as_str().starts_with("#!") {
            enclosing_block_end(masked, 0, attribute.start()).unwrap_or(masked.len())
        } else if let Some(end) = attributed_item_end(masked, cursor) {
            end
        } else {
            continue;
        };
        result.push((attribute.start(), end));
    }
    result
}

pub(super) fn lint_list_contains(list: &str, lint: &str) -> bool {
    list.split(|character: char| character == ',' || character.is_whitespace())
        .any(|candidate| candidate == lint)
}

fn attributed_item_end(masked: &str, mut cursor: usize) -> Option<usize> {
    while let Some(byte) = masked.as_bytes().get(cursor) {
        match byte {
            b'(' => cursor = matching_delimiter(masked, cursor, b'(', b')')? + 1,
            b'[' => cursor = matching_delimiter(masked, cursor, b'[', b']')? + 1,
            b'{' => return matching_delimiter(masked, cursor, b'{', b'}').map(|end| end + 1),
            b';' => return Some(cursor + 1),
            _ => cursor += 1,
        }
    }
    None
}

static CRATE_ALLOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)#!\s*\[\s*(?:allow|expect)\s*\(([^)]*)\)\s*\]").unwrap());

static ITEM_ALLOW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*\[\s*(?:allow|expect)\s*\(([^)]*)\)\s*\]").unwrap());
