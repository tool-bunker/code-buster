use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::super::syntax::{
    is_static_string_literal, matching_delimiter, split_top_level, stays_in_block,
};
use super::super::{JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIERS};

static MAP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{\s*([\w$]+)\.map\(\s*\(\s*([\w$]+)\s*\)\s*=>\s*\(").unwrap());
static DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*const\s+([\w$]+)\s*=\s*\[").unwrap());
static FIELD_READ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:\.[\w$]+)+\s*\}").unwrap());

pub(super) fn is_literal_field(source: &str, code: &str, payload: Range<usize>) -> bool {
    let Some((item, field)) = source[payload.clone()].split_once('.') else {
        return false;
    };
    if !JAVASCRIPT_IDENTIFIER.is_match(field) || !JAVASCRIPT_IDENTIFIER.is_match(item) {
        return false;
    }
    let Some(callback) = MAP.captures_iter(&code[..payload.start]).last() else {
        return false;
    };
    let (Some(call), Some(list)) = (callback.get(0), callback.get(1)) else {
        return false;
    };
    &callback[2] == item
        && read_only_item(code, call.end() - 1, item, payload)
        && literal_list(source, code, list, field)
}

// Apart from the sink, only accept simple JSX reads such as {row.title}.
// Passing the row itself to another function can expose it to mutation.
fn read_only_item(code: &str, open: usize, item: &str, payload: Range<usize>) -> bool {
    let Some(end) = matching_delimiter(code, open, b'(', b')') else {
        return false;
    };
    if end < payload.end {
        return false;
    }
    let body = &code[open..end];
    JAVASCRIPT_IDENTIFIERS
        .find_iter(body)
        .filter(|token| token.as_str() == item)
        .all(|token| {
            open + token.start() == payload.start
                || (body[..token.start()].trim_end().ends_with('{')
                    && FIELD_READ.is_match(&body[token.end()..]))
        })
}

fn literal_list(source: &str, code: &str, list: regex::Match<'_>, field: &str) -> bool {
    let Some(binding) = DECLARATION
        .captures_iter(&code[..list.start()])
        .find(|c| &c[1] == list.as_str())
    else {
        return false;
    };
    let (Some(declaration), Some(name)) = (binding.get(0), binding.get(1)) else {
        return false;
    };
    // Reject aliases, writes, shadowing and references outside this map.
    if JAVASCRIPT_IDENTIFIERS.find_iter(code).any(|t| {
        t.as_str() == list.as_str() && t.start() != name.start() && t.start() != list.start()
    }) {
        return false;
    }
    let start = declaration.end();
    let Some(close) = matching_delimiter(&code[..list.start()], start - 1, b'[', b']') else {
        return false;
    };
    let between = &code[close + 1..list.start()];
    if !between.trim_start().starts_with(';') || !stays_in_block(between.chars()) {
        return false;
    }
    split_top_level(&source[start..close]).is_some_and(|rows| {
        !rows.is_empty() && rows.iter().all(|row| literal_record(row, Some(field)))
    })
}

// Allow one level of nested static metadata alongside the string field.
// Spreads, computed keys and duplicate target fields invalidate the proof.
fn literal_record(text: &str, required: Option<&str>) -> bool {
    let Some(fields) = text
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .and_then(split_top_level)
    else {
        return false;
    };
    let mut found = required.is_none();
    for field in fields {
        let Some((key, value)) = field.split_once(':') else {
            return false;
        };
        let key = key.trim();
        if !JAVASCRIPT_IDENTIFIER.is_match(key) {
            return false;
        }
        if Some(key) == required {
            if found || !is_static_string_literal(value) {
                return false;
            }
            found = true;
        } else if !is_static_string_literal(value)
            && (required.is_none() || !literal_record(value.trim(), None))
        {
            return false;
        }
    }
    found
}
