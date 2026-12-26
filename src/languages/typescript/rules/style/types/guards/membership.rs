use super::{OUTER_CONTROL, RETURN};
use crate::languages::typescript::rules::syntax::{matching_block_close, stays_in_block};
use regex::Regex;
use std::sync::LazyLock;

// Masked string keys are indistinguishable. Require a simple identifier
// on both sides, with no deferred work or earlier calls in the read.
static GET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:const|let|var)\s+[\w$]+\s*=\s*|return\s+)?(?:[\w$]+\(\s*)?([\w$]+)\.get\(\s*([\w$]+)\s*\)$"
    ).unwrap()
});
static HAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^if\s*\(\s*(!?)\s*([\w$]+)\.has\(\s*([\w$]+)\s*\)\s*\)\s*(.*)$").unwrap()
});
static KEYS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^for\s*\(\s*const\s+([\w$]+)\s+of\s+([\w$]+)\.keys\(\)\s*\)\s*\{$").unwrap()
});
static INITIALIZE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([\w$]+)\.set\(\s*([\w$]+)\s*,\s*\[\s*\]\s*\)\s*;?$").unwrap());

pub(super) fn checked_lookup(expression: &str, previous: &[&str]) -> bool {
    if !expression.contains(".get(") {
        return false;
    }
    let Some(read) = GET.captures(expression) else {
        return false;
    };
    let mut prior = previous
        .iter()
        .enumerate()
        .rev()
        .map(|(i, line)| (i, line.trim()))
        .filter(|(_, line)| !line.is_empty());
    let Some((mut i, mut line)) = prior.next() else {
        return false;
    };
    let braced_exit = line == "}";
    if braced_exit {
        if !prior.next().is_some_and(|(_, body)| RETURN.is_match(body)) {
            return false;
        }
        let Some(open) = prior.next() else {
            return false;
        };
        (i, line) = open;
    }
    let nested = prior
        .next()
        .is_some_and(|(_, outer)| OUTER_CONTROL.is_match(outer));
    membership_guard(line, &read[1], &read[2], braced_exit, nested)
        && non_null_map(&read[1], &previous[..i])
}

fn membership_guard(line: &str, map: &str, key: &str, braced_exit: bool, nested: bool) -> bool {
    let Some(test) = HAS.captures(line) else {
        return !braced_exit
            && KEYS
                .captures(line)
                .is_some_and(|c| &c[1] == key && &c[2] == map);
    };
    if &test[2] != map || &test[3] != key {
        return false;
    }
    match (&test[1], &test[4], braced_exit) {
        ("", "{", false) => true,
        ("!", "{", true) => !nested,
        ("!", body, false) if !nested => establishes_entry(body, map, key),
        _ => false,
    }
}

fn establishes_entry(body: &str, map: &str, key: &str) -> bool {
    RETURN.is_match(body)
        || INITIALIZE
            .captures(body)
            .is_some_and(|c| &c[1] == map && &c[2] == key)
}

static MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^const\s+([\w$]+)\s*(?::\s*Map<[^,<>]+,\s*([^<>]+)>\s*=\s*new\s+Map|=\s*new\s+Map<[^,<>]+,\s*([^<>]+)>)\(\s*\)\s*;?$"
    ).unwrap()
});
static MAP_PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:export\s+)?function\s+[\w$]+\(\s*([\w$]+)\s*:\s*(?:Readonly)?Map<[^,<>]+,\s*([^<>]+)>\s*(?:,\s*[\w$]+\s*:\s*[\w$]+)?\s*\)\s*\{$"
    ).unwrap()
});
static ARRAY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:[\w$]+|\[[\w$,\s]+\])\[\]$").unwrap());

// Stop at the nearest mention, including parameter shadowing, and reject
// declarations in blocks that have already ended.
fn non_null_map(map: &str, before: &[&str]) -> bool {
    let start = before.len().saturating_sub(32);
    let Some(offset) = before[start..].iter().rposition(|line| {
        line.split(|c: char| !c.is_alphanumeric() && !matches!(c, '_' | '$'))
            .any(|word| word == map)
    }) else {
        return false;
    };
    let index = start + offset;
    let declaration = before[index].trim();
    let Some(binding) = MAP
        .captures(declaration)
        .or_else(|| MAP_PARAMETER.captures(declaration))
    else {
        return false;
    };
    if &binding[1] != map
        || !stays_in_block(before[index + 1..].iter().flat_map(|line| line.chars()))
    {
        return false;
    }
    let Some(value) = binding.get(2).or_else(|| binding.get(3)) else {
        return false;
    };
    let ty = value.as_str().trim();
    matches!(
        ty,
        "string" | "number" | "boolean" | "bigint" | "symbol" | "object"
    ) || ARRAY.is_match(ty)
        || object_alias(ty, &before[..index])
}

// Require the entire alias to be an object. A trailing union can restore
// nullability even when all of the object's fields are required.
fn object_alias(ty: &str, lines: &[&str]) -> bool {
    let prefix = format!("type {ty} ");
    let window = &lines[lines.len().saturating_sub(96)..];
    let Some(index) = window
        .iter()
        .rposition(|s| s.trim_start().starts_with(&prefix))
    else {
        return false;
    };
    // A type parameter can hide an outer alias of the same name.
    if window[index + 1..]
        .iter()
        .any(|line| line.contains('<') && line.contains(ty))
    {
        return false;
    }
    let Some(first) = window[index]
        .strip_prefix(&prefix)
        .and_then(|s| s.trim_start().strip_prefix('='))
    else {
        return false;
    };
    let body = std::iter::once(first.trim_start())
        .chain(window[index + 1..].iter().copied())
        .collect::<Vec<_>>()
        .join("\n");
    matching_block_close(&body, 0).is_some_and(|end| body[end + 1..].trim_start().starts_with(';'))
}
