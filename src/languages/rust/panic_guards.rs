//! Conservative local proofs for panic-prone Rust method calls.

mod collections;
mod conditions;
mod cstring;
mod iterators;
mod mutation;
mod options;
mod positions;
mod syntax;

#[cfg(test)]
mod tests;

use collections::{access_guarded, collection_access_guarded, option_access_short_circuit_guarded};
use cstring::cstring_literal_construction;
use iterators::iterator_next_is_invariant;
use mutation::identifier_is_bounded;
use options::{assigned_some_is_invariant, option_guarded};
use positions::containment_position_guarded;
use regex::Regex;
use std::sync::LazyLock;
use syntax::{
    call_before, contains_receiver, enclosing_block, is_ident_continue, matching_close,
    matching_open, previous_nonspace, unwrap_chain_dot,
};

pub(super) fn receiver_method(masked: &str, dot: usize) -> Option<&str> {
    call_before(masked, dot).map(|call| call.method)
}

pub(super) fn format_initialized_string_write(
    source: &str,
    masked: &str,
    call_offset: usize,
) -> bool {
    let Some(dot) = unwrap_chain_dot(masked, call_offset) else {
        return false;
    };
    let Some(close) = previous_nonspace(masked.as_bytes(), dot) else {
        return false;
    };
    if masked.as_bytes()[close] != b')' {
        return false;
    }
    let Some(open) = matching_open(masked.as_bytes(), close, b'(', b')') else {
        return false;
    };
    if previous_nonspace(masked.as_bytes(), open)
        .is_none_or(|before| masked.as_bytes()[before] != b'!')
    {
        return false;
    }
    let Some(receiver) = WRITE_RECEIVER.captures(&masked[open + 1..close]) else {
        return false;
    };
    let target = receiver.get(1).expect("write receiver capture");
    let target_start = open + 1 + target.start();
    let target_end = open + 1 + target.end();
    if !standard_write_destination(&masked[..target_start]) {
        return false;
    }
    let suffix = source[target_end..close].trim();
    let plain_output = if suffix.is_empty() {
        masked[..open]
            .trim_end()
            .strip_suffix('!')
            .is_some_and(|name| name.trim_end().ends_with("writeln"))
    } else {
        suffix.strip_prefix(',').is_some_and(plain_format_literal)
    };
    plain_output
        && !custom_formatting_macros(masked)
        && format_string_binding(masked, target_start, target.as_str())
}

fn plain_format_literal(literal: &str) -> bool {
    let literal = literal.trim();
    let literal = literal.strip_suffix(',').unwrap_or(literal).trim_end();
    if literal.starts_with('r') {
        let Some(quote) = literal.find('"') else {
            return false;
        };
        let hashes = &literal[1..quote];
        return hashes.bytes().all(|byte| byte == b'#')
            && literal[quote + 1..]
                .strip_suffix(hashes)
                .and_then(|text| text.strip_suffix('"'))
                .is_some_and(|text| !text.contains(['"', '{', '}']));
    }
    literal
        .strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .is_some_and(|text| !text.contains(['"', '\\', '{', '}']))
}

fn standard_write_destination(prefix: &str) -> bool {
    WRITE_DESTINATION.find(prefix).is_some_and(|matched| {
        matched.start() == 0
            || !matches!(
                prefix.as_bytes()[matched.start() - 1],
                b':' | b'_' | b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9'
            )
    })
}

fn format_string_binding(masked: &str, use_start: usize, target: &str) -> bool {
    for (at, _) in masked[..use_start].rmatch_indices(target) {
        if !identifier_is_bounded(&masked[..at], &masked[at + target.len()..]) {
            continue;
        }
        if standard_write_destination(&masked[..at]) {
            continue;
        }
        let Some(before_let) = masked[..at].trim_end().strip_suffix("let mut") else {
            return false;
        };
        if before_let.as_bytes().last().is_some_and(is_ident_continue) {
            return false;
        }
        let after_target = at + target.len();
        let Some(initializer) = FORMAT_INITIALIZER.find(&masked[after_target..use_start]) else {
            return false;
        };
        let open = after_target + initializer.end() - 1;
        let Some(close) = matching_close(masked.as_bytes(), open, b'(', b')') else {
            return false;
        };
        let Some(scope) = enclosing_block(masked, at) else {
            return false;
        };
        return masked[close + 1..use_start].trim_start().starts_with(';')
            && matching_close(masked.as_bytes(), scope, b'{', b'}')
                .is_some_and(|end| use_start < end);
    }
    false
}

fn custom_formatting_macros(masked: &str) -> bool {
    FORMATTING_MACRO_DECLARATION.is_match(masked)
        || USE_DECLARATION.find_iter(masked).any(|declaration| {
            let declaration = declaration.as_str();
            let relevant = declaration.contains('*')
                || ["format", "write", "writeln"]
                    .iter()
                    .any(|name| contains_receiver(declaration, name));
            relevant
                && (declaration.contains(" as ")
                    || !["use std::", "use core::", "use alloc::"]
                        .iter()
                        .any(|prefix| declaration.starts_with(prefix)))
        })
}

pub(super) fn locally_proven_invariant(source: &str, masked: &str, call_offset: usize) -> bool {
    if source.len() != masked.len() || call_offset > masked.len() {
        return false;
    }

    let Some(unwrap_dot) = unwrap_chain_dot(masked, call_offset) else {
        return false;
    };

    if option_guarded(source, masked, unwrap_dot)
        || assigned_some_is_invariant(masked, unwrap_dot)
        || cstring_literal_construction(source, masked, unwrap_dot)
    {
        return true;
    }

    let Some(access) = presence_preserving_access(masked, unwrap_dot) else {
        return false;
    };

    iterator_next_is_invariant(masked, &access)
        || containment_position_guarded(source, masked, &access)
        || option_access_short_circuit_guarded(source, masked, &access)
        || collection_access_guarded(source, masked, &access)
        || access_guarded(source, masked, &access)
}

fn presence_preserving_access(masked: &str, unwrap_dot: usize) -> Option<Call<'_>> {
    let access = call_before(masked, unwrap_dot)?;
    // These Option adapters preserve presence; arbitrary map/and_then callbacks do not.
    if matches!(access.method, "copied" | "cloned") && access.argument(masked).trim().is_empty() {
        call_before(masked, access.dot)
    } else {
        Some(access)
    }
}

#[derive(Clone, Copy)]
struct Call<'a> {
    method: &'a str,
    dot: usize,
    open: usize,
    close: usize,
}

impl Call<'_> {
    fn is_next(&self, text: &str) -> bool {
        self.method == "next" && self.argument(text).trim().is_empty()
    }

    fn argument<'a>(&self, text: &'a str) -> &'a str {
        &text[self.open + 1..self.close]
    }
}

#[derive(Clone, Copy)]
struct Receiver<'a> {
    start: usize,
    value: &'a str,
}

impl Receiver<'_> {
    fn text(&self) -> &str {
        self.value
    }
}

static USE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\buse\s+[^;]+;").unwrap());

static WRITE_DESTINATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:(?:std|core)::)?(?:write|writeln)\s*!\s*\(\s*(?:&\s*mut\s+)?$")
        .expect("write destination regex")
});

static WRITE_RECEIVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:&\s*mut\s+)?([A-Za-z_][A-Za-z0-9_]*)").expect("write receiver regex")
});

static FORMAT_INITIALIZER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*=\s*(?:(?:std|alloc)::)?format\s*!\s*\(").expect("format initializer regex")
});

static FORMATTING_MACRO_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:macro_rules\s*!\s*(?:format|write|writeln)\b|macro_use\b|include\s*!)")
        .expect("formatting macro declaration regex")
});
