use super::super::syntax::{matching_block_close, matching_delimiter};
use super::{IDENTIFIER, is_body_level, manual, validation};
use crate::languages::functions::{JavascriptFunctionRegion, javascript_function_regions};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

static MODULE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:import[ \t]+(?:[A-Za-z_$]|\{|\*)|export\b)")
        .expect("module declaration regex")
});
static TRY_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\btry\s*\{").expect("try block regex"));
static FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(").expect("function declaration regex")
});

static CATCH_SUFFIX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*catch\b").unwrap());

// Parse offsets arrive in source order. Each direct guard is consumed once.
pub(super) fn guarded_offsets(
    runtime: &str,
    guards: Vec<Range<usize>>,
) -> impl FnMut(usize) -> bool + '_ {
    // Index completed try/catch ranges once, using the same masked offsets as
    // the caller analysis. A try/finally alone does not catch syntax errors.
    let mut direct = try_bodies(runtime)
        .filter(|body| CATCH_SUFFIX.is_match(&runtime[body.end + 1..]))
        .peekable();
    let mut guarded_until = 0;
    let mut caller_handles = guarded_callers(runtime, guards);
    move |offset| {
        while let Some(body) = direct.next_if(|body| body.start <= offset) {
            guarded_until = guarded_until.max(body.end);
        }
        offset < guarded_until || caller_handles(offset)
    }
}

pub(super) fn evidence(
    runtime: &str,
    source: &str,
    syntax: &str,
    recovery_required: bool,
) -> (Vec<Range<usize>>, BTreeSet<usize>) {
    let storage = runtime.contains("localStorage");
    let module = MODULE_DECLARATION.is_match(runtime);
    if !(storage || module && recovery_required) || dynamic_code(runtime) {
        return Default::default();
    }
    let mut guards = handled_try_bodies(runtime);
    let mut validated = BTreeSet::new();
    if storage {
        validated = manual::storage_returns(runtime, source, syntax, &guards);
    }
    if !module {
        return (Vec::new(), validated);
    }
    // A checked projection or every() predicate is valid only for the
    // matched read. Never widen the proof for other callers in that try.
    guards.retain(|range| simple_body(&runtime[range.clone()]));
    validated.extend(validation::storage_returns(
        runtime, source, syntax, &guards,
    ));
    (guards, validated)
}

fn dynamic_code(runtime: &str) -> bool {
    IDENTIFIER.find_iter(runtime).any(|token| {
        matches!(token.as_str(), "eval" | "Function")
            && !runtime[..token.start()].trim_end().ends_with('.')
    })
}

fn simple_body(body: &str) -> bool {
    !body.contains(['{', '}'])
        && !body.contains("=>")
        && !IDENTIFIER
            .find_iter(body)
            .any(|token| matches!(token.as_str(), "function" | "class"))
}

fn guarded_callers(runtime: &str, guards: Vec<Range<usize>>) -> impl FnMut(usize) -> bool + '_ {
    let functions = if guards.is_empty() {
        Vec::new()
    } else {
        javascript_function_regions(runtime)
    };

    let mut proven = BTreeMap::new();
    move |offset| {
        let owner = functions
            .iter()
            .enumerate()
            .filter(|(_, function)| function.body.contains(&offset))
            .min_by_key(|(_, function)| function.body.len());
        owner.is_some_and(|(index, function)| {
            let guarded = *proven.entry(index).or_insert_with(|| {
                private_function_is_guarded(runtime, function, &functions, &guards)
            });
            guarded && is_body_level(&runtime[function.body.start..offset])
        })
    }
}

fn private_function_is_guarded(
    runtime: &str,
    function: &JavascriptFunctionRegion,
    functions: &[JavascriptFunctionRegion],
    guards: &[Range<usize>],
) -> bool {
    let header = &runtime[function.start..function.body.start];
    let Some(declaration) = FUNCTION_DECLARATION.captures(header) else {
        return false;
    };
    let before = runtime[..function.start].trim_end();
    if !is_body_level(before)
        || before.ends_with(|character: char| !matches!(character, ';' | '}'))
        || runtime[function.body.clone()].contains("=>")
        || functions
            .iter()
            .filter(|other| other.name == function.name)
            .count()
            != 1
    {
        return false;
    }
    let definition = function.start + declaration.get(1).expect("function name capture").start();
    let mut callers = 0;
    for token in IDENTIFIER
        .find_iter(runtime)
        .filter(|token| token.as_str() == function.name)
    {
        if token.start() == definition {
            continue;
        }
        let before = runtime[..token.start()].trim_end();
        if before.ends_with('.') || !runtime[token.end()..].trim_start().starts_with('(') {
            return false;
        }
        if !guards.iter().any(|body| body.contains(&token.start())) {
            return false;
        }
        callers += 1;
    }
    callers > 0
}

fn try_bodies(runtime: &str) -> impl Iterator<Item = Range<usize>> + '_ {
    TRY_BLOCK.find_iter(runtime).filter_map(|matched| {
        let close = matching_block_close(runtime, matched.end() - 1)?;
        Some(matched.end()..close)
    })
}

// Caller and storage proofs require a complete handler without a rethrow.
// Direct parse checks only require a following catch.
fn handled_try_bodies(runtime: &str) -> Vec<Range<usize>> {
    try_bodies(runtime)
        .filter_map(|body| {
            let close = body.end;
            let catch_start =
                close + 1 + runtime[close + 1..].find(|c: char| !c.is_whitespace())?;
            let catch = runtime[catch_start..].strip_prefix("catch")?;
            if catch.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$') {
                return None;
            }
            let mut catch_body = catch_start + "catch".len();
            catch_body += runtime[catch_body..].find(|c: char| !c.is_whitespace())?;
            if runtime.as_bytes()[catch_body] == b'(' {
                catch_body = matching_delimiter(runtime, catch_body, b'(', b')')? + 1;
                catch_body += runtime[catch_body..].find(|c: char| !c.is_whitespace())?;
            }
            let catch_end = matching_block_close(runtime, catch_body)?;
            if IDENTIFIER
                .find_iter(&runtime[catch_body + 1..catch_end])
                .any(|token| token.as_str() == "throw")
            {
                return None;
            }
            Some(body)
        })
        .collect()
}
