use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::super::syntax::matching_delimiter;
use super::{IDENTIFIER, is_body_level};

// Only the import needs the original module specifier. Verify its binding
// against the matching syntax mask, never against offsets in the runtime mask.
static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)^[ \t]*(import)\s*\{\s*(z)(?:\s+as\s+([\w$]+))?\s*,?\s*\}\s*from\s*(?:'zod'|"zod")"#,
    )
    .unwrap()
});
static FACTORY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*const\s+([\w$]+)\s*=\s*([\w$]+)\.(?:object|strictObject|string|number|boolean)\("
    ).unwrap()
});
static FACTORY_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\.[\w$]+\(").unwrap());
static DIRECT_METHOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\.(?:parse|safeParse)\(").unwrap());
static RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*return[ \t]+([\w$]+)\.(?:parse|safeParse)\(\s*(JSON\.parse\()").unwrap()
});
static END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*,?\s*\)\s*;?\s*$").unwrap());

pub(super) fn storage_returns(
    runtime: &str,
    source: &str,
    syntax: &str,
    guards: &[Range<usize>],
) -> BTreeSet<usize> {
    if guards.is_empty() || !runtime.contains("localStorage") || !source.contains("zod") {
        return BTreeSet::new();
    }
    let Some(z) = imported_factory(source, syntax) else {
        return BTreeSet::new();
    };
    let schemas = schemas(runtime, z);
    guards
        .iter()
        .filter_map(|guard| {
            let body = &runtime[guard.clone()];
            let call = RETURN.captures(body)?;
            let definition = schemas.get(&call[1])?;
            if definition.end > guard.start {
                return None;
            }
            let parse = call.get(2)?;
            let close = matching_delimiter(body, parse.end() - 1, b'(', b')')?;
            // Property access, fallback expressions and other uses of the raw
            // result must not inherit the schema's validation.
            END.is_match(&body[close + 1..])
                .then_some(guard.start + parse.start())
        })
        .collect()
}

fn imported_factory<'a>(source: &'a str, syntax: &str) -> Option<&'a str> {
    let capture = IMPORT.captures(source)?;
    let keyword = capture.get(1)?;
    let local = capture.get(3).or_else(|| capture.get(2))?;
    if syntax.get(keyword.range())? != "import" || syntax.get(local.range())? != local.as_str() {
        return None;
    }
    // A parameter or reassignment can hide the imported factory.
    IDENTIFIER
        .find_iter(syntax)
        .all(|token| {
            token.as_str() != local.as_str()
                || token.range() == local.range()
                || FACTORY_CALL.is_match(&syntax[token.end()..])
        })
        .then_some(local.as_str())
}

fn schemas<'a>(runtime: &'a str, z: &str) -> BTreeMap<&'a str, Range<usize>> {
    let mut schemas = BTreeMap::new();
    for capture in FACTORY.captures_iter(runtime) {
        let Some(name) = capture.get(1) else { continue };
        if &capture[2] == z && complete_factory(runtime, &capture) {
            schemas.insert(name.as_str(), name.range());
        }
    }
    // Keep only bindings used exclusively for direct synchronous checks.
    for token in IDENTIFIER.find_iter(runtime) {
        if schemas
            .get(token.as_str())
            .is_some_and(|span| *span != token.range())
            && !member_name(&runtime[..token.start()])
            && !DIRECT_METHOD.is_match(&runtime[token.end()..])
        {
            schemas.remove(token.as_str());
        }
    }
    schemas
}

// A storage field can share a name with its schema. Spread syntax still
// references the local binding.
fn member_name(prefix: &str) -> bool {
    let before = prefix.trim_end();
    before.ends_with('.') && !before.ends_with("...")
}

fn complete_factory(runtime: &str, capture: &regex::Captures<'_>) -> bool {
    let Some(call) = capture.get(0) else {
        return false;
    };
    let Some(close) = matching_delimiter(runtime, call.end() - 1, b'(', b')') else {
        return false;
    };
    let tail = &runtime[close + 1..];
    let end = tail.trim_start();
    let complete = end.starts_with(';')
        || end.is_empty()
        || (tail[..tail.len() - end.len()].contains('\n')
            && end.starts_with(|c: char| c.is_ascii_alphabetic()));
    complete && is_body_level(&runtime[..call.start()])
}
