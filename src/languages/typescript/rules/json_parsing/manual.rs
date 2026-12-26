use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::super::syntax::{call_arguments, matching_delimiter};
use super::{IDENTIFIER, STORAGE_INPUT};

static BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*const\s+([\w$]+)\s*(?::\s*unknown\s*)?=\s*(JSON\.parse\()").unwrap()
});
static CHOICE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*;?\s*return[ \t]+([^?;]+)\?\s*([^:;]+|\{[^{};]+\})\s*:\s*(?:null|undefined|\[\])\s*;?\s*$").unwrap()
});
static REJECT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*;?\s*if\s*\(\s*typeof\s+([\w$]+)\s*!==\s*(?:'(?:string|number|boolean)'|"(?:string|number|boolean)")\s*\)\s*return[ \t]+(?:null|undefined)\s*(?:;|\n)\s*return[ \t]+([\w$]+)\s*;?\s*$"#).unwrap()
});
static SCALAR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^typeof\s+([\w$]+(?:\.[\w$]+)?)\s*===\s*(?:'(?:string|number|boolean)'|"(?:string|number|boolean)")$"#).unwrap()
});
static ARRAY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Array\.isArray\(\s*([\w$]+)\s*\)\s*&&\s*([\w$]+)\.every\(\s*(?:\(([\w$]+)\)|([\w$]+))\s*=>\s*([^()]+)\)$").unwrap()
});

static OBJECT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^typeof\s+([\w$]+)\s*===\s*(?:'object'|"object")$"#).unwrap());
static NON_NULL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([\w$]+)\s*!==\s*null$").unwrap());
static NOT_ARRAY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^!\s*Array\.isArray\(\s*([\w$]+)\s*\)$").unwrap());

pub(super) fn storage_returns(
    runtime: &str,
    source: &str,
    syntax: &str,
    guards: &[Range<usize>],
) -> BTreeSet<usize> {
    // Only consult unmasked text for an anchored check following an
    // executable parse. Both masks preserve the source's UTF-8 byte offsets.
    let builtin_array = LazyLock::new(|| {
        IDENTIFIER
            .find_iter(syntax)
            .filter(|t| t.as_str() == "Array")
            .all(|t| syntax[t.end()..].starts_with(".isArray("))
    });
    guards
        .iter()
        .filter_map(|guard| {
            let body = &runtime[guard.clone()];
            let binding = BINDING.captures(body)?;
            let parse = binding.get(2)?;
            let open = parse.end() - 1;
            if !STORAGE_INPUT.is_match(&body[open + 1..]) || call_arguments(body, open)?.len() != 1
            {
                return None;
            }
            let close = matching_delimiter(body, open, b'(', b')')?;
            let check = source.get(guard.start + close + 1..guard.end)?;
            let name = &binding[1];
            let valid = checked_return(check, name, || *builtin_array);
            valid.then_some(guard.start + parse.start())
        })
        .collect()
}

fn checked_return(check: &str, name: &str, builtin_array: impl FnOnce() -> bool) -> bool {
    let Some(choice) = CHOICE.captures(check) else {
        return REJECT
            .captures(check)
            .is_some_and(|c| &c[1] == name && &c[2] == name);
    };
    let condition = choice[1].trim();
    let result = choice[2].trim();
    if let Some(test) = SCALAR.captures(condition) {
        return &test[1] == name && result == name;
    }
    if !builtin_array() {
        return false;
    }
    if let Some(test) = ARRAY.captures(condition) {
        let item = test.get(3).or_else(|| test.get(4));
        return [&test[1], &test[2], result].iter().all(|v| *v == name)
            && item.is_some_and(|arg| {
                SCALAR
                    .captures(test[5].trim())
                    .is_some_and(|c| &c[1] == arg.as_str())
            });
    }
    checked_object(condition, result, name)
}

// A top-level object check says nothing about its members. Only return
// checked fields, either individually or in a fresh object.
fn checked_object(condition: &str, result: &str, name: &str) -> bool {
    let mut parts = condition.split("&&").map(str::trim);
    let first = parts.next().unwrap_or_default();
    let second = parts.next().unwrap_or_default();
    let matches =
        |pattern: &Regex, test: &str| pattern.captures(test).is_some_and(|c| &c[1] == name);
    let (object, nonnull) = if first.starts_with("typeof") {
        (first, second)
    } else {
        (second, first)
    };
    if !matches(&OBJECT, object)
        || !matches(&NON_NULL, nonnull)
        || !matches(&NOT_ARRAY, parts.next().unwrap_or_default())
    {
        return false;
    }
    let mut fields = BTreeSet::new();
    for test in parts {
        let Some(field) = SCALAR.captures(test).and_then(|c| c.get(1)) else {
            return false;
        };
        if field
            .as_str()
            .split_once('.')
            .is_none_or(|(owner, _)| owner != name)
        {
            return false;
        }
        fields.insert(field.as_str());
    }
    checked_fields(result, &fields)
}

fn checked_fields(result: &str, fields: &BTreeSet<&str>) -> bool {
    let Some(body) = result.strip_prefix('{').and_then(|s| s.strip_suffix('}')) else {
        return fields.contains(result);
    };
    body.trim().trim_end_matches(',').split(',').all(|field| {
        field.split_once(':').is_some_and(|(key, value)| {
            super::super::JAVASCRIPT_IDENTIFIER.is_match(key.trim())
                && fields.contains(value.trim())
        })
    })
}
