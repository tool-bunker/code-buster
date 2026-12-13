use super::syntax::{call_arguments, skip_ascii_whitespace};
use super::{AS_ALIAS, JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIERS};
use crate::engine::discovery::is_builtin_production_path;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn is_test_harness_source(path: &str, source: &str, syntax: &str) -> bool {
    source.contains("JSON.parse(")
        && !is_builtin_production_path(path)
        && is_test_harness_module(source, syntax)
}

struct TestHarnessBinding {
    import: std::ops::Range<usize>,
    registered: bool,
}

fn test_harness_import_bindings<'a>(
    source: &'a str,
    syntax: &str,
) -> BTreeMap<&'a str, TestHarnessBinding> {
    let mut registrations = BTreeMap::new();
    for capture in TEST_HARNESS_IMPORT.captures_iter(source) {
        let whole = capture.get(0).expect("test import match exists");
        let bindings = capture.get(1).expect("test import has bindings");
        if !syntax[whole.range()].starts_with("import")
            || syntax[bindings.range()] != *bindings.as_str()
        {
            continue;
        }
        for binding in bindings.as_str().split(',') {
            let mut parts = AS_ALIAS.split(binding.trim());
            let imported = parts.next().unwrap_or("").trim();
            let local = parts.next().unwrap_or(imported).trim();
            if matches!(imported, "describe" | "it" | "test")
                && JAVASCRIPT_IDENTIFIER.is_match(local)
            {
                registrations.insert(
                    local,
                    TestHarnessBinding {
                        import: whole.range(),
                        registered: false,
                    },
                );
            }
        }
    }
    registrations
}

fn is_test_harness_module(source: &str, syntax: &str) -> bool {
    let mut registrations = test_harness_import_bindings(source, syntax);
    if registrations.is_empty() {
        return false;
    }

    let mut cursor = 0;
    let mut depth = 0_i32;
    for identifier in JAVASCRIPT_IDENTIFIERS.find_iter(syntax) {
        for byte in syntax[cursor..identifier.start()].bytes() {
            match byte {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' => depth -= 1,
                _ => {}
            }
        }
        cursor = identifier.end();
        let Some(binding) = registrations.get_mut(identifier.as_str()) else {
            continue;
        };
        if binding.import.contains(&identifier.start()) {
            continue;
        }
        let Some(open) = direct_runner_call(syntax, identifier.start(), identifier.end()) else {
            // Assignment, shadowing, and indirect references cannot establish a
            // stable imported runner binding.
            registrations.remove(identifier.as_str());
            if registrations.is_empty() {
                return false;
            }
            continue;
        };
        if !binding.registered && depth == 0 {
            // A registered suite gives fixture helpers at module scope the same
            // fail-the-test policy as its callbacks; it does not prove JSON provenance.
            binding.registered = has_test_callback(syntax, open);
        }
    }
    registrations.values().any(|binding| binding.registered)
}

fn direct_runner_call(syntax: &str, name_start: usize, name_end: usize) -> Option<usize> {
    let open = skip_ascii_whitespace(syntax, name_end);
    let prefix = syntax[..name_start].trim_end();
    (syntax.as_bytes().get(open) == Some(&b'(')
        && !prefix.ends_with('.')
        && prefix.split_whitespace().next_back() != Some("function"))
    .then_some(open)
}

fn has_test_callback(syntax: &str, open: usize) -> bool {
    call_arguments(syntax, open).is_some_and(|arguments| {
        arguments
            .last()
            .is_some_and(|callback| TEST_HARNESS_CALLBACK.is_match(callback))
    })
}

static TEST_HARNESS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\bimport\s*\{([^}]*)\}\s*from\s*["'](?:vitest|@jest/globals|node:test|bun:test)["']"#,
    )
    .unwrap()
});

static TEST_HARNESS_CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:async\s+)?(?:function(?:\s+[A-Za-z_$][\w$]*)?\s*\(|\([^)]*\)\s*=>|[A-Za-z_$][\w$]*\s*=>)",
    )
    .unwrap()
});
