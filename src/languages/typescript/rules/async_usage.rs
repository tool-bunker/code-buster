use super::syntax::continued_expression;
use super::{
    AS_ALIAS, JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIERS, SourceLine, finding, line_number,
};
use crate::findings::Finding;
use crate::languages::strip_quoted_literals as strip_literals;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn imported_event_waits(
    source: &str,
    syntax: &str,
) -> BTreeMap<String, std::ops::Range<usize>> {
    let mut names = event_wait_import_bindings(source, syntax);
    // Fail closed for any use other than the import binding or an awaited
    // direct call. Parameters, local declarations, assignments and indirect
    // references can shadow or replace the imported runtime API.
    for identifier in JAVASCRIPT_IDENTIFIERS.find_iter(syntax) {
        let name = identifier.as_str();
        let Some(binding) = names.get(name) else {
            continue;
        };
        if binding.contains(&identifier.start()) {
            continue;
        }
        let awaited = syntax[..identifier.start()].split_whitespace().next_back() == Some("await");
        let called = syntax[identifier.end()..].trim_start().starts_with('(');
        if !awaited || !called {
            names.remove(name);
        }
    }
    names
}

fn event_wait_import_bindings(
    source: &str,
    syntax: &str,
) -> BTreeMap<String, std::ops::Range<usize>> {
    let mut names = BTreeMap::new();
    for (pattern, separator) in [
        (&*EVENTS_IMPORT, &*AS_ALIAS),
        (&*EVENTS_REQUIRE, &*COLON_ALIAS),
    ] {
        for capture in pattern.captures_iter(source) {
            let whole = capture.get(0).expect("event binding match exists");
            let binding_syntax = syntax[whole.range()].trim_start();
            if !binding_syntax.starts_with("import") && !binding_syntax.starts_with("const") {
                continue;
            }
            for binding in capture[1].split(',') {
                let mut parts = separator.split(binding.trim());
                let imported = parts.next().unwrap_or("").trim();
                let local = parts.next().unwrap_or(imported).trim();
                if imported == "once" && JAVASCRIPT_IDENTIFIER.is_match(local) {
                    names
                        .entry(local.to_owned())
                        .or_insert_with(|| whole.range());
                }
            }
        }
    }
    names
}

pub(super) fn async_foreach_findings(path: &str, source: &str) -> Vec<Finding> {
    ASYNC_FOREACH
        .find_iter(source)
        .map(|matched| {
            let line = line_number(source, matched.start());
            finding(
                "js-async-foreach",
                path,
                line,
                line,
                "async forEach callback does not make the caller await its work",
                "high",
            )
        })
        .collect()
}

pub(super) fn analyze_async_usage(line: &SourceLine<'_>, findings: &mut Vec<Finding>) {
    if is_floating_promise(line) {
        line.add(
            findings,
            "ts-floating-promise",
            "promise-returning call is not awaited or returned",
        );
    }
    if is_reportable_loop_await(line) {
        let mut result = line.finding("ts-await-in-loop", "await inside loop");
        if line.syntax_line.starts_with("await Promise.all(")
            || line.syntax_line.starts_with("await Promise.allSettled(")
        {
            result.why = "This loop waits for a group of promises before starting its next iteration. Check whether that wait limits concurrency or preserves ordering before changing it.".into();
        }
        findings.push(result);
    }
}

fn is_floating_promise(line: &SourceLine<'_>) -> bool {
    let starts_promise = (line.line.starts_with("fetch") || line.line.starts_with("axios"))
        && STARTS_PROMISE_CALL.is_match(line.line);
    starts_promise
        && !FUNCTION_BIND_CALL.is_match(line.line)
        && !is_inside_awaited_wrapper(line.code_lines, line.index)
        && !is_implicit_arrow_return(line.code_lines, line.index)
        && !HANDLED_PROMISE.is_match(&continued_expression(line.code_lines, line.index))
}

fn is_reportable_loop_await(line: &SourceLine<'_>) -> bool {
    line.line.starts_with("await ")
        && line.inside_loop
        && !line.sequential_loop
        && !line.event_wait
        && !line.sequential_await
        && !INTENTIONAL_WAIT_CALL.is_match(line.syntax_line)
}

fn is_implicit_arrow_return(lines: &[&str], index: usize) -> bool {
    lines[..index]
        .iter()
        .rev()
        .map(|line| strip_literals(line))
        .map(|line| line.trim().to_owned())
        .find(|line| !line.is_empty())
        .is_some_and(|line| line.ends_with("=>"))
}

fn is_inside_awaited_wrapper(lines: &[&str], index: usize) -> bool {
    for line in lines[..index].iter().rev() {
        let previous = strip_literals(line).trim().to_owned();
        if previous.is_empty() {
            continue;
        }
        if previous.ends_with(';') || previous == "}" {
            return false;
        }
        if AWAITED_WRAPPER.is_match(&previous) {
            return true;
        }
    }
    false
}

static STARTS_PROMISE_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:fetch\s*\(|axios(?:\.[A-Za-z_$][\w$]*)*\s*\()").unwrap());

static FUNCTION_BIND_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.bind\s*\(").unwrap());

static HANDLED_PROMISE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:await|return|void)\b|\.(?:then|catch|subscribe)\s*\(").unwrap()
});

static INTENTIONAL_WAIT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^await\s+(?:[A-Za-z_$][\w$]*\s*\.\s*)*(?:_?wait|backoff|delay|pause|sleep|setTimeout)\s*\(")
        .unwrap()
});

static AWAITED_WRAPPER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bawait\b.*(?:\(|\[|\{)\s*$").unwrap());

static ASYNC_FOREACH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\.\s*forEach\s*\(\s*async(?:\s+function\b)?")
        .expect("async forEach regex must compile")
});

static EVENTS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\bimport\s*\{([^}]*)\}\s*from\s*["'](?:node:)?events["']"#).unwrap()
});

static EVENTS_REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\bconst\s*\{([^}]*)\}\s*=\s*require\s*\(\s*["'](?:node:)?events["']\s*\)"#)
        .unwrap()
});

static COLON_ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s*:\s*").unwrap());
