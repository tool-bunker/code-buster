use super::lint_policy::{attributed_allowed_ranges, file_allows_rule};
use super::panic_invariants::is_proven_panic_invariant;
use super::{RustFile, finding, record_duration};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;
use std::time::Instant;

struct SimpleRule {
    code: &'static str,
    pattern: Regex,
    message: &'static str,
    allowed_lints: &'static [&'static str],
}

pub(super) fn analyze_simple_rules(
    path: &str,
    file: &RustFile<'_>,
    findings: &mut Vec<Finding>,
    collect_timings: bool,
    durations: &mut BTreeMap<String, u128>,
    selected: Option<&str>,
) {
    for rule in SIMPLE_RULES
        .iter()
        .filter(|rule| selected.is_none_or(|id| id == rule.code))
    {
        let started = collect_timings.then(Instant::now);
        let mut matches = rule.pattern.find_iter(&file.masked).peekable();
        if matches.peek().is_some() && !file_allows_rule(&file.masked, rule.allowed_lints) {
            let allowed_ranges = attributed_allowed_ranges(&file.masked, rule.allowed_lints);
            let mut reported_line = 0;
            for matched in matches {
                let line = file.line_at(matched.start());
                if line != reported_line
                    && reportable_simple_match(
                        file,
                        rule,
                        &allowed_ranges,
                        line - 1,
                        matched.start(),
                    )
                {
                    findings.push(finding(rule.code, path, line, rule.message));
                    reported_line = line;
                }
            }
        }
        if let Some(started) = started {
            record_duration(durations, rule.code, started);
        }
    }
}

fn reportable_simple_match(
    file: &RustFile<'_>,
    rule: &SimpleRule,
    allowed_ranges: &[(usize, usize)],
    index: usize,
    offset: usize,
) -> bool {
    !file.test_lines.contains(&index)
        && !allowed_ranges
            .iter()
            .any(|(start, end)| *start <= offset && offset < *end)
        && !is_proven_panic_invariant(rule.code, file, offset)
}

static SIMPLE_RULES: LazyLock<Vec<SimpleRule>> = LazyLock::new(|| {
    // Search whole masks without allowing a match to cross a source line.
    vec![
        SimpleRule {
            code: "rust-unwrap",
            pattern: Regex::new(r"\.unwrap[^\S\n]*\(").unwrap(),
            message: "unwrap can panic on a recoverable value",
            allowed_lints: &["clippy::unwrap_used", "unwrap_used"],
        },
        SimpleRule {
            code: "rust-expect",
            pattern: Regex::new(r"\.expect[^\S\n]*\(").unwrap(),
            message: "expect can panic when its assumed invariant fails",
            allowed_lints: &["clippy::expect_used", "expect_used"],
        },
        SimpleRule {
            code: "rust-panic-macro",
            pattern: Regex::new(r"\bpanic![^\S\n]*\(").unwrap(),
            message: "explicit panic in production source",
            allowed_lints: &["clippy::panic", "panic"],
        },
        SimpleRule {
            code: "rust-mem-forget",
            pattern: Regex::new(r"\b(?:std::)?mem::forget[^\S\n]*\(").unwrap(),
            message: "mem::forget deliberately skips destruction",
            allowed_lints: &["clippy::mem_forget", "mem_forget"],
        },
        SimpleRule {
            code: "rust-dbg-macro",
            pattern: Regex::new(r"\bdbg![^\S\n]*\(").unwrap(),
            message: "dbg! output remains in production source",
            allowed_lints: &[],
        },
        SimpleRule {
            code: "rust-todo-macro",
            pattern: Regex::new(r"\btodo![^\S\n]*\(").unwrap(),
            message: "todo! leaves an executable panic path",
            allowed_lints: &[],
        },
        SimpleRule {
            code: "rust-insecure-tls",
            pattern: Regex::new(
                r"\.\s*danger_accept_invalid_(?:certs|hostnames)[^\S\n]*\([^\S\n]*true\b",
            )
            .unwrap(),
            message: "TLS certificate or hostname verification is explicitly disabled",
            allowed_lints: &[],
        },
        SimpleRule {
            code: "rust-env-mutation",
            pattern: Regex::new(r"\b(?:std::)?env::(?:set_var|remove_var)[^\S\n]*\(").unwrap(),
            message: "process environment mutated at runtime without thread synchronization",
            allowed_lints: &[],
        },
        SimpleRule {
            code: "rust-transmute",
            pattern: Regex::new(
                r"\b(?:(?:std|core)::)?mem::transmute(?:_copy)?(?:\s*::\s*<[^;\n]*>)?[^\S\n]*\(",
            )
            .unwrap(),
            message: "mem::transmute reinterprets raw bits without compiler layout checks",
            allowed_lints: &[
                "clippy::transmute_ptr_to_ptr",
                "clippy::useless_transmute",
                "clippy::missing_transmute_annotations",
            ],
        },
    ]
});
