use super::policy::{has_noqa_for, is_package_init};
use super::scan::is_import;
use super::syntax::mask_strings;
use super::{COMPOUND_HEADER, PythonLine, add_finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_style(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    report_multiple_imports(path, current, disabled, findings);
    report_wildcard_import(path, current, disabled, findings);
    report_late_import(path, current, disabled, findings);
    report_compound_statement(path, current, disabled, findings);
    report_extraneous_whitespace(path, current, disabled, findings);
    report_backslash_continuation(path, current, disabled, findings);
}

fn report_multiple_imports(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    let line = current.line();
    if line.starts_with("import ") && line.contains(',') {
        add_finding(
            disabled,
            findings,
            path,
            "py-multiple-imports",
            current.number(),
            "multiple modules imported on one line",
        );
    }
}

fn report_wildcard_import(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    let line = current.line();
    if has_noqa_for(current.comment, "F403") || is_package_init(path) {
        return;
    }
    if line.starts_with("from ") && line.ends_with(" import *") {
        add_finding(
            disabled,
            findings,
            path,
            "py-wildcard-import",
            current.number(),
            "wildcard import used",
        );
    }
}

fn report_late_import(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if !is_import(current.line())
        || current.indent != 0
        || !current.saw_code
        || current.in_type_checking_block
        || has_noqa_for(current.comment, "E402")
    {
        return;
    }
    add_finding(
        disabled,
        findings,
        path,
        "py-import-not-top",
        current.number(),
        "import appears after executable code",
    );
}

fn report_compound_statement(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-compound-statement") {
        return;
    }
    let line = current.line();
    if has_inline_compound_body(line) || COMPOUND_AFTER_SEMICOLON.is_match(line) {
        add_finding(
            disabled,
            findings,
            path,
            "py-compound-statement",
            current.number(),
            "compound statement on one line",
        );
    }
}

fn report_extraneous_whitespace(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-extraneous-whitespace") {
        return;
    }
    if EXTRANEOUS_WHITESPACE.is_match(&mask_strings(current.code.trim())) {
        add_finding(
            disabled,
            findings,
            path,
            "py-extraneous-whitespace",
            current.number(),
            "extraneous whitespace in expression",
        );
    }
}

fn report_backslash_continuation(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if current.code.trim_end().ends_with('\\') {
        add_finding(
            disabled,
            findings,
            path,
            "py-backslash-continuation",
            current.number(),
            "backslash line continuation used",
        );
    }
}

fn has_inline_compound_body(line: &str) -> bool {
    if !COMPOUND_HEADER.is_match(line) {
        return false;
    }
    let mut depth = 0_isize;
    for (index, character) in line.char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth = (depth - 1).max(0),
            ':' if depth == 0 && line.as_bytes().get(index + 1) != Some(&b'=') => {
                return !line[index + 1..].trim().is_empty();
            }
            _ => {}
        }
    }
    false
}

static COMPOUND_AFTER_SEMICOLON: LazyLock<Regex> = LazyLock::new(|| Regex::new(r";\s*\S").unwrap());

static EXTRANEOUS_WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\(\s|\s[,;]|\s[)\]}]").unwrap());
