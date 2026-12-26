use super::{finding, has_unsafe_c_string_call, mask_cpp_source_non_code};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn analyze(
    sources: &BTreeMap<&str, &str>,
    cpp_sources: &BTreeMap<&str, &str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let code = mask_cpp_source_non_code(source);
        let check_unsafe_c_strings = !cpp_sources.contains_key(path);
        for (index, (code_line, raw_line)) in code.split('\n').zip(source.split('\n')).enumerate() {
            inspect_c_family_security_line(
                path,
                index + 1,
                code_line,
                raw_line,
                check_unsafe_c_strings,
                &mut findings,
            );
        }
    }
    findings
}

fn inspect_c_family_security_line(
    path: &str,
    line_number: usize,
    code_line: &str,
    raw_line: &str,
    check_unsafe_c_strings: bool,
    findings: &mut Vec<Finding>,
) {
    if check_unsafe_c_strings && has_unsafe_c_string_call(code_line) {
        findings.push(finding(
            "cpp-unsafe-c-string",
            path,
            line_number,
            "unsafe C string/buffer API used",
        ));
    }
    if has_non_literal_format_string(code_line) {
        findings.push(finding(
            "c-format-string-nonliteral",
            path,
            line_number,
            "non-literal format string passed to printf/syslog family function",
        ));
    }
    if C_COMMAND_EXECUTION.is_match(code_line) && !C_LITERAL_COMMAND.is_match(raw_line) {
        findings.push(finding(
            "cpp-command-execution",
            path,
            line_number,
            "dynamic shell command passed to system/popen",
        ));
    }
    if !code_line.trim_start().starts_with("//")
        && let Some(captures) = CPP_SECRET_ASSIGNMENT.captures(raw_line)
        && is_cpp_secret_value(&captures[1], &captures[2])
    {
        findings.push(finding(
            "cpp-hardcoded-secret",
            path,
            line_number,
            "credential-like literal assigned in C/C++ source",
        ));
    }
}

fn has_non_literal_format_string(code_line: &str) -> bool {
    if let Some(captures) = DIRECT_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    if let Some(captures) = TARGETED_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    if let Some(captures) = BOUNDED_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    false
}

fn is_cpp_secret_value(identifier: &str, literal: &str) -> bool {
    const NON_SECRET_ID_PARTS: &[&str] = &["label", "header", "env", "path", "name"];
    const PLACEHOLDER_PARTS: &[&str] = &["example", "placeholder", "changeme", "test"];
    let lower_id = identifier.to_ascii_lowercase();
    let lower_val = literal.to_ascii_lowercase();
    if literal.len() < 12 || literal.contains([' ', '/']) {
        return false;
    }
    if NON_SECRET_ID_PARTS
        .iter()
        .any(|part| lower_id.contains(part))
        || PLACEHOLDER_PARTS
            .iter()
            .any(|part| lower_val.contains(part))
    {
        return false;
    }
    let has_symbol_or_digit = literal
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    has_symbol_or_digit && literal.bytes().any(|b| b.is_ascii_alphabetic())
}

static DIRECT_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?printf\s*\(\s*([^,);]+)\s*\)").unwrap()
});
static TARGETED_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?(?:fprintf|syslog)\s*\(\s*[^,]+,\s*([^,);]+)\s*\)")
        .unwrap()
});
static BOUNDED_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?snprintf\s*\(\s*[^,]+,\s*[^,]+,\s*([^,);]+)\s*\)")
        .unwrap()
});
static C_NONLITERAL_FORMAT_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z_][A-Za-z0-9_]*(?:(?:\.|->)[A-Za-z_]\w*)*$").unwrap());
static C_COMMAND_EXECUTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?(?:system|popen|_popen)\s*\(\s*[^)\s]").unwrap()
});
static C_LITERAL_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:system|popen|_popen)\s*\(\s*"[^"]*"\s*(?:,\s*"[^"]*"\s*)?\)"#).unwrap()
});
static CPP_SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z_]\w*(?:secret|api_?key|auth_?token|access_?token|private_?key|password|passwd)\w*)\s*(?:\[\s*\])?\s*=\s*"([^"\\\r\n]{12,})""#,
    )
    .unwrap()
});
