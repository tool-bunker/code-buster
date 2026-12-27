use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::line_at;
use crate::rule_catalog;
#[cfg(test)]
use crate::source_analysis_context::SourceAnalysisContext;

use super::{
    comments::masked_lines_with_interpolations, index::DartSourceIndex,
    quote_aware_matching_delimiter,
};

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_index(&DartSourceIndex::new(context))
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in index.paths() {
        let source = index.source(path);
        let original_lines = source.split('\n').collect::<Vec<_>>();
        let masked_lines = masked_lines_with_interpolations(source, index.masked_lines(path));
        let masked_source = masked_lines.join("\n");
        findings.extend(line_rules(
            path,
            &original_lines,
            &masked_lines,
            &masked_source,
        ));
        findings.extend(blocking_async_operations(path, source));
        findings.extend(process_shell_invocations(path, source, &masked_source));
        findings.extend(broad_catches(path, &masked_source));
        findings.extend(unreachable_statements(path, &masked_lines));
    }
    findings
}

fn line_rules(
    path: &str,
    original_lines: &[&str],
    masked_lines: &[String],
    masked_source: &str,
) -> Vec<Finding> {
    let cli_main_lines = command_line_main_lines(path, masked_source);
    let mut findings = Vec::new();
    emit_late_declaration_findings(path, masked_source, &mut findings);
    emit_per_line_findings(path, original_lines, masked_lines, &mut findings);
    emit_print_findings(path, masked_source, &cli_main_lines, &mut findings);
    findings
}

fn emit_late_declaration_findings(path: &str, source: &str, findings: &mut Vec<Finding>) {
    for declaration in LATE_DECLARATION.captures_iter(source) {
        let tail = declaration.get(1).unwrap().as_str().trim_start();
        if is_final_declaration(tail) {
            continue;
        }
        let declaration_match = declaration.get(0).unwrap();
        let line = line_at(source, declaration_match.start());
        let mut issue = finding(
            "dart-late-mutable",
            path,
            line,
            "mutable late variable used",
            "medium",
        );
        let statement_end = source[declaration_match.start()..]
            .find(';')
            .map(|offset| declaration_match.start() + offset)
            .unwrap_or_else(|| declaration_match.end().saturating_sub(1));
        issue.end_line = line_at(source, statement_end);
        findings.push(issue);
    }
}

fn is_final_declaration(tail: &str) -> bool {
    tail.strip_prefix("final")
        .is_some_and(|rest| rest.starts_with(char::is_whitespace))
}

fn emit_per_line_findings(
    path: &str,
    original_lines: &[&str],
    masked_lines: &[String],
    findings: &mut Vec<Finding>,
) {
    for (index, (original, masked)) in original_lines.iter().zip(masked_lines).enumerate() {
        emit_qualified_line_findings(path, index + 1, original, masked, findings);
    }
}

fn emit_qualified_line_findings(
    path: &str,
    line: usize,
    original: &str,
    masked: &str,
    findings: &mut Vec<Finding>,
) {
    if is_analyzer_suppression(original) {
        findings.push(finding(
            "dart-analyzer-ignore",
            path,
            line,
            "Dart analyzer diagnostic suppressed",
            "medium",
        ));
    }
    for _ in DYNAMIC.find_iter(masked) {
        findings.push(finding(
            "dart-dynamic",
            path,
            line,
            "dynamic disables static type checking at this boundary",
            "high",
        ));
    }
    findings.extend(secret_findings(path, line, original, masked));
    emit_sensitive_random_finding(path, line, masked, findings);
}

fn is_analyzer_suppression(source: &str) -> bool {
    let trimmed = source.trim();
    trimmed.starts_with("// ignore:") || trimmed.starts_with("// ignore_for_file:")
}

fn emit_sensitive_random_finding(
    path: &str,
    line: usize,
    masked: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(declaration) = SENSITIVE_RANDOM.captures(masked) else {
        return;
    };
    let name = declaration.get(1).unwrap().as_str();
    if SENSITIVE_NAME.is_match(name) {
        findings.push(finding(
            "dart-insecure-random",
            path,
            line,
            "non-cryptographic Random used for security-sensitive value",
            "high",
        ));
    }
}

fn emit_print_findings(
    path: &str,
    source: &str,
    cli_main_lines: &BTreeSet<usize>,
    findings: &mut Vec<Finding>,
) {
    for invocation in DIRECT_PRINT.find_iter(source) {
        emit_qualified_print_finding(path, source, invocation, cli_main_lines, findings);
    }
}

fn emit_qualified_print_finding(
    path: &str,
    source: &str,
    invocation: regex::Match<'_>,
    cli_main_lines: &BTreeSet<usize>,
    findings: &mut Vec<Finding>,
) {
    let line = line_at(source, invocation.start());
    if cli_main_lines.contains(&line) {
        return;
    }
    let open = invocation.end() - 1;
    let Some(close) = quote_aware_matching_delimiter(source, open, b'(', b')') else {
        return;
    };
    let mut result = finding(
        "dart-print",
        path,
        line,
        "print call left in application code",
        "medium",
    );
    result.end_line = line_at(source, close);
    findings.push(result);
}

fn secret_findings(path: &str, line: usize, source: &str, masked: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for declaration in STRING_DECLARATION.captures_iter(source) {
        let name_capture = declaration.name("name").unwrap();
        let name = name_capture.as_str();
        if masked.get(name_capture.range()) != Some(name) || !SENSITIVE_NAME.is_match(name) {
            continue;
        }
        let value = declaration.name("value").unwrap().as_str();
        if looks_like_secret(value)
            && !is_public_protocol_identifier(name, value)
            && !GRAPHQL_OPERATION.is_match(value.trim_start())
            && !is_deterministic_test_fixture_secret(path, value)
        {
            findings.push(finding(
                "dart-hardcoded-secret",
                path,
                line,
                &format!("possible hardcoded secret assigned to `{name}`"),
                "high",
            ));
        }
    }
    findings
}

fn looks_like_secret(value: &str) -> bool {
    let normalized = value.trim();
    let lower = normalized.to_ascii_lowercase();
    if normalized.contains("-----BEGIN ") && normalized.contains("PRIVATE KEY-----") {
        return true;
    }
    if normalized.len() < 12
        || [
            "password",
            "changeme",
            "your-secret",
            "your_api_key",
            "placeholder",
            "example",
        ]
        .contains(&lower.as_str())
    {
        return false;
    }
    if normalized
        .chars()
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && normalized
            .chars()
            .all(|character| character.is_ascii_alphanumeric())
        && !normalized
            .chars()
            .any(|character| character.is_ascii_digit())
    {
        return false;
    }
    let has_lower = normalized
        .chars()
        .any(|character| character.is_ascii_lowercase());
    let has_upper = normalized
        .chars()
        .any(|character| character.is_ascii_uppercase());
    let has_digit = normalized
        .chars()
        .any(|character| character.is_ascii_digit());
    has_lower && (has_upper || has_digit)
}

fn is_public_protocol_identifier(name: &str, value: &str) -> bool {
    URI_SCHEME.is_match(value)
        || name.to_ascii_lowercase().contains("useragent")
        || name.to_ascii_lowercase().contains("user_agent")
}

fn is_deterministic_test_fixture_secret(path: &str, value: &str) -> bool {
    TEST_PATH.is_match(path) && NUMBERED_FIXTURE_CREDENTIAL.is_match(value.trim())
}

fn command_line_main_lines(path: &str, source: &str) -> BTreeSet<usize> {
    if !path.starts_with("bin/") && !path.starts_with("tool/") {
        return BTreeSet::new();
    }
    let mut lines = BTreeSet::new();
    for declaration in MAIN_FUNCTION.find_iter(source) {
        let open = declaration.end() - 1;
        let Some(close) = quote_aware_matching_delimiter(source, open, b'{', b'}') else {
            continue;
        };
        let start_line = line_at(source, declaration.start());
        let end_line = line_at(source, close);
        lines.extend(start_line..=end_line);
    }
    lines
}

fn blocking_async_operations(path: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut async_depth = 0isize;
    for (index, raw) in source.split('\n').enumerate() {
        let line = raw.trim();
        if line.contains(" async") || line.starts_with("async ") {
            async_depth = 1;
        }
        if async_depth > 0 {
            async_depth += raw.bytes().filter(|byte| *byte == b'{').count() as isize;
            async_depth -= raw.bytes().filter(|byte| *byte == b'}').count() as isize;
        }
        if async_depth > 0 && BLOCKING_OPERATION.is_match(line) {
            findings.push(finding(
                "dart-blocking-in-async",
                path,
                index + 1,
                "blocking operation used in async code",
                "medium",
            ));
        }
        if async_depth > 0 && line.starts_with('}') {
            async_depth = 0;
        }
    }
    findings
}

fn process_shell_invocations(path: &str, source: &str, masked: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for invocation in PROCESS_INVOCATION.find_iter(masked) {
        let open = invocation.end() - 1;
        let Some(close) = quote_aware_matching_delimiter(masked, open, b'(', b')') else {
            continue;
        };
        if RUN_IN_SHELL.is_match(&masked[open + 1..close]) {
            findings.push(finding(
                "dart-process-shell",
                path,
                line_at(source, invocation.start()),
                "process launched through a shell",
                "high",
            ));
        }
    }
    findings
}

fn broad_catches(path: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for clause in CATCH_CLAUSE.captures_iter(source) {
        let whole = clause.get(0).unwrap();
        let prefix_start = whole.start().saturating_sub(2_000);
        let prefix = &source[prefix_start..whole.start()];
        if TYPED_CATCH_PREFIX.is_match(prefix) {
            continue;
        }
        let open = whole.end() - 1;
        let Some(close) = quote_aware_matching_delimiter(source, open, b'{', b'}') else {
            continue;
        };
        let body = &source[open + 1..close];
        let parameters = clause.get(1).unwrap().as_str();
        let names = parameters
            .split(',')
            .map(str::trim)
            .filter(|name| IDENTIFIER.is_match(name))
            .collect::<Vec<_>>();
        let forwards = RETHROW.is_match(body)
            || (names.len() >= 2
                && Regex::new(&format!(
                    r"\bcompleteError\s*\(\s*{}\s*,\s*{}\s*\)",
                    regex::escape(names[0]),
                    regex::escape(names[1])
                ))
                .unwrap()
                .is_match(body));
        if !forwards {
            let line = line_at(source, whole.start());
            let mut result = finding(
                "dart-broad-catch",
                path,
                line,
                "catch clause catches every exception type",
                "high",
            );
            result.end_line = line_at(source, close);
            findings.push(result);
        }
    }
    findings
}

fn unreachable_statements(path: &str, masked_lines: &[String]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (index, line) in masked_lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if !UNCONDITIONAL_FLOW.is_match(trimmed) {
            continue;
        }
        let indentation = line.len() - trimmed.len();
        for (next_index, next) in masked_lines.iter().enumerate().skip(index + 1) {
            let next_trimmed = next.trim_start();
            if next_trimmed.is_empty() {
                continue;
            }
            let next_indentation = next.len() - next_trimmed.len();
            if next_trimmed.starts_with('}') || next_indentation < indentation {
                break;
            }
            findings.push(finding(
                "dart-unreachable-statement",
                path,
                next_index + 1,
                "statement is unreachable after unconditional control flow",
                "high",
            ));
            break;
        }
    }
    findings
}

fn finding(code: &str, path: &str, line: usize, message: &str, confidence: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Dart core rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Dart core rule severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static DYNAMIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bdynamic\b").unwrap());
static LATE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?ms)^[ \t]*(?:(?:static|external|covariant)[ \t]+)*late[ \t]+(.+?)(?:;|=)")
        .unwrap()
});
static DIRECT_PRINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[^.\w])print\s*\(").unwrap());
static STRING_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:(?:const|final|var|late(?:\s+final)?)\s+(?:[A-Za-z_]\w*(?:<[^;=]+>)?\s+)?|[A-Za-z_]\w*(?:<[^;=]+>)?\s+)(?P<name>[A-Za-z_]\w*)\s*=\s*r?[\"'](?P<value>[^\"'\r\n]*)[\"']"#).unwrap()
});
static SENSITIVE_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)password|secret|api_?key|access_?token|auth_?token|token|nonce|private_?key")
        .unwrap()
});
static SENSITIVE_RANDOM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:const|final|var|late|[A-Za-z_]\w*)\s+(?:[A-Za-z_]\w*\s+)?([A-Za-z_]\w*)\s*=.*\bRandom\s*\(").unwrap()
});
static URI_SCHEME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*://").unwrap());
static GRAPHQL_OPERATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:query|mutation|subscription|fragment)\b").unwrap());
static TEST_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|/)(?:test|tests)(?:/|$)|_test\.dart$").unwrap());
static NUMBERED_FIXTURE_CREDENTIAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^[a-z]+(?:[-_][a-z]+)+[-_]\d{1,6}$").unwrap());
static MAIN_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:void|Future(?:<[^>]+>)?)\s+main\s*\([^)]*\)\s*(?:async\s*)?\{").unwrap()
});
static BLOCKING_OPERATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:sleep|readAsStringSync|writeAsStringSync|readAsBytesSync)\s*\(").unwrap()
});
static PROCESS_INVOCATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bProcess\.(?:run|start)\s*\(").unwrap());
static RUN_IN_SHELL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\brunInShell\s*:\s*true\b").unwrap());
static CATCH_CLAUSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bcatch\s*\(([^)]*)\)\s*\{").unwrap());
static TYPED_CATCH_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bon\s+[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:<[^>]+>)?\s*$").unwrap()
});
static RETHROW: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\brethrow\b").unwrap());
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
static UNCONDITIONAL_FLOW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:return\b[^;]*;|throw\b[^;]*;|rethrow\s*;|break(?:\s+\w+)?\s*;|continue(?:\s+\w+)?\s*;)\s*$").unwrap()
});

#[cfg(test)]
mod tests;
