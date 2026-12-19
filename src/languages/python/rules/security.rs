use super::policy::{PythonProjectPolicy, expression_has_noqa, is_test_path};
use super::scan::is_python_function_header;
use super::syntax::{code_before_comment, continued_call, leading_indent};
use super::{PYTHON_SIMPLE_ASSIGNMENT, PythonLine, QUOTED_STRING, add_finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn analyze_security(
    path: &str,
    lines: &[&str],
    previous_lines: &[String],
    current: &PythonLine<'_>,
    policy: &PythonProjectPolicy,
    findings: &mut Vec<Finding>,
) {
    let disabled = &policy.disabled;
    report_requests_call(path, lines, current, disabled, findings);
    report_yaml_load(path, lines, current, disabled, findings);
    report_pickle_load(path, current, disabled, findings);
    report_dynamic_sql(path, lines, current, disabled, findings);
    report_hardcoded_secret(path, lines, current, disabled, findings);
    report_weak_hash(path, lines, current, disabled, findings);
    report_unsafe_tempfile(path, current, disabled, findings);
    report_archive_extraction(path, lines, previous_lines, current, policy, findings);
    report_insecure_random_token(path, current, disabled, findings);
    report_sensitive_data_logging(path, current, disabled, findings);
    report_debug_enabled(path, current, disabled, findings);
}

fn report_requests_call(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-requests-timeout") && disabled.contains("py-insecure-tls") {
        return;
    }
    if !REQUESTS_CALL.is_match(current.line()) {
        return;
    }
    let call = continued_call(lines, current.index);
    if !TIMEOUT_ARGUMENT.is_match(&call) {
        add_finding(
            disabled,
            findings,
            path,
            "py-requests-timeout",
            current.number(),
            "requests call has no timeout",
        );
    }
    if DISABLED_TLS.is_match(&call) {
        add_finding(
            disabled,
            findings,
            path,
            "py-insecure-tls",
            current.number(),
            "requests call disables TLS certificate verification",
        );
    }
}

fn report_yaml_load(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-yaml-load") {
        return;
    }
    let line = current.line();
    if !line.contains("yaml.load(")
        || line.contains("SafeLoader")
        || line.contains("safe_load")
        || uses_safe_ruamel_yaml(lines, current.index)
    {
        return;
    }
    add_finding(
        disabled,
        findings,
        path,
        "py-yaml-load",
        current.number(),
        "yaml.load without SafeLoader",
    );
}

fn report_pickle_load(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-pickle") {
        return;
    }
    if PICKLE_LOAD.is_match(current.line()) {
        add_finding(
            disabled,
            findings,
            path,
            "py-pickle",
            current.number(),
            "pickle usage needs trust-boundary review",
        );
    }
}

fn report_dynamic_sql(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-sql-string-build") || current.code.len() == current.stripped.len() {
        return;
    }
    if has_dynamic_sql_string_expression(&current.code)
        && !uses_literal_sql_identifier_choice(lines, current)
        && !expression_has_noqa(lines, current, "S608")
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-sql-string-build",
            current.number(),
            "SQL appears dynamically constructed",
        );
    }
}

fn report_hardcoded_secret(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-hardcoded-secret") {
        return;
    }
    if has_hardcoded_secret(&current.code, path, current.in_expression_continuation)
        && !is_secret_form_metadata(lines, current)
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-hardcoded-secret",
            current.number(),
            "possible hardcoded secret",
        );
    }
}

fn report_weak_hash(
    path: &str,
    lines: &[&str],
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-weak-hash") {
        return;
    }
    if WEAK_HASH.is_match(&current.code)
        && !WEAK_HASH_SAFE_INTENT.is_match(&continued_call(lines, current.index))
    {
        add_finding(
            disabled,
            findings,
            path,
            "py-weak-hash",
            current.number(),
            "MD5 or SHA-1 use needs a security-context review",
        );
    }
}

fn report_unsafe_tempfile(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if current.line().contains("tempfile.mktemp(") {
        add_finding(
            disabled,
            findings,
            path,
            "py-tempfile-mktemp",
            current.number(),
            "tempfile.mktemp is race-prone",
        );
    }
}

fn report_debug_enabled(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-debug-enabled") {
        return;
    }
    let continued_keyword = current.in_expression_continuation
        && current
            .line()
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("debug"));
    if DEBUG_ENABLED.is_match(&current.code) && !continued_keyword {
        add_finding(
            disabled,
            findings,
            path,
            "py-debug-enabled",
            current.number(),
            "debug mode appears enabled",
        );
    }
}

fn report_archive_extraction(
    path: &str,
    lines: &[&str],
    previous_lines: &[String],
    current: &PythonLine<'_>,
    policy: &PythonProjectPolicy,
    findings: &mut Vec<Finding>,
) {
    if policy.disabled.contains("py-unsafe-archive-extract") || !current.line().contains("extract")
    {
        return;
    }
    let Some(captures) = ARCHIVE_EXTRACTION.captures(current.line()) else {
        return;
    };
    let receiver = &captures[1];
    let Some(kind) = archive_receiver_kind(previous_lines, receiver) else {
        return;
    };
    let call = continued_call(lines, current.index);
    if kind == PythonArchiveKind::Tar
        && (policy.tar_data_filter_default || ARCHIVE_DATA_FILTER.is_match(&call))
    {
        return;
    }
    add_finding(
        &policy.disabled,
        findings,
        path,
        "py-unsafe-archive-extract",
        current.number(),
        "archive extraction does not establish a traversal-safe destination",
    );
}

fn report_insecure_random_token(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-insecure-random-token") || !current.stripped.contains('=') {
        return;
    }
    if INSECURE_RANDOM_TOKEN.is_match(&current.stripped) {
        add_finding(
            disabled,
            findings,
            path,
            "py-insecure-random-token",
            current.number(),
            "security-sensitive value uses the predictable random module",
        );
    }
}

fn report_sensitive_data_logging(
    path: &str,
    current: &PythonLine<'_>,
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains("py-sensitive-data-logging") || !current.code.contains('.') {
        return;
    }
    if current.stripped.contains("request.")
        || (!SENSITIVE_LOGGING_CALL.is_match(&current.stripped)
            && !SENSITIVE_FSTRING_LOGGING.is_match(&current.code))
    {
        return;
    }
    add_finding(
        disabled,
        findings,
        path,
        "py-sensitive-data-logging",
        current.number(),
        "logging call includes credential-shaped data",
    );
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PythonArchiveKind {
    Tar,
    Zip,
}

fn archive_receiver_kind(lines: &[String], receiver: &str) -> Option<PythonArchiveKind> {
    for line in lines.iter().rev().map(|line| line.trim()) {
        if let Some(kind) = archive_binding_kind(line, receiver) {
            return Some(kind);
        }
        if line
            .split_once('=')
            .is_some_and(|(target, _)| target.trim() == receiver)
            || is_python_function_header(line)
            || line.starts_with("class ")
        {
            return None;
        }
    }
    None
}

fn archive_binding_kind(line: &str, receiver: &str) -> Option<PythonArchiveKind> {
    for (constructor, kind) in [
        ("tarfile.open(", PythonArchiveKind::Tar),
        ("zipfile.ZipFile(", PythonArchiveKind::Zip),
    ] {
        if let Some((target, value)) = line.split_once('=')
            && target.trim() == receiver
            && value.trim_start().starts_with(constructor)
        {
            return Some(kind);
        }
        if (line.starts_with("with ") || line.starts_with("async with "))
            && line.contains(constructor)
            && line
                .rsplit_once(" as ")
                .is_some_and(|(_, binding)| binding.trim_end_matches(':').trim() == receiver)
        {
            return Some(kind);
        }
    }
    None
}

fn uses_safe_ruamel_yaml(lines: &[&str], index: usize) -> bool {
    for line_index in (0..index).rev() {
        let candidate = code_before_comment(lines[line_index]).trim();
        if YAML_CONSTRUCTION.is_match(candidate) {
            return SAFE_YAML_TYPE.is_match(&continued_call(lines, line_index));
        }
        if candidate
            .split_once('=')
            .is_some_and(|(target, _)| matches!(target.trim(), "yaml" | "yaml.Constructor"))
        {
            return false;
        }
    }
    false
}

fn uses_literal_sql_identifier_choice(lines: &[&str], current: &PythonLine<'_>) -> bool {
    let fields = PYTHON_F_STRING_IDENTIFIER_FIELD
        .captures_iter(&current.code)
        .map(|captures| captures[1].to_owned())
        .collect::<BTreeSet<_>>();
    !fields.is_empty()
        && fields.iter().all(|field| {
            lines[..current.index]
                .iter()
                .rev()
                .take(12)
                .find(|line| {
                    PYTHON_SIMPLE_ASSIGNMENT
                        .captures(line)
                        .is_some_and(|captures| &captures[1] == field)
                })
                .is_some_and(|line| is_literal_sql_identifier_choice(line, field))
        })
}

fn is_literal_sql_identifier_choice(line: &str, field: &str) -> bool {
    let Some((name, value)) = code_before_comment(line).split_once('=') else {
        return false;
    };
    if name.trim() != field {
        return false;
    }
    let Some((when_true, condition_and_false)) = value.split_once(" if ") else {
        return false;
    };
    let Some((_condition, when_false)) = condition_and_false.rsplit_once(" else ") else {
        return false;
    };
    is_sql_identifier_literal(when_true) && is_sql_identifier_literal(when_false)
}

fn is_sql_identifier_literal(expression: &str) -> bool {
    let expression = expression.trim();
    let Some(captures) = SECRET_STRING_LITERAL.captures(expression) else {
        return false;
    };
    let Some(whole) = captures.get(0) else {
        return false;
    };
    let literal = captures
        .get(1)
        .or_else(|| captures.get(2))
        .map_or("", |capture| capture.as_str());
    whole.start() == 0
        && whole.end() == expression.len()
        && literal.chars().enumerate().all(|(index, character)| {
            character == '_'
                || character.is_ascii_alphanumeric()
                    && (index > 0 || character.is_ascii_alphabetic())
        })
}

fn has_dynamic_sql_string_expression(code: &str) -> bool {
    for literal_match in QUOTED_STRING.find_iter(code) {
        let literal = literal_match.as_str();
        if !SQL_STATEMENT.is_match(literal) {
            continue;
        }
        let before = &code[..literal_match.start()];
        let after = &code[literal_match.end()..];
        let interpolated_f_string =
            PYTHON_F_STRING_PREFIX.is_match(before) && has_unescaped_f_string_field(literal);
        if interpolated_f_string
            || DYNAMIC_SQL_LITERAL_SUFFIX.is_match(after)
            || DYNAMIC_SQL_LITERAL_PREFIX.is_match(before)
        {
            return true;
        }
    }
    false
}

fn has_unescaped_f_string_field(literal: &str) -> bool {
    let bytes = literal.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] != b'{' || bytes.get(index.wrapping_sub(1)) == Some(&b'{') {
            continue;
        }
        let Some(relative_close) = bytes[index + 1..].iter().position(|byte| *byte == b'}') else {
            continue;
        };
        let close = index + 1 + relative_close;
        if close > index + 1 && bytes.get(close + 1) != Some(&b'}') {
            return true;
        }
    }
    false
}

fn has_hardcoded_secret(code: &str, path: &str, in_expression_continuation: bool) -> bool {
    if !code.contains(['=', ':']) || !code.contains(['\'', '"']) {
        return false;
    }
    let secret = HARDCODED_SECRET_MAP_ENTRY
        .find(code)
        .filter(|matched| !is_inside_quoted_string(code, matched.start()))
        .or_else(|| {
            (!in_expression_continuation)
                .then(|| HARDCODED_SECRET_ASSIGNMENT.find(code))
                .flatten()
        });
    let Some(secret) = secret else {
        return false;
    };
    let text = secret.as_str();
    if REPEATED_FILLER_SECRET.is_match(code)
        || EMPTY_HARDCODED_SECRET.is_match(code)
        || is_symbolic_secret_value(text)
        || is_secret_metadata_label(text)
        || is_placeholder_secret(text, path)
        || is_non_alphanumeric_secret_marker(text)
    {
        return false;
    }
    true
}

fn is_inside_quoted_string(code: &str, offset: usize) -> bool {
    QUOTED_STRING
        .find_iter(code)
        .any(|literal| literal.start() < offset && offset < literal.end())
}

fn is_secret_form_metadata(lines: &[&str], current: &PythonLine<'_>) -> bool {
    if !HARDCODED_SECRET_MAP_ENTRY.is_match(&current.code) {
        return false;
    }
    if is_secret_form_metadata_container(&current.code) {
        return true;
    }

    let mut outer_indent = current.indent;
    for raw in lines[..current.index].iter().rev() {
        let code = code_before_comment(raw).trim();
        if code.is_empty() {
            continue;
        }
        let indent = leading_indent(raw);
        if indent >= outer_indent {
            continue;
        }
        outer_indent = indent;
        if is_secret_form_metadata_container(code) {
            return true;
        }
        if !(code.ends_with('{') || code.ends_with('[')) {
            return false;
        }
    }
    false
}

fn is_secret_form_metadata_container(code: &str) -> bool {
    [
        "\"relabeling\"",
        "'relabeling'",
        "\"placeholders\"",
        "'placeholders'",
    ]
    .iter()
    .any(|name| code.contains(name))
}

fn is_symbolic_secret_value(text: &str) -> bool {
    let Some(name) = SECRET_NAME.find(text) else {
        return false;
    };
    let Some(literal) = SECRET_STRING_LITERAL.captures_iter(text).last() else {
        return false;
    };
    let value = literal
        .get(1)
        .or_else(|| literal.get(2))
        .map_or("", |value| value.as_str());
    let name = normalize_secret(name.as_str());
    let normalized_value = normalize_secret(value);
    name == normalized_value
        || (value.contains('_')
            && value
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
            && normalized_value.ends_with(&name))
        || (name == "token"
            && matches!(value, "current-password" | "new-password" | "one-time-code"))
}

fn is_secret_metadata_label(text: &str) -> bool {
    let Some(literal) = SECRET_STRING_LITERAL.captures_iter(text).last() else {
        return false;
    };
    let value = literal
        .get(1)
        .or_else(|| literal.get(2))
        .map_or("", |value| value.as_str())
        .trim();
    SECRET_METADATA_LABEL.is_match(value)
}

fn normalize_secret(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

fn is_placeholder_secret(text: &str, path: &str) -> bool {
    let Some(literal) = SECRET_STRING_LITERAL.captures_iter(text).last() else {
        return false;
    };
    let value = literal
        .get(1)
        .or_else(|| literal.get(2))
        .map_or("", |value| value.as_str())
        .trim();
    DOCUMENTATION_SECRET_PLACEHOLDER.is_match(value)
        || is_test_path(path) && TEST_SECRET_PLACEHOLDER.is_match(value)
}

fn is_non_alphanumeric_secret_marker(text: &str) -> bool {
    let Some(literal) = SECRET_STRING_LITERAL.captures_iter(text).last() else {
        return false;
    };
    let value = literal
        .get(1)
        .or_else(|| literal.get(2))
        .map_or("", |value| value.as_str());
    !value.is_empty()
        && value
            .chars()
            .all(|character| !character.is_ascii_alphanumeric())
}

static ARCHIVE_EXTRACTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*extract(?:all)?\s*\(").unwrap());

static ARCHIVE_DATA_FILTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\bfilter\s*=\s*["']data["']"#).unwrap());

static INSECURE_RANDOM_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:password|passwd|secret|client_secret|api_?key|token|nonce|otp|session_?id|(?:access|refresh|reset|csrf|verification|auth)_token)\s*=.*\brandom\.(?:choice|choices|randint|randrange|getrandbits)\s*\(",
    )
    .unwrap()
});

static SENSITIVE_LOGGING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:[A-Za-z_]\w*_logger|log|logger|logging)\.(?:debug|info|warning|error|exception|critical)\s*\([^)]*\b(?:password|passwd|secret|client_secret|api_?key|token|nonce|otp|(?:access|refresh|reset|csrf|verification|auth)_token|authorization|cookie)\b",
    )
    .unwrap()
});

static SENSITIVE_FSTRING_LOGGING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:[A-Za-z_]\w*_logger|log|logger|logging)\.(?:debug|info|warning|error|exception|critical)\s*\([^)]*(?:f[r]?|rf)["'][^"'\n]*\{[^}\n]*\b(?:password|passwd|secret|client_secret|api_?key|token|nonce|otp|(?:access|refresh|reset|csrf|verification|auth)_token|authorization|cookie)\b[^}\n]*\}"#,
    )
    .unwrap()
});

static REQUESTS_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^\w.])requests\.(?:get|post|put|patch|delete|request)\(").unwrap()
});

static TIMEOUT_ARGUMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btimeout\s*=").unwrap());

static DISABLED_TLS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bverify\s*=\s*False\b").unwrap());

static PICKLE_LOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bpickle\.loads?\s*\(|\bfrom\s+pickle\s+import\b[^#]*\bloads?\b").unwrap()
});

static WEAK_HASH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)hashlib\.(?:md5|sha1)\(|\.new\(["'](?:md5|sha1)["']"#).unwrap()
});

static WEAK_HASH_SAFE_INTENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\busedforsecurity\s*=\s*False\b").unwrap());

static DEBUG_ENABLED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^\s*debug\s*=\s*true\b|\b(?:app|application)\.run\s*\([^#]*\bdebug\s*=\s*true\b|["']debug["']\s*:\s*true\b)"#,
    )
    .unwrap()
});

static YAML_CONSTRUCTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\byaml\s*=\s*YAML\s*\(").unwrap());

static SAFE_YAML_TYPE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\btyp\s*=\s*["'](?:safe|rt)["']"#).unwrap());

static SQL_STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)^["']\s*(?:select\s+\S+[^\n]*\s+from\b|insert\s+into\b|update\s+[A-Za-z_][\w.]*\s+set\b|delete\s+from\b)"#,
    )
    .unwrap()
});

static PYTHON_F_STRING_PREFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[^\w])(?:f[r]?|r[f])$").unwrap());

static PYTHON_F_STRING_IDENTIFIER_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{([A-Za-z_]\w*)\}").unwrap());

static DYNAMIC_SQL_LITERAL_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:\.format\s*\(|%\s*[A-Za-z_(\[]|\+\s*[^"'])"#).unwrap());

static DYNAMIC_SQL_LITERAL_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\([^)]*\))?|\)|\])\s*\+\s*$").unwrap()
});

static HARDCODED_SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\s*(?:[A-Za-z_]\w*\.)*(?:password|passwd|secret|api_?key|token|access_token|refresh_token|auth_token|bearer_token|client_secret|secret_key)\s*=\s*[rRuUbB]{0,2}(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*(?:[,}\])]|$)"#).unwrap()
});

static HARDCODED_SECRET_MAP_ENTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)["'](?:password|passwd|secret|api_?key|token|access_token|refresh_token|auth_token|bearer_token|client_secret|secret_key)["']\s*:\s*[rRuUbB]{0,2}(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')\s*(?:[,}\])]|$)"#).unwrap()
});

static EMPTY_HARDCODED_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:(?:\b(?:password|passwd|secret|api_?key|token|access_token|refresh_token|auth_token|bearer_token|client_secret|secret_key)\s*=)|(?:["'](?:password|passwd|secret|api_?key|token|access_token|refresh_token|auth_token|bearer_token|client_secret|secret_key)["']\s*:))\s*[rRuUbBfF]{0,2}(?:"\s*"|'\s*')"#).unwrap()
});

static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|\b|["'])(password|passwd|secret|api_?key|token|access_token|refresh_token|auth_token|bearer_token|client_secret|secret_key)(?:\b|["'])"#).unwrap()
});

static SECRET_STRING_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[rRuUbBfF]{0,2}(?:"([^"]*)"|'([^']*)')"#).unwrap());

static DOCUMENTATION_SECRET_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:none|null|undefined|incorrect|invalid|wrong(?:[-_][a-z0-9]+)?|no[-_](?:api[-_]?)?(?:key|auth|token)[-_](?:required|needed)|\[%key:[^]]+%\])$|(?:^|[-_])your(?:[-_])(?:[a-z0-9]+[-_])*(?:key|token|secret|password|credential)(?:$|[-_])|(?:^|[-_])replace[-_]?me(?:$|[-_])").unwrap()
});

static SECRET_METADATA_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:secrets? backend|(?:client )?(?:secret|password|token|api key) (?:field|label|name|identifier|id|endpoint|url))$").unwrap()
});

static TEST_SECRET_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:test|test[-_](?:api[-_]?key|key|token|secret|password)|fc[-_]test)$")
        .unwrap()
});

static REPEATED_FILLER_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:password|passwd|secret|api_key|apikey|token)\w*\s*=\s*[rRuUbBfF]{0,2}["'][^"'\\]["']\s*\*\s*\(?\s*\d+"#).unwrap()
});
