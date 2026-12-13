use super::finding;
use super::syntax::java_code_without_comments;
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn hardcoded_secrets(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let mut in_block_comment = false;
        for (index, raw) in source.split('\n').enumerate() {
            let (line, next_block_state) = java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            if is_hardcoded_secret_candidate(&line) {
                findings.push(hardcoded_secret_finding(path, index + 1));
            }
        }
    }
    findings
}

fn is_hardcoded_secret_candidate(line: &str) -> bool {
    let Some(assignment) = LITERAL_ASSIGNMENT.captures(line) else {
        return false;
    };
    let identifier = &assignment[1];
    let literal = &assignment[2];
    let lower_identifier = identifier.to_ascii_lowercase();
    let lower_literal = literal.to_ascii_lowercase();
    let normalized_identifier = normalize_alphanumeric(&lower_identifier);
    let normalized_literal = normalize_alphanumeric(&lower_literal);

    SECRET_IDENTIFIER.is_match(&lower_identifier)
        && !is_excluded_secret_assignment(
            line,
            identifier,
            literal,
            &lower_identifier,
            &lower_literal,
            &normalized_identifier,
            &normalized_literal,
        )
}

fn is_excluded_secret_assignment(
    line: &str,
    identifier: &str,
    literal: &str,
    lower_identifier: &str,
    lower_literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    literal.trim().is_empty()
        || is_symbolic_credential_reference(
            identifier,
            literal,
            normalized_identifier,
            normalized_literal,
        )
        || is_non_credential_identifier(lower_identifier)
        || is_non_secret_literal(
            literal,
            lower_identifier,
            lower_literal,
            normalized_identifier,
            normalized_literal,
        )
        || is_runtime_secret_lookup(line)
}

fn is_non_credential_identifier(lower_identifier: &str) -> bool {
    NON_CREDENTIAL_KEY.is_match(lower_identifier) || NON_CREDENTIAL_ROLE.is_match(lower_identifier)
}

fn is_non_secret_literal(
    literal: &str,
    lower_identifier: &str,
    lower_literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    normalized_identifier == normalized_literal
        || literal.trim().len() != literal.len()
        || (normalized_literal
            .chars()
            .all(|value| value.is_ascii_digit())
            && normalized_literal.len() < 8)
        || SYMBOLIC_LITERAL.is_match(literal)
        || PLACEHOLDER_LITERAL.is_match(normalized_literal)
        || (CREDENTIAL_PLACEHOLDER.is_match(lower_literal)
            && lower_identifier
                .split('_')
                .any(|part| part == lower_literal))
}

fn is_runtime_secret_lookup(line: &str) -> bool {
    line.to_ascii_lowercase().contains("system.getenv")
        || line.to_ascii_lowercase().contains("getproperty")
}

fn hardcoded_secret_finding(path: &str, line: usize) -> Finding {
    finding(
        "java-hardcoded-secret",
        path,
        line,
        "possible hardcoded secret",
        "medium",
        Vec::new(),
    )
}

fn normalize_alphanumeric(value: &str) -> String {
    value
        .chars()
        .filter(|character| character.is_ascii_alphanumeric())
        .collect()
}

fn is_symbolic_credential_reference(
    identifier: &str,
    literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    if LEXICAL_TOKEN_IDENTIFIER.is_match(identifier) && LEXICAL_TOKEN_LITERAL.is_match(literal) {
        return true;
    }
    if UPPERCASE_IDENTIFIER.is_match(identifier)
        && (literal.contains('%') || literal.contains("{{"))
    {
        return true;
    }
    if (literal.contains('-') || literal.contains('_'))
        && normalized_literal.ends_with(normalized_identifier)
    {
        return true;
    }
    ["key", "token", "password", "secret"].iter().any(|suffix| {
        normalized_identifier
            .strip_suffix(suffix)
            .is_some_and(|prefix| prefix == normalized_literal)
    })
}

pub(super) fn weak_crypto(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let lines = source.split('\n').collect::<Vec<_>>();
        let mut in_block_comment = false;
        for (index, raw) in lines.iter().enumerate() {
            let (code, next_block_state) = java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            if !(OBSOLETE_CIPHER.is_match(&code)
                || LEGACY_DIGEST.is_match(&code) && has_security_context(&lines, index))
            {
                continue;
            }
            findings.push(finding(
                "java-weak-crypto",
                path,
                index + 1,
                "weak cryptography referenced",
                "medium",
                Vec::new(),
            ));
        }
    }
    findings
}

fn has_security_context(lines: &[&str], index: usize) -> bool {
    let mut context = lines[index].to_ascii_lowercase();
    let first = index.saturating_sub(12);
    for previous in (first..index).rev() {
        let candidate = lines[previous];
        if METHOD_CONTEXT.is_match(candidate) {
            context.push(' ');
            context.push_str(&candidate.to_ascii_lowercase());
            break;
        }
    }
    SECURITY_CONTEXT.is_match(&context)
}

static LITERAL_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[^\w$"'])([A-Za-z_$][\w$]*)\s*=\s*"((?:\\.|[^"\\])*)"\s*;"#).unwrap()
});

static SECRET_IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:token|secret|password|passwd|api_?(?:key|secret)|nonce|salt)(?:$|_)")
        .unwrap()
});

static NON_CREDENTIAL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|_)(?:map|preference|package|action|type|path|error|width|height|quality)(?:_|$)",
    )
    .unwrap()
});

static NON_CREDENTIAL_ROLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:prefix|suffix|cache|header|claim|message|name|path|pattern|regex|property|success|failure|template|format|metadata|descriptor|descriptors|label|tag|field|xfield|column|location|description|parameter|expiration|id|redacted|invalid|missing|mismatch|mismatching|option|query)(?:_|$)").unwrap()
});

static UPPERCASE_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Z0-9_]*$").unwrap());

static SYMBOLIC_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:[A-Z][A-Z0-9_]*|[A-Za-z][A-Za-z0-9]*(?:[.:][A-Za-z0-9_]+)+|[A-Za-z0-9_]+[:_]|_[a-z0-9_]+|</?[A-Za-z][A-Za-z0-9_-]*>|\[[A-Za-z][A-Za-z0-9_-]*\]|[a-z]+(?:[A-Z][A-Za-z0-9]*)+)$",
    )
    .unwrap()
});

static PLACEHOLDER_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:changeme|placeholder|example|test|your(?:token|secret|password|apikey)|(?:fake|mock|dummy|test)[a-z0-9]*(?:key|token|secret|password|passwd)|(?:asdf){2,})$").unwrap()
});

static CREDENTIAL_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:token|secret|password|passwd|api[_-]?(?:key|secret)|nonce|salt)$").unwrap()
});

static LEXICAL_TOKEN_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|_)(?:script|parse)_token_[0-9]+$").unwrap());

static LEXICAL_TOKEN_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\.?[a-z][a-z0-9._-]{2,31}$").unwrap());

static LEGACY_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bMessageDigest\s*\.\s*getInstance\s*\(\s*"[^"]*\b(?:MD5|SHA-?1)\b"#).unwrap()
});

static OBSOLETE_CIPHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:Cipher|Mac|SecretKeyFactory|KeyGenerator)\s*\.\s*getInstance\s*\(\s*"[^"]*\b(?:HmacSHA1|DES|RC4)\b"#).unwrap()
});

static METHOD_CONTEXT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_$][\w$]*\s*\([^;]*\)\s*(?:\{|$)").unwrap());

static SECURITY_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:auth|credential|password|passwd|secret|token|signature|signing|certificate|encryption|encrypt|decrypt|keyderivation|key derivation)").unwrap()
});
