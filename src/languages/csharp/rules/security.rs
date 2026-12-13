use super::masking::strip_strings;
use super::{IDENTIFIER, State};
use regex::Regex;
use std::sync::LazyLock;

fn analyze_credential_security(state: &mut State<'_>, index: usize, line: &str) {
    if contains_hardcoded_secret(state, index) {
        state.add(
            "cs-hardcoded-secret",
            index,
            "possible hardcoded secret",
            false,
        );
    }
    if uses_weak_crypto(state, index, line) {
        state.add(
            "cs-weak-crypto",
            index,
            "weak cryptography API referenced",
            false,
        );
    }
    if (line.contains("new Random(") || line.contains("Random.Shared"))
        && SECRET_IDENTIFIER.is_match(state.raw(index))
    {
        state.add(
            "cs-random-security",
            index,
            "System.Random appears used for security-sensitive value",
            false,
        );
    }
}

pub(super) fn analyze_security(state: &mut State<'_>, index: usize, line: &str) {
    if line.contains("Process.Start")
        && (line.contains("Request.")
            || line.contains("Console.ReadLine")
            || line.contains("args["))
    {
        state.add(
            "cs-process-start-input",
            index,
            "external process is started with apparent user-controlled input",
            false,
        );
    }
    analyze_credential_security(state, index, line);
    if builds_sql_string(state, index) {
        state.add(
            "cs-sql-string-build",
            index,
            "SQL appears to be built with interpolation/concatenation",
            false,
        );
    }
}

fn is_secret_literal(literal: &str, normalized_literal: &str) -> bool {
    !literal.trim().is_empty()
        && (normalized_literal.len() >= 8
            || !normalized_literal.chars().all(|c| c.is_ascii_digit()))
        && !is_placeholder_secret(normalized_literal)
        && !URI_LITERAL.is_match(literal)
        && !SYMBOLIC_SECRET_LITERAL.is_match(literal)
}

fn contains_hardcoded_secret(state: &State<'_>, index: usize) -> bool {
    let Some(assignment) = LITERAL_ASSIGNMENT.captures(state.raw(index)) else {
        return false;
    };
    let identifier = &assignment[1];
    let literal = &assignment[2];
    let normalized_identifier = alphanumeric(identifier).to_ascii_lowercase();
    let normalized_literal = alphanumeric(literal).to_ascii_lowercase();
    let source = state.raw(index).to_ascii_lowercase();
    is_secret_literal(literal, &normalized_literal)
        && SECRET_IDENTIFIER.is_match(identifier)
        && normalized_literal != normalized_identifier
        && !is_lexical_token_literal(
            identifier,
            literal,
            &normalized_identifier,
            &normalized_literal,
        )
        && !NON_CREDENTIAL_KEY.is_match(identifier)
        && !source.contains("environment.getenvironmentvariable")
        && !source.contains("configuration[")
}

fn alphanumeric(value: &str) -> String {
    value.chars().filter(char::is_ascii_alphanumeric).collect()
}

fn is_placeholder_secret(normalized: &str) -> bool {
    matches!(
        normalized,
        "password"
            | "changeme"
            | "yoursecret"
            | "yourapikey"
            | "placeholder"
            | "example"
            | "test"
            | "asdf"
    ) || PLACEHOLDER_SECRET.is_match(normalized)
}

fn is_lexical_token_literal(
    identifier: &str,
    literal: &str,
    normalized_identifier: &str,
    normalized_literal: &str,
) -> bool {
    if literal.contains('-') && normalized_literal.ends_with(normalized_identifier) {
        return true;
    }
    if !identifier.to_ascii_lowercase().ends_with("token") {
        return false;
    }
    let prefix = &normalized_identifier[..normalized_identifier.len() - "token".len()];
    (!prefix.is_empty() && (prefix == normalized_literal || prefix.ends_with(normalized_literal)))
        || PASCAL_LITERAL.is_match(literal)
        || FORMAT_PLACEHOLDER.is_match(literal)
        || (literal.starts_with('<') && literal.ends_with('>'))
}

fn uses_weak_crypto(state: &State<'_>, index: usize, line: &str) -> bool {
    if OBSOLETE_CIPHER.is_match(line) {
        return true;
    }
    if !LEGACY_DIGEST.is_match(line) {
        return false;
    }
    let mut surrounding = state.raw(index).to_ascii_lowercase();
    for candidate in state.lines[index.saturating_sub(12)..index].iter().rev() {
        if METHOD_SIGNATURE.is_match(candidate) {
            surrounding.push(' ');
            surrounding.push_str(&candidate.to_ascii_lowercase());
            break;
        }
    }
    SECURITY_CONTEXT.is_match(&surrounding)
}

fn builds_sql_string(state: &State<'_>, index: usize) -> bool {
    let raw = state.raw(index);
    if !SQL_ASSIGNMENT.is_match(raw) || is_management_query(state, index) {
        return false;
    }
    if (raw.contains("$\"") || raw.contains("$@\"") || raw.contains("@$\""))
        && !interpolation_expressions(raw).is_empty()
    {
        return !only_safe_numeric_sql_interpolation(state, index, raw);
    }
    if !raw.contains('+') {
        return false;
    }
    let expression = strip_strings(raw)
        .split('=')
        .skip(1)
        .collect::<Vec<_>>()
        .join("=");
    DYNAMIC_CONCAT.is_match(&expression)
}

fn is_management_query(state: &State<'_>, index: usize) -> bool {
    let Some(assignment) = ANY_ASSIGNMENT.captures(state.raw(index)) else {
        return false;
    };
    let variable = &assignment[1];
    let lower = variable.to_ascii_lowercase();
    if lower.contains("wmi") || lower.contains("cim") {
        return true;
    }
    let use_pattern = Regex::new(&format!(
        r"\b(?:ManagementObjectSearcher|QueryInstances)\s*\([^;]*\b{}\b",
        regex::escape(variable)
    ))
    .expect("escaped management query regex must compile");
    state.lines[index + 1..state.lines.len().min(index + 25)]
        .iter()
        .any(|line| use_pattern.is_match(line))
}

fn interpolation_expressions(raw: &str) -> Vec<&str> {
    let bytes = raw.as_bytes();
    let mut result = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'{' || (index > 0 && bytes[index - 1] == b'{') {
            index += 1;
            continue;
        }
        let Some(relative_close) = raw[index + 1..].find('}') else {
            break;
        };
        let close = index + 1 + relative_close;
        if close + 1 < bytes.len() && bytes[close + 1] == b'}' {
            index = close + 2;
            continue;
        }
        let expression = &raw[index + 1..close];
        if !expression.contains('{') && !expression.contains('}') {
            result.push(expression);
        }
        index = close + 1;
    }
    result
}

fn only_safe_numeric_sql_interpolation(state: &State<'_>, index: usize, raw: &str) -> bool {
    let expressions = interpolation_expressions(raw);
    !expressions.is_empty()
        && expressions.into_iter().all(|expression| {
            let expression = expression.trim();
            if NUMERIC_CAST.is_match(expression) {
                return true;
            }
            if !IDENTIFIER.is_match(expression) {
                return false;
            }
            for declaration in state.lines[index.saturating_sub(80)..index].iter().rev() {
                if NUMERIC_DECLARATION
                    .captures_iter(declaration)
                    .any(|capture| {
                        capture
                            .get(1)
                            .is_some_and(|name| name.as_str() == expression)
                    })
                {
                    return true;
                }
                if let Some(value) = INFERRED_DECLARATION
                    .captures_iter(declaration)
                    .find(|capture| {
                        capture
                            .get(1)
                            .is_some_and(|name| name.as_str() == expression)
                    })
                    .and_then(|capture| capture.get(2))
                {
                    let value = value.as_str().trim();
                    return NUMERIC_LITERAL.is_match(value) || value.contains(".Ticks");
                }
            }
            false
        })
}

static LITERAL_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b([A-Za-z_]\w*)\s*=\s*(?:@|\$@|@\$)?\"([^\"]*)\""#).unwrap());

static SECRET_IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|_)(?:token|secret|password|passwd|api_?key|nonce|salt)(?:$|_)|(?:access|auth|bearer|refresh|session|jwt|api|client|identity|security|oauth)token$|(?:secret|password|passwd|apikey|nonce|salt)$").unwrap()
});

static NON_CREDENTIAL_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:Map|Preference|Package|Action|Type|Path|Error|Width|Height|Quality|Configuration|Setting|Name|Id|Url|Uri|File|Directory|Certificate)(?:Key|Token|Secret|Password)?$|^HeaderName\w*$").unwrap()
});

static URI_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*://").unwrap());

static SYMBOLIC_SECRET_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:[A-Z][A-Z0-9_]*|[a-z0-9]+(?:_[a-z0-9]+)+|[a-z]+-\d+(?:-[a-z0-9]+)*|[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+|<[A-Za-z0-9_:-]+>|\[[A-Za-z0-9_:-]+\])$").unwrap()
});

static PLACEHOLDER_SECRET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:(?:fake|mock|dummy|test)[a-z0-9]*(?:key|token|secret|password|passwd)|(?:asdf){2,})$",
    )
    .unwrap()
});

static PASCAL_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Za-z0-9]*$").unwrap());

static FORMAT_PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\d+\}").unwrap());

static OBSOLETE_CIPHER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:DES|TripleDES|RC2|RijndaelManaged)\b\s*(?:\(|\.Create\b)").unwrap()
});

static LEGACY_DIGEST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bHashAlgorithmName\.(?:MD5|SHA1)\b|\b(?:MD5|SHA1)\b\s*(?:\(|\.Create\b)").unwrap()
});

static METHOD_SIGNATURE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\s*\([^;]*\)\s*(?:\{|$)").unwrap());

static SECURITY_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:auth|credential|password|passwd|secret|token|signature|signing|certificate|encryption|encrypt|decrypt|keyderivation|key derivation)").unwrap()
});

static SQL_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b\w*(?:sql|query|command)\w*\s*=\s*(?:\$@?|@\$?)?\"[^\"]*\b(?:select|insert|update|delete)\s"#).unwrap()
});

static ANY_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=").unwrap());

static DYNAMIC_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\+\s*[A-Za-z_]\w*|[A-Za-z_]\w*\s*\+)").unwrap());

static NUMERIC_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\((?:s?byte|u?short|u?int|u?long|float|double|decimal)\)\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$").unwrap()
});

static NUMERIC_LITERAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[+-]?\d[\d_]*(?:\.\d[\d_]*)?[fFdDmMuUlL]*$").unwrap());

static NUMERIC_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:const\s+)?(?:s?byte|u?short|u?int|u?long|float|double|decimal)\s+([A-Za-z_]\w*)\b",
    )
    .unwrap()
});

static INFERRED_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bvar\s+([A-Za-z_]\w*)\s*=\s*([^;]+)").unwrap());
