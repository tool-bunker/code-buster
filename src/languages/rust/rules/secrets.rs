use super::lexical::{rust_literal_end, rust_string_body};
use super::syntax::skip_ascii_whitespace;
use super::{RustFile, finding};
use crate::findings::Finding;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_hardcoded_secrets(
    path: &str,
    file: &RustFile<'_>,
    findings: &mut Vec<Finding>,
) {
    for declaration in SECRET_DECLARATION.captures_iter(&file.masked) {
        let (Some(matched), Some(name)) = (declaration.get(0), declaration.get(1)) else {
            continue;
        };
        if file.excluded(matched.start()) {
            continue;
        }
        let mut literal_start = skip_ascii_whitespace(file.source, matched.end());
        if file.source.as_bytes().get(literal_start) == Some(&b'&') {
            literal_start = skip_ascii_whitespace(file.source, literal_start + 1);
        }
        let Some(literal_end) = rust_literal_end(file.source.as_bytes(), literal_start) else {
            continue;
        };
        let literal = &file.source[literal_start..literal_end];
        if !looks_like_hardcoded_secret(name.as_str(), literal) {
            continue;
        }
        findings.push(finding(
            "rust-hardcoded-secret",
            path,
            file.line_at(matched.start()),
            &format!(
                "hardcoded string assigned to credential-like `{}`",
                name.as_str()
            ),
        ));
    }
}

fn looks_like_hardcoded_secret(name: &str, literal: &str) -> bool {
    let Some(value) = rust_string_body(literal).map(str::trim) else {
        return false;
    };
    if value.contains("-----BEGIN ") && value.contains("PRIVATE KEY-----") {
        return true;
    }
    let Some(kind) = secret_name_kind(name) else {
        return false;
    };
    if value.is_empty()
        || value.contains("://")
        || is_symbolic_secret_label(value)
        || is_secret_placeholder(name, value)
    {
        return false;
    }
    match kind {
        SecretNameKind::Direct => {
            value.len() >= 6 && value.bytes().any(|byte| byte.is_ascii_alphanumeric())
        }
        SecretNameKind::Token => looks_like_token_secret(value),
    }
}

fn is_symbolic_secret_label(value: &str) -> bool {
    (value.starts_with('$') && value.contains("::"))
        || (value.len() > 4
            && value.starts_with("__")
            && value.ends_with("__")
            && value[2..value.len() - 2]
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
}

enum SecretNameKind {
    Direct,
    Token,
}

fn secret_name_kind(name: &str) -> Option<SecretNameKind> {
    if [
        "password",
        "passwd",
        "secret",
        "api_key",
        "apikey",
        "client_secret",
        "clientsecret",
        "private_key",
        "privatekey",
        "signing_key",
        "signingkey",
    ]
    .into_iter()
    .any(|candidate| ascii_name_ends_with(name, candidate))
    {
        return Some(SecretNameKind::Direct);
    }
    [
        "token",
        "access_token",
        "accesstoken",
        "auth_token",
        "authtoken",
        "bearer_token",
        "bearertoken",
        "refresh_token",
        "refreshtoken",
        "session_token",
        "sessiontoken",
        "jwt_token",
        "jwttoken",
    ]
    .into_iter()
    .any(|candidate| ascii_name_ends_with(name, candidate))
    .then_some(SecretNameKind::Token)
}

fn looks_like_token_secret(value: &str) -> bool {
    if value.len() < 16 || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return false;
    }
    let symbolic = value
        .bytes()
        .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte));
    !symbolic || value.bytes().any(|byte| byte.is_ascii_digit())
}

fn ascii_name_ends_with(name: &str, candidate: &str) -> bool {
    name.get(name.len().saturating_sub(candidate.len())..)
        .is_some_and(|suffix| suffix.eq_ignore_ascii_case(candidate))
}

fn is_secret_placeholder(name: &str, value: &str) -> bool {
    normalized_ascii_eq(value, name)
        || [
            "password",
            "changeme",
            "yoursecret",
            "yourapikey",
            "placeholder",
            "example",
            "redacted",
            "test",
        ]
        .into_iter()
        .any(|placeholder| normalized_ascii_eq(value, placeholder))
        || ["fake", "mock", "dummy", "test"]
            .into_iter()
            .any(|prefix| normalized_ascii_starts_with(value, prefix))
}

fn normalized_ascii_eq(left: &str, right: &str) -> bool {
    normalized_ascii(left).eq(normalized_ascii(right))
}

fn normalized_ascii_starts_with(value: &str, prefix: &str) -> bool {
    let mut value = normalized_ascii(value);
    normalized_ascii(prefix).all(|expected| value.next() == Some(expected))
}

fn normalized_ascii(value: &str) -> impl Iterator<Item = u8> + '_ {
    value
        .bytes()
        .filter(u8::is_ascii_alphanumeric)
        .map(|byte| byte.to_ascii_lowercase())
}

static SECRET_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)\b(?:const|static|let)\s+(?:mut\s+)?([A-Za-z_]\w*)\s*(?::[^=\n;]+)?=").unwrap()
});
