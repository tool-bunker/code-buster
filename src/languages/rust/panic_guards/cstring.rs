use super::USE_DECLARATION;
use super::syntax::{
    contains_receiver, decode_literal, enclosing_block, is_ident_continue, matching_close,
    matching_open, previous_nonspace, trim_range,
};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn cstring_literal_construction(source: &str, masked: &str, unwrap_dot: usize) -> bool {
    let bytes = masked.as_bytes();
    let Some(close) = previous_nonspace(bytes, unwrap_dot).filter(|at| bytes[*at] == b')') else {
        return false;
    };
    let Some(open) = matching_open(bytes, close, b'(', b')') else {
        return false;
    };
    let Some(end) = previous_nonspace(bytes, open).map(|at| at + 1) else {
        return false;
    };
    let start = masked[..end]
        .rfind(|ch: char| ch != ':' && ch != '_' && !ch.is_ascii_alphanumeric())
        .map_or(0, |at| at + 1);
    if !matches!(
        &masked[start..end],
        "CString::new" | "std::ffi::CString::new"
    ) {
        return false;
    }
    let argument = trim_range(source, open + 1, close);
    let text = &source[argument.0..argument.1];
    if text.starts_with('"') || text.starts_with("r\"") || text.starts_with("r#") {
        return decode_literal(text).is_some_and(|value| !value.contains('\0'));
    }
    if text.is_empty() || !text.bytes().all(|byte| is_ident_continue(&byte)) {
        return false;
    }
    root_str_constant(source, masked, text, start)
        .and_then(decode_literal)
        .is_some_and(|value| !value.contains('\0'))
}

fn root_str_constant<'a>(
    source: &'a str,
    masked: &str,
    name: &str,
    call_start: usize,
) -> Option<&'a str> {
    // Restrict resolution to an unambiguous root constant. Nested modules do not
    // inherit root names, and local imports can shadow them.
    if USE_DECLARATION
        .find_iter(masked)
        .any(|item| item.as_str().contains('*') || contains_receiver(item.as_str(), name))
        || MODULE_DECLARATION.find_iter(masked).any(|item| {
            let open = item.end() - 1;
            open < call_start
                && matching_close(masked.as_bytes(), open, b'{', b'}')
                    .is_some_and(|close| call_start < close)
        })
    {
        return None;
    }
    let mut declarations = CONST_DECLARATION
        .captures_iter(masked)
        .filter(|item| &item[1] == name);
    let declaration = declarations.next()?;
    if declarations.next().is_some() {
        return None;
    }
    let whole = declaration.get(0)?;
    if enclosing_block(masked, whole.start()).is_some() {
        return None;
    }
    let end = whole.end() + masked[whole.end()..].find(';')?;
    let equal = whole.end() + masked[whole.end()..end].find('=')?;
    if !masked[whole.end()..equal]
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .eq(b"&str".iter().copied())
    {
        return None;
    }
    let initializer = trim_range(source, equal + 1, end);
    Some(&source[initializer.0..initializer.1])
}

static CONST_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bconst\s+([A-Za-z_]\w*)\s*:").unwrap());

static MODULE_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+[A-Za-z_]\w*\s*\{").unwrap());
