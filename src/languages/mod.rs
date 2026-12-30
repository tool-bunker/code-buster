pub(crate) mod cpp;
pub(crate) mod csharp;
pub(crate) mod css;
pub(crate) mod dart;
pub(crate) mod functions;
pub(crate) mod go;
pub(crate) mod html;
pub(crate) mod java;
pub(crate) mod lua;
pub(crate) mod mojo;
pub(crate) mod nim;
pub(crate) mod odin;
pub(crate) mod python;
pub(crate) mod registry;
pub(crate) mod rust;
pub(crate) mod shell;
pub(crate) mod sql;
pub(crate) mod typescript;
pub(crate) mod wren;

pub(crate) use registry::*;

/// Net grouping depth in a line with strings and comments masked.
pub(crate) fn bracket_delta(line: &str) -> isize {
    line.chars().fold(0, |depth, character| match character {
        '(' | '[' | '{' => depth + 1,
        ')' | ']' | '}' => depth - 1,
        _ => depth,
    })
}

/// One-based source line for a byte offset, including offsets inside UTF-8 characters.
fn line_at(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset.min(source.len())]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        + 1
}

// C-family and Go checks share literal criteria, but filter identifiers separately.
fn looks_like_credential(lower_literal: &str) -> bool {
    const PLACEHOLDERS: &[&str] = &["example", "placeholder", "changeme", "test"];
    lower_literal.len() >= 12
        && !lower_literal.contains([' ', '/'])
        && !PLACEHOLDERS.iter().any(|part| lower_literal.contains(part))
        && lower_literal
            .bytes()
            .any(|byte| byte.is_ascii_digit() || matches!(byte, b'-' | b'_'))
        && lower_literal.bytes().any(|byte| byte.is_ascii_alphabetic())
}

pub(crate) fn strip_quoted_literals(line: &str) -> String {
    let mut result = String::with_capacity(line.len());
    let mut quote = None;
    let mut escaped = false;
    for character in line.chars() {
        if let Some(delimiter) = quote {
            if escaped {
                escaped = false;
            } else if character == '\\' {
                escaped = true;
            } else if character == delimiter {
                quote = None;
            }
        } else if matches!(character, '"' | '\'' | '`') {
            quote = Some(character);
        } else {
            result.push(character);
        }
    }
    result
}
