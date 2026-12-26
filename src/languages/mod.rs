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

/// One-based source line for a byte offset, including offsets inside UTF-8 characters.
fn line_at(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset.min(source.len())]
        .iter()
        .filter(|&&byte| byte == b'\n')
        .count()
        + 1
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
