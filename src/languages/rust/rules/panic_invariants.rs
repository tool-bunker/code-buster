use super::lexical::{rust_literal_end, rust_string_body};
use super::syntax::{escaped_format_arguments, matching_delimiter, top_level_ranges};
use super::{CommentRange, RUST_FUNCTION_DECLARATION, RustFile, is_safety_expression_prefix};
use crate::languages::rust::panic_guards;
use crate::languages::rust::regex_contracts::RegexContracts;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn is_proven_panic_invariant(
    code: &str,
    file: &RustFile<'_>,
    call_offset: usize,
) -> bool {
    match code {
        "rust-panic-macro" => panic_macro_is_invariant(file, call_offset),
        "rust-unwrap" | "rust-expect" => recoverable_panic_is_invariant(code, file, call_offset),
        _ => false,
    }
}

fn panic_macro_is_invariant(file: &RustFile<'_>, call_offset: usize) -> bool {
    let source = file.source;
    let line_end = source[call_offset..]
        .find('\n')
        .map_or(source.len(), |offset| call_offset + offset);
    PANIC_INVARIANT_MESSAGE.is_match(&source[call_offset..line_end])
        || containing_function_documents_panic(file, call_offset)
}

fn recoverable_panic_is_invariant(code: &str, file: &RustFile<'_>, call_offset: usize) -> bool {
    if local_panic_invariant(file, call_offset)
        || containing_function_documents_panic(file, call_offset)
        || expect_call_is_proven_custom(code, file, call_offset)
    {
        return true;
    }
    let statement_start = file.masked[..call_offset]
        .rfind(';')
        .map_or(0, |offset| offset + 1);
    if code == "rust-expect"
        && documented_utf8_reconstruction(
            &file.source[statement_start..call_offset],
            &file.source[call_offset..],
        )
    {
        return true;
    }
    let statement_end = file.masked[call_offset..]
        .find(';')
        .map_or(file.source.len(), |offset| call_offset + offset + 1);
    let statement = &file.source[statement_start..statement_end];
    if statement_documents_panic_invariant(code, file, statement_start, statement) {
        return true;
    }
    regex_constructor_is_invariant(file.source, &file.masked, statement_start, call_offset)
}

fn expect_call_is_proven_custom(code: &str, file: &RustFile<'_>, call_offset: usize) -> bool {
    if code != "rust-expect" {
        return false;
    }
    if receiver_has_explicit_nonstandard_type(file.source, call_offset) {
        return true;
    }
    let Some(open) = file.masked[call_offset..]
        .find('(')
        .map(|offset| call_offset + offset)
    else {
        return false;
    };
    let Some(close) = matching_delimiter(&file.masked, open, b'(', b')') else {
        return false;
    };
    ASSOCIATED_VALUE_ARGUMENT.is_match(file.source[open + 1..close].trim())
}

fn receiver_has_explicit_nonstandard_type(source: &str, call_offset: usize) -> bool {
    let prefix = &source[..call_offset];
    let Some((receiver_start, receiver)) = receiver_before_call(prefix) else {
        return false;
    };
    declared_receiver_type(prefix, receiver_start, receiver).is_some_and(|type_name| {
        let leaf = type_name.rsplit("::").next().unwrap_or(type_name);
        !matches!(leaf, "Option" | "Result")
    })
}

fn receiver_before_call(prefix: &str) -> Option<(usize, &str)> {
    let receiver_end = prefix.len();
    let receiver_start = prefix
        .as_bytes()
        .iter()
        .rposition(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
        .map_or(0, |offset| offset + 1);
    (receiver_start != receiver_end)
        .then(|| (receiver_start, &prefix[receiver_start..receiver_end]))
}

fn declared_receiver_type<'a>(
    prefix: &'a str,
    receiver_start: usize,
    receiver: &str,
) -> Option<&'a str> {
    for (offset, _) in prefix[..receiver_start].rmatch_indices(receiver) {
        if offset > 0 {
            let previous = prefix.as_bytes()[offset - 1];
            if previous.is_ascii_alphanumeric() || previous == b'_' {
                continue;
            }
        }
        let after_receiver = &prefix[offset + receiver.len()..];
        let Some(declaration) = after_receiver.trim_start().strip_prefix(':') else {
            continue;
        };
        if let Some(type_name) = declared_type_name(declaration) {
            return Some(type_name);
        }
    }
    None
}

fn declared_type_name(mut declaration: &str) -> Option<&str> {
    declaration = declaration.trim_start();
    if let Some(borrowed) = declaration.strip_prefix('&') {
        declaration = borrowed.trim_start();
        if declaration.starts_with('\'') {
            declaration = declaration
                .find(char::is_whitespace)
                .map_or("", |end| declaration[end..].trim_start());
        }
        declaration = declaration
            .strip_prefix("mut ")
            .unwrap_or(declaration)
            .trim_start();
    }
    let type_end = declaration
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || character == '_' || character == ':')
        })
        .unwrap_or(declaration.len());
    let type_name = &declaration[..type_end];
    (!type_name.is_empty()).then_some(type_name)
}

fn local_panic_invariant(file: &RustFile<'_>, call_offset: usize) -> bool {
    capture_access_is_invariant(file, call_offset)
        || panic_guards::locally_proven_invariant(file.source, &file.masked, call_offset)
        || panic_guards::format_initialized_string_write(file.source, &file.masked, call_offset)
        || preceding_comment_documents_invariant(file, call_offset)
}

fn capture_access_is_invariant(file: &RustFile<'_>, call_offset: usize) -> bool {
    // Only capture lookups and their lazy fallback chains can use this proof.
    // Avoid indexing a whole file on unrelated calls such as Regex::new(...).unwrap().
    if file.regex_contracts.get().is_none()
        && !matches!(
            panic_guards::receiver_method(&file.masked, call_offset),
            Some("get" | "name" | "or_else")
        )
    {
        return false;
    }
    file.regex_contracts
        .get_or_init(|| RegexContracts::new(file.source, &file.masked))
        .capture_access_is_invariant(file.source, &file.masked, call_offset)
}

fn statement_documents_panic_invariant(
    code: &str,
    file: &RustFile<'_>,
    statement_start: usize,
    statement: &str,
) -> bool {
    expect_statement_documents_invariant(code, statement)
        || string_format_write_is_invariant(file.source, statement_start, statement)
        || literal_parse_is_invariant(statement)
        || static_infallible_construction_is_invariant(statement)
}

fn preceding_comment_documents_invariant(file: &RustFile<'_>, call_offset: usize) -> bool {
    let source = file.source;
    if let Some(index) = file
        .comments
        .iter()
        .rposition(|comment| comment.end <= call_offset)
        && is_safety_expression_prefix(&file.masked[file.comments[index].end..call_offset])
        && RUST_INVARIANT_COMMENT.is_match(file.comment_block_ending_at(index))
    {
        return true;
    }
    let line_start = source[..call_offset]
        .rfind('\n')
        .map_or(0, |offset| offset + 1);
    let mut crossed_macro_declaration = false;
    for line in source[..line_start].lines().rev().take(5) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("//") {
            if RUST_INVARIANT_COMMENT.is_match(trimmed) {
                return true;
            }
            continue;
        }
        if !crossed_macro_declaration && trimmed.starts_with("macro_rules!") {
            crossed_macro_declaration = true;
            continue;
        }
        break;
    }
    false
}

fn string_format_write_is_invariant(source: &str, statement_start: usize, statement: &str) -> bool {
    let write_open = statement
        .rfind("write!(")
        .map(|index| index + "write!(".len());
    let writeln_open = statement
        .rfind("writeln!(")
        .map(|index| index + "writeln!(".len());
    let Some(open) = write_open.into_iter().chain(writeln_open).max() else {
        return false;
    };
    let target_end = statement[open..]
        .find([',', ')'])
        .map_or(statement.len(), |offset| open + offset);
    let target = statement[open..target_end]
        .trim()
        .strip_prefix("&mut ")
        .unwrap_or(statement[open..target_end].trim());
    if target.is_empty()
        || !target
            .bytes()
            .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
    {
        return false;
    }
    source[..statement_start]
        .lines()
        .rev()
        .take(80)
        .take_while(|line| !line.trim_start().starts_with("fn "))
        .any(|line| {
            let line = line.trim();
            line.starts_with("let mut ")
                && line["let mut ".len()..].starts_with(target)
                && line[target.len() + "let mut ".len()..]
                    .trim_start()
                    .starts_with('=')
                && (line.contains("String::new(") || line.contains("String::with_capacity("))
        })
}

fn literal_parse_is_invariant(statement: &str) -> bool {
    STATIC_LITERAL_PARSE.is_match(statement)
}

fn static_infallible_construction_is_invariant(statement: &str) -> bool {
    STATIC_INFALLIBLE_CONSTRUCTION.is_match(statement)
}

fn containing_function_documents_panic(file: &RustFile<'_>, call_offset: usize) -> bool {
    file.panic_contracts
        .get_or_init(|| function_panic_contracts(file.source, &file.masked, &file.comments))
        .iter()
        .rev()
        .find(|(open, close, _)| *open < call_offset && call_offset < *close)
        .is_some_and(|(_, _, documented)| *documented)
}

fn function_panic_contracts(
    source: &str,
    masked: &str,
    comments: &[CommentRange],
) -> Vec<(usize, usize, bool)> {
    if !RUST_PANIC_DOCUMENTATION.is_match(source) {
        return Vec::new();
    }
    let documentation = panic_documentation_ranges(source, masked, comments);
    RUST_FUNCTION_DECLARATION
        .find_iter(masked)
        .filter_map(|declaration| {
            let open = declaration.end() + masked[declaration.end()..].find('{')?;
            if masked[declaration.end()..open].contains(';') {
                return None;
            }
            let close = matching_delimiter(masked, open, b'{', b'}')?;
            let mut cursor = declaration.start();
            let mut documented = false;
            for &(start, end, contract) in documentation.iter().rev() {
                if end > cursor {
                    continue;
                }
                if !RUST_FUNCTION_QUALIFIERS.is_match(&masked[end..cursor]) {
                    break;
                }
                documented |= contract;
                cursor = start;
            }
            Some((open, close, documented))
        })
        .collect()
}

fn panic_documentation_ranges(
    source: &str,
    masked: &str,
    comments: &[CommentRange],
) -> Vec<(usize, usize, bool)> {
    let mut ranges = comments
        .iter()
        .map(|comment| {
            let text = &source[comment.start..comment.end];
            let outer_doc = (text.starts_with("///") && !text.starts_with("////"))
                || (text.starts_with("/**") && !text.starts_with("/***"));
            (
                comment.start,
                comment.end,
                outer_doc && RUST_PANIC_DOCUMENTATION.is_match(text),
            )
        })
        .collect::<Vec<_>>();
    for attribute in RUST_OUTER_ATTRIBUTE.find_iter(masked) {
        let open = attribute.end() - 1;
        let Some(close) = matching_delimiter(masked, open, b'[', b']') else {
            continue;
        };
        let text = source[open + 1..close].trim();
        let contract = text
            .strip_prefix("doc")
            .and_then(|text| text.trim_start().strip_prefix('='))
            .map(str::trim)
            .filter(|literal| literal.starts_with('"') || literal.starts_with('r'))
            .filter(|literal| {
                rust_literal_end(literal.as_bytes(), 0)
                    .is_some_and(|end| literal[end..].trim().is_empty())
            })
            .and_then(rust_string_body)
            .is_some_and(|body| RUST_PANIC_DOCUMENTATION.is_match(body));
        ranges.push((attribute.start(), close + 1, contract));
    }
    ranges.sort_unstable_by_key(|(_, end, _)| *end);
    ranges
}

fn expect_statement_documents_invariant(code: &str, statement: &str) -> bool {
    code == "rust-expect"
        && [
            "rule_catalog::metadata(",
            "rule_catalog::descriptor(",
            "Severity::parse(metadata.default_severity)",
        ]
        .iter()
        .any(|invariant| statement.contains(invariant))
}

fn documented_utf8_reconstruction(receiver: &str, call: &str) -> bool {
    UTF8_RECONSTRUCTION_RECEIVER.is_match(receiver)
        && UTF8_RECONSTRUCTION_MESSAGE
            .captures(call)
            .is_some_and(|capture| {
                let message = &capture["message"];
                UTF8_MASKING_DESCRIPTION.is_match(message)
                    && UTF8_PRESERVATION_DESCRIPTION.is_match(message)
            })
}

fn regex_constructor_is_invariant(
    source: &str,
    masked: &str,
    statement_start: usize,
    call_offset: usize,
) -> bool {
    let statement = &source[statement_start..call_offset];
    let Some(constructor) = ["Regex::new", "regex::Regex::new"]
        .into_iter()
        .filter_map(|name| statement.rfind(name).map(|offset| (offset, name.len())))
        .max_by_key(|(offset, _)| *offset)
    else {
        return false;
    };
    let Some(open) = statement[constructor.0 + constructor.1..]
        .find('(')
        .map(|offset| statement_start + constructor.0 + constructor.1 + offset)
    else {
        return false;
    };
    let Some(close) = matching_delimiter(masked, open, b'(', b')') else {
        return false;
    };
    if close >= call_offset || !source[close + 1..call_offset].trim().is_empty() {
        return false;
    }
    let mut argument = open + 1;
    let argument_end = close;
    argument += source[argument..argument_end]
        .len()
        .saturating_sub(source[argument..argument_end].trim_start().len());
    if source.as_bytes().get(argument) == Some(&b'&') {
        argument += 1;
        while source
            .as_bytes()
            .get(argument)
            .is_some_and(u8::is_ascii_whitespace)
        {
            argument += 1;
        }
    }
    if rust_literal_end(source.as_bytes(), argument).is_some_and(|end| {
        let trailing = source[end..argument_end].trim();
        trailing.is_empty() || trailing == ","
    }) {
        return true;
    }
    literal_concat(
        &source[argument..argument_end],
        &masked[argument..argument_end],
    ) || escaped_format_arguments(source, masked, argument, argument_end)
}

fn literal_concat(source: &str, masked: &str) -> bool {
    let Some(tail) = source.strip_prefix("concat!") else {
        return false;
    };
    let open = source.len() - tail.trim_start().len();
    let Some(close) = matching_delimiter(masked, open, b'(', b')') else {
        return false;
    };
    if !matches!(source[close + 1..].trim(), "" | ",") {
        return false;
    }
    top_level_ranges(masked, open + 1, close)
        .into_iter()
        .all(|(start, end)| {
            let part = source[start..end].trim();
            if part.is_empty() {
                return end == close;
            }
            rust_literal_end(part.as_bytes(), 0) == Some(part.len())
                && rust_string_body(part).is_some()
        })
}

static ASSOCIATED_VALUE_ARGUMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Z][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)+$").unwrap());

static UTF8_RECONSTRUCTION_RECEIVER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bString::from_utf8\s*\(\s*[A-Za-z_]\w*(?:\s*\.\s*[A-Za-z_]\w*)*\s*\)\s*$")
        .unwrap()
});

static UTF8_RECONSTRUCTION_MESSAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\.expect\s*\(\s*"(?P<message>(?:\\.|[^"\\])*)""#).unwrap());

static UTF8_MASKING_DESCRIPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:mask(?:ed|ing)?|structural|structured|normalized|stripped)\b").unwrap()
});

static UTF8_PRESERVATION_DESCRIPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:preserves?|remain(?:s)?)\s+UTF-8\b").unwrap());

static RUST_INVARIANT_COMMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:invariant|ok because|we know|guaranteed|cannot fail|can't fail|impossible|only write to `?string`?)\b",
    )
    .expect("Rust invariant comment regex must compile")
});

static PANIC_INVARIANT_MESSAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bpanic!\s*\([^;\n]*(?:\b(?:impossible|invariant|unreachable)\b|cannot happen|bug(?:\s+for)?\s*:)"#)
        .expect("panic invariant message regex must compile")
});

static STATIC_LITERAL_PARSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r####"(?s)(?:r#*"[^"]*"#*|"(?:\\.|[^"\\])*")\s*\.parse(?:\s*::\s*<[^>]+>)?\s*\(\s*\)\s*\.(?:unwrap|expect)\s*\("####,
    )
    .expect("static literal parse regex must compile")
});

static STATIC_INFALLIBLE_CONSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bNonZero(?:U|I)(?:8|16|32|64|128|size)::new\(\s*[1-9][0-9_]*(?:[iu](?:8|16|32|64|128|size))?\s*\)\s*\.(?:unwrap|expect)\s*\(",
    )
    .expect("statically infallible Rust construction regex must compile")
});

static RUST_OUTER_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#\s*\[").unwrap());

static RUST_FUNCTION_QUALIFIERS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:pub(?:\s*\([^()]*\))?|unsafe|async|const|default|extern)\s+)*$").unwrap()
});

static RUST_PANIC_DOCUMENTATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:#\s*panics\b|\bpanics?\s+if\b|\bwill panic\b)")
        .expect("Rust panic documentation regex must compile")
});
