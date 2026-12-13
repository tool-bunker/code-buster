use super::CommentRange;
use crate::languages::rust::test_scopes;
use std::collections::BTreeSet;

#[derive(Default)]
pub(crate) struct RustProductionSource {
    pub code: String,
    pub test_lines: BTreeSet<usize>,
}

impl RustProductionSource {
    pub fn new(source: &str) -> Self {
        let (code, test_lines) = function_lexical_facts(source);
        let code = if test_lines.is_empty() {
            code
        } else {
            blank_test_lines(&code, &test_lines)
        };
        Self { code, test_lines }
    }
}

pub(crate) fn blank_test_lines(source: &str, tests: &BTreeSet<usize>) -> String {
    let mut masked = String::with_capacity(source.len());
    for (index, line) in source.split('\n').enumerate() {
        if index > 0 {
            masked.push('\n');
        }
        if tests.contains(&index) {
            masked.extend(std::iter::repeat_n(' ', line.len()));
        } else {
            masked.push_str(line);
        }
    }
    masked
}

pub(crate) fn function_lexical_facts(source: &str) -> (String, BTreeSet<usize>) {
    let masked = source_lexical_mask(source);
    let test_lines = test_scopes::test_lines(source, &masked);
    (masked, test_lines)
}

pub(crate) fn source_lexical_mask(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut masked = bytes.to_vec();
    let mut index = 0usize;
    while index < bytes.len() {
        match rust_scan_transition(bytes, index) {
            RustScanTransition::Advance => index += 1,
            RustScanTransition::Comment(end) | RustScanTransition::Literal(end) => {
                mask_range(&mut masked, index, end);
                index = end;
            }
        }
    }
    String::from_utf8(masked).expect("masked Rust must remain UTF-8")
}

enum RustScanTransition {
    Advance,
    Comment(usize),
    Literal(usize),
}

pub(crate) fn rust_comment_ranges(
    source: &str,
) -> impl Iterator<Item = std::ops::Range<usize>> + '_ {
    let bytes = source.as_bytes();
    let mut index = 0;
    std::iter::from_fn(move || {
        while index < bytes.len() {
            let start = index;
            match rust_scan_transition(bytes, index) {
                RustScanTransition::Advance => index += 1,
                RustScanTransition::Literal(end) => index = end,
                RustScanTransition::Comment(end) => {
                    index = end;
                    return Some(start..end);
                }
            }
        }
        None
    })
}

pub(super) fn scan_rust(source: &str) -> (String, String, Vec<CommentRange>) {
    let bytes = source.as_bytes();
    let mut masked = bytes.to_vec();
    let mut comments_masked = bytes.to_vec();
    let mut comments = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        match rust_scan_transition(bytes, index) {
            RustScanTransition::Advance => index += 1,
            RustScanTransition::Comment(end) => {
                mask_range(&mut masked, index, end);
                mask_range(&mut comments_masked, index, end);
                comments.push(CommentRange { start: index, end });
                index = end;
            }
            RustScanTransition::Literal(end) => {
                mask_range(&mut masked, index, end);
                index = end;
            }
        }
    }
    (
        String::from_utf8(masked).expect("masked Rust must remain UTF-8"),
        String::from_utf8(comments_masked).expect("comment-masked Rust must remain UTF-8"),
        comments,
    )
}

fn rust_scan_transition(source: &[u8], index: usize) -> RustScanTransition {
    match source[index] {
        b'/' if starts_with(source, index, b"//") => {
            let end = source[index..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(source.len(), |offset| index + offset);
            RustScanTransition::Comment(end)
        }
        b'/' if starts_with(source, index, b"/*") => {
            RustScanTransition::Comment(rust_block_comment_end(source, index))
        }
        b'r' | b'b' | b'c' | b'"' | b'\'' => rust_literal_end(source, index)
            .map_or(RustScanTransition::Advance, RustScanTransition::Literal),
        _ => RustScanTransition::Advance,
    }
}

fn rust_block_comment_end(source: &[u8], mut index: usize) -> usize {
    let mut depth = 0usize;
    while index < source.len() {
        if starts_with(source, index, b"/*") {
            depth += 1;
            index += 2;
        } else if starts_with(source, index, b"*/") {
            depth -= 1;
            index += 2;
            if depth == 0 {
                break;
            }
        } else {
            index += 1;
        }
    }
    index
}

fn mask_range(bytes: &mut [u8], start: usize, end: usize) {
    for byte in &mut bytes[start..end] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}

enum RustLiteralKind {
    Raw { body_start: usize, hashes: usize },
    Quoted { body_start: usize },
    Character { body_start: usize },
}

pub(super) fn rust_literal_end(source: &[u8], start: usize) -> Option<usize> {
    match rust_literal_kind(source, start)? {
        RustLiteralKind::Raw { body_start, hashes } => {
            Some(rust_raw_literal_end(source, body_start, hashes))
        }
        RustLiteralKind::Quoted { body_start } => Some(rust_quoted_literal_end(source, body_start)),
        RustLiteralKind::Character { body_start } => rust_character_literal_end(source, body_start),
    }
}

fn rust_literal_kind(source: &[u8], start: usize) -> Option<RustLiteralKind> {
    let mut prefix = start;
    let raw_prefix = if starts_with(source, start, b"br") || starts_with(source, start, b"rb") {
        prefix += 2;
        true
    } else if source.get(start).is_some_and(|byte| b"rbc".contains(byte)) {
        prefix += 1;
        source[start] == b'r'
    } else {
        false
    };
    if source.get(prefix) == Some(&b'#') {
        let mut hashes = 0usize;
        while source.get(prefix + hashes) == Some(&b'#') {
            hashes += 1;
        }
        let quote = prefix + hashes;
        return (source.get(quote) == Some(&b'"') && raw_prefix).then_some(RustLiteralKind::Raw {
            body_start: quote + 1,
            hashes,
        });
    }
    if source.get(prefix) == Some(&b'"') {
        return Some(if raw_prefix {
            RustLiteralKind::Raw {
                body_start: prefix + 1,
                hashes: 0,
            }
        } else {
            RustLiteralKind::Quoted {
                body_start: prefix + 1,
            }
        });
    }
    let character_start = if source.get(start) == Some(&b'b') {
        start + 1
    } else {
        start
    };
    (source.get(character_start) == Some(&b'\'')).then_some(RustLiteralKind::Character {
        body_start: character_start + 1,
    })
}

fn rust_raw_literal_end(source: &[u8], body_start: usize, hashes: usize) -> usize {
    let mut index = body_start;
    while index < source.len() {
        if source[index] == b'"'
            && (0..hashes).all(|hash| source.get(index + 1 + hash) == Some(&b'#'))
        {
            return (index + 1 + hashes).min(source.len());
        }
        index += 1;
    }
    source.len()
}

fn rust_quoted_literal_end(source: &[u8], body_start: usize) -> usize {
    let mut index = body_start;
    while index < source.len() {
        if source[index] == b'\\' {
            index = (index + 2).min(source.len());
            continue;
        }
        let closes = source[index] == b'"';
        index += 1;
        if closes {
            break;
        }
    }
    index.min(source.len())
}

fn rust_character_literal_end(source: &[u8], body_start: usize) -> Option<usize> {
    let first = *source.get(body_start)?;
    let width = match first {
        b'\\' => match source.get(body_start + 1)? {
            b'x' => 4,
            b'u' => {
                let digits = source.get(body_start + 2..)?.strip_prefix(b"{")?;
                digits.iter().position(|byte| *byte == b'}')? + 4
            }
            _ => 2,
        },
        b'\n' | b'\r' | b'\'' => return None,
        byte => usize::from(if byte.is_ascii() {
            1
        } else {
            byte.leading_ones() as u8
        }),
    };
    let close = body_start + width;
    (source.get(close) == Some(&b'\'')).then_some(close + 1)
}

fn starts_with(source: &[u8], start: usize, pattern: &[u8]) -> bool {
    source.get(start..start + pattern.len()) == Some(pattern)
}

pub(super) fn rust_string_body(literal: &str) -> Option<&str> {
    let first_quote = literal.find('"')?;
    let last_quote = literal.rfind('"')?;
    literal.get(first_quote + 1..last_quote)
}
