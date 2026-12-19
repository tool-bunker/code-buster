use super::{FunctionMetrics, FunctionSource, cognitive_increment, scripts, update_indent_depth};
use crate::languages::python::python_string_end;
use regex::Regex;
use std::sync::LazyLock;

static CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|elif|for|while|except)\b").unwrap());
static BOOLEAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:and|or)\b").unwrap());
static MATCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^match\b.*:$").unwrap());
static CASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^case\b").unwrap());

pub(super) fn measure(function: &FunctionSource, following: &[FunctionSource]) -> FunctionMetrics {
    let source = scripts::python_source(function, following);
    let code = executable_source(&source);
    let mut cyclomatic = 1;
    let mut cognitive = 0;
    let mut depth = 0;
    let mut scopes = Vec::new();
    let mut matches = Vec::new();
    for line in code.lines() {
        let trimmed = line.trim();
        let Some(indent) = update_indent_depth(line, trimmed, true, &mut scopes, &mut depth) else {
            continue;
        };
        let controls = CONTROL.find_iter(line).count();
        let (header, arm) = match_signals(&mut matches, indent, trimmed);
        cyclomatic += controls + BOOLEAN.find_iter(line).count() + usize::from(arm);
        let cognitive_controls = controls + usize::from(header);
        cognitive += cognitive_increment(cognitive_controls, depth, line, true);
        if cognitive_controls > 0 && trimmed.ends_with(':') {
            scopes.push(indent);
        }
    }
    FunctionMetrics {
        cyclomatic,
        cognitive,
        length: function.source.trim_end().lines().count(),
        declarative_map: false,
    }
}

// Only the first indentation level of a match suite contains pattern arms.
// Both "match" and "case" are legal variable names elsewhere.
fn match_signals(
    stack: &mut Vec<(usize, Option<usize>)>,
    indent: usize,
    code: &str,
) -> (bool, bool) {
    while stack.last().is_some_and(|(base, _)| indent <= *base) {
        stack.pop();
    }
    let arm = stack
        .last_mut()
        .is_some_and(|(_, level)| *level.get_or_insert(indent) == indent && CASE.is_match(code));
    let header = MATCH.is_match(code);
    if header {
        stack.push((indent, None));
    }
    (header, arm)
}

static FORMATTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\b(?:fr?|rf)["']"#).unwrap());

fn executable_source(source: &str) -> String {
    if !FORMATTED.is_match(source) {
        return crate::dependency_graph::mask_python_strings_and_comments(source);
    }
    let mut scanner = Interpolations {
        bytes: source.as_bytes(),
        code: source.as_bytes().to_vec(),
        offset: 0,
    };
    scanner.expression(0);
    String::from_utf8(scanner.code).unwrap_or_default()
}

struct Interpolations<'a> {
    bytes: &'a [u8],
    code: Vec<u8>,
    offset: usize,
}

impl Interpolations<'_> {
    fn hide_until(&mut self, end: usize) {
        for byte in &mut self.code[self.offset..end] {
            if !matches!(*byte, b'\r' | b'\n') {
                *byte = b' ';
            }
        }
        self.offset = end;
    }

    fn expression(&mut self, level: usize) {
        let mut depth = 0usize;
        while let Some(&byte) = self.bytes.get(self.offset) {
            match byte {
                b'#' => {
                    let end = self.bytes[self.offset..]
                        .iter()
                        .position(|&b| b == b'\n')
                        .map_or(self.bytes.len(), |n| self.offset + n);
                    self.hide_until(end);
                }
                b'\'' | b'"' => self.literal(byte, level),
                b'}' | b':' if level > 0 && depth == 0 => return,
                _ => {
                    match byte {
                        b'(' | b'[' | b'{' => depth += 1,
                        b')' | b']' | b'}' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                    self.offset += 1;
                }
            }
        }
    }

    fn formatted_prefix(&self) -> bool {
        let prefix = self.bytes[..self.offset]
            .iter()
            .rev()
            .take_while(|b| b.is_ascii_alphanumeric() || **b == b'_')
            .take(3)
            .count();
        let prefix = &self.bytes[self.offset - prefix..self.offset];
        [b"f".as_slice(), b"fr", b"rf"]
            .iter()
            .any(|p| prefix.eq_ignore_ascii_case(p))
    }

    fn literal(&mut self, quote: u8, level: usize) {
        if level >= 32 || !self.formatted_prefix() {
            self.hide_until(python_string_end(self.bytes, self.offset));
            return;
        }
        let delimiter = [quote; 3];
        let width = if self.bytes[self.offset..].starts_with(&delimiter) {
            3
        } else {
            1
        };
        self.hide_until(self.offset + width);
        while let Some(&byte) = self.bytes.get(self.offset) {
            let tail = &self.bytes[self.offset..];
            if tail.starts_with(&delimiter[..width]) {
                self.hide_until(self.offset + width);
                return;
            }
            if tail.starts_with(b"{{")
                || (byte == b'\\' && matches!(tail.get(1), Some(b'\\' | b'\'' | b'"')))
            {
                self.hide_until(self.offset + 2);
            } else if byte == b'{' {
                self.field(level + 1);
            } else {
                self.hide_until(self.offset + 1);
            }
        }
    }

    fn field(&mut self, level: usize) {
        self.hide_until(self.offset + 1);
        self.expression(level);
        // Format text is literal, but nested replacement fields execute.
        while let Some(&byte) = self.bytes.get(self.offset) {
            if byte == b'{' && level < 32 {
                self.field(level + 1);
            } else {
                self.hide_until(self.offset + 1);
                if byte == b'}' {
                    break;
                }
            }
        }
    }
}
