use super::super::DelimiterDepth;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}

struct CallbackScanner<'a> {
    source: &'a str,
    candidates: regex::Matches<'static, 'a>,
}

impl<'a> CallbackScanner<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            candidates: CALLBACK_START.find_iter(source),
        }
    }

    fn candidate_end(&self, start: usize, end: usize) -> Option<usize> {
        if self.source[start..end].trim_end().ends_with('{') {
            matching_delimiter(self.source, end - 1, b'{', b'}').map(|close| close + 1)
        } else {
            Some(callback_expression_end(self.source, end))
        }
    }
}

impl Iterator for CallbackScanner<'_> {
    type Item = (usize, usize);

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(candidate) = self.candidates.next() {
            let start = candidate.start();
            if has_non_callback_prefix(self.source, start) {
                continue;
            }
            if let Some(end) = self.candidate_end(start, candidate.end()) {
                return Some((start, end));
            }
        }
        None
    }
}

fn has_non_callback_prefix(source: &str, start: usize) -> bool {
    let previous_word = source[..start]
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .rfind(|word| !word.is_empty())
        .unwrap_or("");
    let previous_byte = source[..start]
        .bytes()
        .rfind(|byte| !byte.is_ascii_whitespace());
    matches!(previous_word, "for" | "if" | "while" | "switch" | "catch")
        || previous_byte.is_some_and(is_identifier_byte)
}

pub(super) fn direct_body(body: &str) -> String {
    let structure = mask_strings(body);
    let mut result = body.as_bytes().to_vec();
    for (start, end) in CallbackScanner::new(&structure) {
        mask_non_newline_bytes(&mut result[start..end]);
    }
    String::from_utf8(result).expect("masked direct body remains UTF-8")
}

fn callback_expression_end(source: &str, start: usize) -> usize {
    let bytes = source.as_bytes();
    let mut depth = DelimiterDepth::default();
    let mut index = start;
    while index < bytes.len() {
        let byte = bytes[index];
        if matches!(byte, b')' | b',' | b';') && depth.is_top_level() {
            return index;
        }
        depth.consume(byte);
        index += 1;
    }
    source.len()
}

pub(super) fn mask_strings(source: &str) -> String {
    StringMasker::new(source).mask()
}

#[derive(Clone, Copy)]
struct StringLiteral {
    delimiter: u8,
    width: usize,
    raw: bool,
}

struct StringMasker<'a> {
    source: &'a [u8],
    output: Vec<u8>,
    index: usize,
}

impl<'a> StringMasker<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source: source.as_bytes(),
            output: source.as_bytes().to_vec(),
            index: 0,
        }
    }

    fn mask(mut self) -> String {
        while self.index < self.source.len() {
            self.consume_next();
        }
        String::from_utf8(self.output).expect("masked Dart strings remain UTF-8")
    }

    fn consume_next(&mut self) {
        let Some(literal) = self.literal_at_index() else {
            self.index += 1;
            return;
        };
        self.consume_literal(literal);
    }

    fn literal_at_index(&self) -> Option<StringLiteral> {
        let delimiter = self.source[self.index];
        if !matches!(delimiter, b'\'' | b'"') {
            return None;
        }
        Some(StringLiteral {
            delimiter,
            width: self.delimiter_width(delimiter),
            raw: self.has_raw_prefix(),
        })
    }

    fn delimiter_width(&self, delimiter: u8) -> usize {
        if self.source.get(self.index + 1) == Some(&delimiter)
            && self.source.get(self.index + 2) == Some(&delimiter)
        {
            3
        } else {
            1
        }
    }

    fn has_raw_prefix(&self) -> bool {
        self.index > 0
            && matches!(self.source[self.index - 1], b'r' | b'R')
            && (self.index == 1
                || !self.source[self.index - 2].is_ascii_alphanumeric()
                    && !matches!(self.source[self.index - 2], b'_' | b'$'))
    }

    fn consume_literal(&mut self, literal: StringLiteral) {
        let start = self.index;
        self.index += literal.width;
        while self.index < self.source.len() {
            if self.consume_escape(literal) {
                continue;
            }
            if self.literal_closes(literal) {
                self.index += literal.width;
                break;
            }
            self.index += 1;
        }
        let end = self.index.min(self.source.len());
        mask_non_newline_bytes(&mut self.output[start..end]);
    }

    fn consume_escape(&mut self, literal: StringLiteral) -> bool {
        if !literal.raw && literal.width == 1 && self.source[self.index] == b'\\' {
            self.index += 2;
            true
        } else {
            false
        }
    }

    fn literal_closes(&self, literal: StringLiteral) -> bool {
        self.source[self.index] == literal.delimiter
            && (literal.width == 1
                || self
                    .source
                    .get(self.index..self.index + literal.width)
                    .is_some_and(|slice| {
                        slice
                            .iter()
                            .all(|candidate| *candidate == literal.delimiter)
                    }))
    }
}

pub(super) fn mask_non_newline_bytes(bytes: &mut [u8]) {
    for byte in bytes {
        if *byte != b'\n' && *byte != b'\r' {
            *byte = b' ';
        }
    }
}

pub(super) fn next_non_whitespace(source: &str, start: usize) -> usize {
    source[start..]
        .char_indices()
        .find(|(_, character)| !character.is_whitespace())
        .map_or(source.len(), |(offset, _)| start + offset)
}

struct DelimiterScanner<'a> {
    bytes: &'a [u8],
    opening: u8,
    closing: u8,
    depth: usize,
    quote: Option<(u8, usize)>,
    index: usize,
}

impl<'a> DelimiterScanner<'a> {
    fn new(source: &'a str, open: usize, opening: u8, closing: u8) -> Self {
        Self {
            bytes: source.as_bytes(),
            opening,
            closing,
            depth: 0,
            quote: None,
            index: open,
        }
    }

    fn matching_close(mut self) -> Option<usize> {
        while self.index < self.bytes.len() {
            if self.consume_quoted_byte() || self.start_quote() {
                continue;
            }
            let index = self.index;
            if self.consume_delimiter()? {
                return Some(index);
            }
            self.index += 1;
        }
        None
    }

    fn consume_quoted_byte(&mut self) -> bool {
        let Some((delimiter, width)) = self.quote else {
            return false;
        };
        if width == 1 && self.bytes[self.index] == b'\\' {
            self.index += 2;
        } else if self.quote_closes(delimiter, width) {
            self.quote = None;
            self.index += width;
        } else {
            self.index += 1;
        }
        true
    }

    fn quote_closes(&self, delimiter: u8, width: usize) -> bool {
        self.bytes[self.index] == delimiter
            && (width == 1
                || self
                    .bytes
                    .get(self.index..self.index + width)
                    .is_some_and(|slice| slice.iter().all(|candidate| *candidate == delimiter)))
    }

    fn start_quote(&mut self) -> bool {
        let delimiter = self.bytes[self.index];
        if !matches!(delimiter, b'\'' | b'"') {
            return false;
        }
        let width = if self.bytes.get(self.index + 1) == Some(&delimiter)
            && self.bytes.get(self.index + 2) == Some(&delimiter)
        {
            3
        } else {
            1
        };
        self.quote = Some((delimiter, width));
        self.index += width;
        true
    }

    fn consume_delimiter(&mut self) -> Option<bool> {
        if self.bytes[self.index] == self.opening {
            self.depth += 1;
        } else if self.bytes[self.index] == self.closing {
            self.depth = self.depth.checked_sub(1)?;
            return Some(self.depth == 0);
        }
        Some(false)
    }
}

pub(super) fn matching_delimiter(
    source: &str,
    open: usize,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    DelimiterScanner::new(source, open, opening, closing).matching_close()
}

static CALLBACK_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\((?:[^;{}()]|\{[^;{}()]*\})*\)\s*(?:async\s*)?(?:=>|\{)").unwrap()
});
