use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(crate) mod analyzer_config;
mod branches;
pub(crate) mod comments;
pub(crate) mod core;
pub(crate) mod flutter_build;
pub(crate) mod index;
mod interpolations;
pub(crate) mod lifecycle;
pub(crate) mod model_contracts;
pub(crate) mod model_duplication;
pub(crate) mod mvvm;
pub(crate) mod null_assertion;
pub(crate) mod oop;
pub(crate) mod package_cycle;
pub(crate) mod performance;
pub(crate) mod reliability;
pub(crate) mod security;
#[cfg(test)]
mod test_helpers;

pub(crate) use interpolations::dart_source_with_interpolations;

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*").unwrap());

fn contains_identifier(source: &str, name: &str) -> bool {
    static WORD: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\w+").expect("word regex must compile"));
    WORD.find_iter(source).any(|word| word.as_str() == name)
}

fn parameter_names<'a>(parameters: impl IntoIterator<Item = &'a str>) -> BTreeSet<String> {
    parameters
        .into_iter()
        .filter_map(|parameter| {
            let declaration = parameter.split('=').next()?;
            IDENTIFIER
                .find_iter(declaration)
                .map(|matched| matched.as_str())
                .filter(|identifier| {
                    !matches!(
                        *identifier,
                        "required" | "final" | "const" | "covariant" | "this" | "super"
                    )
                })
                .last()
                .map(str::to_owned)
        })
        .collect()
}

pub(crate) fn attached_declaration_line(source: &str, declaration_line: usize) -> usize {
    attached_line(
        source,
        declaration_line,
        is_attachable_declaration_prefix,
        is_documentation_start,
    )
}

pub(crate) fn attached_documentation_line(source: &str, declaration_line: usize) -> usize {
    attached_line(
        source,
        declaration_line,
        is_documentation_prefix,
        is_documentation_prefix,
    )
}

fn attached_line(
    source: &str,
    declaration_line: usize,
    is_attachable: impl Fn(&str) -> bool,
    marks_attachment: impl Fn(&str) -> bool,
) -> usize {
    let lines = source.split('\n').collect::<Vec<_>>();
    let mut index = declaration_line.saturating_sub(1);
    let mut attached = false;
    while index > 0 {
        let previous = lines[index - 1].trim();
        if !is_attachable(previous) {
            break;
        }
        attached |= marks_attachment(previous);
        index -= 1;
    }
    if attached {
        index + 1
    } else {
        declaration_line
    }
}

pub(crate) fn is_attachable_declaration_prefix(line: &str) -> bool {
    ["//", "/*", "*", "@"]
        .iter()
        .any(|prefix| line.starts_with(prefix))
        || line == "*/"
}

fn is_documentation_prefix(line: &str) -> bool {
    ["///", "/**", "*", "@"]
        .iter()
        .any(|prefix| line.starts_with(prefix))
}

fn is_documentation_start(line: &str) -> bool {
    ["///", "/**", "@"]
        .iter()
        .any(|prefix| line.starts_with(prefix))
}

struct QuoteAwareCodeBytes<'a> {
    bytes: &'a [u8],
    index: usize,
    quote: Option<u8>,
}

impl<'a> QuoteAwareCodeBytes<'a> {
    fn new(source: &'a str, start: usize) -> Self {
        Self {
            bytes: source.as_bytes(),
            index: start,
            quote: None,
        }
    }

    fn advance_quoted(&mut self, byte: u8, quote: u8) {
        if byte == b'\\' && self.index < self.bytes.len() {
            self.index += 1;
        } else if byte == quote {
            self.quote = None;
        }
    }
}

impl Iterator for QuoteAwareCodeBytes<'_> {
    type Item = (usize, u8);

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let index = self.index;
            let &byte = self.bytes.get(index)?;
            self.index += 1;
            match self.quote {
                Some(quote) => self.advance_quoted(byte, quote),
                None if matches!(byte, b'\'' | b'"') => self.quote = Some(byte),
                None => return Some((index, byte)),
            }
        }
    }
}

fn matching_delimiter_in(
    code_bytes: impl Iterator<Item = (usize, u8)>,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    let mut depth = 0usize;
    for (index, byte) in code_bytes {
        if byte == opening {
            depth += 1;
            continue;
        }
        if byte != closing {
            continue;
        }
        depth = depth.checked_sub(1)?;
        if depth == 0 {
            return Some(index);
        }
    }
    None
}

pub(crate) fn matching_delimiter(
    source: &str,
    open: usize,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    let code_bytes = source.as_bytes().iter().copied().enumerate().skip(open);
    matching_delimiter_in(code_bytes, opening, closing)
}

fn matching_open_backward(bytes: &[u8], close: usize, opening: u8, closing: u8) -> Option<usize> {
    let reversed = bytes.get(..=close)?.iter().copied().enumerate().rev();
    matching_delimiter_in(reversed, closing, opening)
}

pub(crate) fn quote_aware_matching_delimiter(
    source: &str,
    open: usize,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    matching_delimiter_in(QuoteAwareCodeBytes::new(source, open), opening, closing)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct DelimiterDepth([usize; 3]);

impl DelimiterDepth {
    pub(crate) fn is_top_level(&self) -> bool {
        self.0 == [0, 0, 0]
    }

    pub(crate) fn consume(&mut self, byte: u8) -> bool {
        match byte {
            b'(' => self.0[0] += 1,
            b')' => self.0[0] = self.0[0].saturating_sub(1),
            b'[' => self.0[1] += 1,
            b']' => self.0[1] = self.0[1].saturating_sub(1),
            b'{' => self.0[2] += 1,
            b'}' => self.0[2] = self.0[2].saturating_sub(1),
            _ => return false,
        }
        true
    }
}

pub(crate) fn top_level_arrow(source: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = DelimiterDepth::default();
    for (index, byte) in QuoteAwareCodeBytes::new(source, 0) {
        if depth.consume(byte) {
            continue;
        }
        if byte == b'=' && depth.is_top_level() && bytes.get(index + 1) == Some(&b'>') {
            return Some(index);
        }
    }
    None
}

fn split_code_bytes<const TRACK_ANGLES: bool>(
    source: &str,
    separator: u8,
    code_bytes: impl Iterator<Item = (usize, u8)>,
) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0usize;
    let mut depth = DelimiterDepth::default();
    let mut angles = 0usize;
    for (index, byte) in code_bytes {
        let delimiter = match byte {
            b'<' if TRACK_ANGLES => {
                angles += 1;
                true
            }
            b'>' if TRACK_ANGLES => {
                angles = angles.saturating_sub(1);
                true
            }
            _ => depth.consume(byte),
        };
        if !delimiter && byte == separator && depth.is_top_level() && angles == 0 {
            result.push(&source[start..index]);
            start = index + 1;
        }
    }
    result.push(&source[start..]);
    result
}

pub(crate) fn split_top_level(source: &str, separator: u8) -> Vec<&str> {
    let code_bytes = source.as_bytes().iter().copied().enumerate();
    split_code_bytes::<false>(source, separator, code_bytes)
}

pub(crate) fn quote_aware_split_top_level(source: &str, separator: u8) -> Vec<&str> {
    split_code_bytes::<false>(source, separator, QuoteAwareCodeBytes::new(source, 0))
}

pub(crate) fn quote_aware_split_top_level_with_angles(source: &str, separator: u8) -> Vec<&str> {
    split_code_bytes::<true>(source, separator, QuoteAwareCodeBytes::new(source, 0))
}

fn skip_whitespace(source: &str, mut offset: usize) -> usize {
    while source
        .as_bytes()
        .get(offset)
        .is_some_and(u8::is_ascii_whitespace)
    {
        offset += 1;
    }
    offset
}

fn brace_depth(source: &str, start: usize, end: usize) -> usize {
    source.as_bytes()[start..end]
        .iter()
        .fold(0usize, |depth, byte| match *byte {
            b'{' => depth + 1,
            b'}' => depth.saturating_sub(1),
            _ => depth,
        })
}

fn contains(range: (usize, usize), offset: usize) -> bool {
    range.0 <= offset && offset < range.1
}
