use super::NEW_FUNCTION;
use crate::languages::strip_quoted_literals as strip_literals;
use std::collections::BTreeSet;

pub(super) fn skip_ascii_whitespace(source: &str, mut offset: usize) -> usize {
    while source
        .as_bytes()
        .get(offset)
        .is_some_and(u8::is_ascii_whitespace)
    {
        offset += 1;
    }
    offset
}

pub(super) fn call_openings<'a>(
    source: &'a str,
    callable: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    source
        .match_indices(callable)
        .filter_map(move |(start, _)| {
            let before = source[..start].chars().next_back();
            let after_name = start + callable.len();
            let boundary = before.is_none_or(|character| {
                !character.is_ascii_alphanumeric() && !matches!(character, '_' | '$' | '.')
            });
            if !boundary || !is_code_offset(source, start) {
                return None;
            }
            let whitespace = source[after_name..]
                .len()
                .saturating_sub(source[after_name..].trim_start().len());
            source[after_name + whitespace..]
                .starts_with('(')
                .then_some(after_name + whitespace)
        })
}

pub(super) fn is_code_offset(source: &str, target: usize) -> bool {
    let mut quote = None;
    let mut escaped = false;
    for character in source[..target].chars() {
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
        }
    }
    quote.is_none()
}

#[derive(Default)]
pub(super) struct Grouping {
    parentheses: i32,
    brackets: i32,
    braces: i32,
}

impl Grouping {
    pub(super) fn track_grouping(&mut self, character: char) {
        match character {
            '(' => self.parentheses += 1,
            ')' => self.parentheses -= 1,
            '[' => self.brackets += 1,
            ']' => self.brackets -= 1,
            '{' => self.braces += 1,
            '}' => self.braces -= 1,
            _ => {}
        }
    }

    pub(super) fn at_top_level(&self) -> bool {
        self.parentheses == 0 && self.brackets == 0 && self.braces == 0
    }

    fn underflowed(&self) -> bool {
        self.parentheses < 0 || self.brackets < 0 || self.braces < 0
    }
}

pub(super) fn call_arguments(source: &str, open: usize) -> Option<Vec<&str>> {
    split_items(&source[open + 1..], ItemBoundary::ClosingParen)
}

enum ItemBoundary {
    ClosingParen,
    EndOfInput,
}

fn split_items(source: &str, boundary: ItemBoundary) -> Option<Vec<&str>> {
    let mut items = Vec::new();
    let mut start = 0;
    let mut quote = QuotedText::default();
    let mut grouping = Grouping::default();
    for (offset, character) in source.char_indices() {
        if quote.consume(character) {
            continue;
        }
        match character {
            ',' if grouping.at_top_level() => {
                items.push(source[start..offset].trim());
                start = offset + 1;
            }
            ')' if boundary.closes_call(&grouping) => {
                return Some(finish_items(items, &source[start..offset]));
            }
            _ => grouping.track_grouping(character),
        }
        if boundary.invalid_depth(&grouping) {
            return None;
        }
    }
    if boundary.complete(&quote, &grouping) {
        Some(finish_items(items, &source[start..]))
    } else {
        None
    }
}

impl ItemBoundary {
    fn complete(&self, quote: &QuotedText, grouping: &Grouping) -> bool {
        matches!(self, Self::EndOfInput) && quote.delimiter.is_none() && grouping.at_top_level()
    }

    fn closes_call(&self, grouping: &Grouping) -> bool {
        matches!(self, Self::ClosingParen) && grouping.parentheses == 0
    }

    fn invalid_depth(&self, grouping: &Grouping) -> bool {
        matches!(self, Self::EndOfInput) && grouping.underflowed()
    }
}

fn finish_items<'a>(mut items: Vec<&'a str>, tail: &'a str) -> Vec<&'a str> {
    let item = tail.trim();
    if !item.is_empty() {
        items.push(item);
    }
    items
}

pub(super) fn split_top_level(source: &str) -> Option<Vec<&str>> {
    split_items(source, ItemBoundary::EndOfInput)
}

pub(super) fn is_static_template_from_bindings(
    source: &str,
    static_bindings: &BTreeSet<String>,
) -> bool {
    let source = unwrapped_static_expression(source);
    if !source.starts_with('`') || !source.ends_with('`') {
        return false;
    }
    let mut remainder = &source[1..source.len() - 1];
    let mut found = false;
    while let Some(start) = remainder.find("${") {
        let expression = &remainder[start + 2..];
        let Some(end) = expression.find('}') else {
            return false;
        };
        let expression = expression[..end].trim();
        if expression.is_empty()
            || !expression.bytes().enumerate().all(|(index, byte)| {
                byte.is_ascii_alphanumeric()
                    || matches!(byte, b'_' | b'$')
                    || (index == 0 && byte == b'_')
            })
            || !static_bindings.contains(expression)
        {
            return false;
        }
        found = true;
        remainder = &remainder[start + 2 + end + 1..];
    }
    found
}

pub(super) fn continued_expression(lines: &[&str], start: usize) -> String {
    let mut expression = String::new();
    let mut depth = 0_i32;
    for (index, line) in lines.iter().enumerate().skip(start) {
        let code = strip_literals(line);
        if !expression.is_empty() {
            expression.push('\n');
        }
        expression.push_str(&code);
        for character in code.chars() {
            match character {
                '(' | '[' | '{' => depth += 1,
                ')' | ']' | '}' => depth -= 1,
                _ => {}
            }
        }
        if depth > 0 {
            continue;
        }
        if code.trim_end().ends_with(';') {
            break;
        }
        let next = lines[index + 1..]
            .iter()
            .map(|line| strip_literals(line))
            .map(|line| line.trim().to_owned())
            .find(|line| !line.is_empty());
        if next.as_deref().is_none_or(|line| !line.starts_with('.')) {
            break;
        }
    }
    expression
}

pub(super) fn stays_in_block(code: impl Iterator<Item = char>) -> bool {
    let mut depth = 0;
    for c in code {
        match c {
            '{' => depth += 1,
            '}' if depth == 0 => return false,
            '}' => depth -= 1,
            _ => {}
        }
    }
    true
}

pub(super) fn matching_block_close(source: &str, open: usize) -> Option<usize> {
    matching_delimiter(source, open, b'{', b'}')
}

pub(super) fn matching_delimiter(
    source: &str,
    open: usize,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    if source.as_bytes().get(open) != Some(&opening) {
        return None;
    }
    let mut depth = 0;
    for (offset, byte) in source.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        } else if byte == closing {
            depth -= 1;
            if depth == 0 {
                return Some(offset);
            }
        }
    }
    None
}

#[derive(Clone, Copy)]
enum DelimiterPolicy {
    Parentheses,
    Grouping,
}

impl DelimiterPolicy {
    fn is_opening(self, character: char) -> bool {
        match self {
            Self::Parentheses => character == '(',
            Self::Grouping => matches!(character, '(' | '[' | '{'),
        }
    }

    fn is_closing(self, character: char) -> bool {
        match self {
            Self::Parentheses => character == ')',
            Self::Grouping => matches!(character, ')' | ']' | '}'),
        }
    }
}

#[derive(Default)]
pub(super) struct QuotedText {
    pub(super) delimiter: Option<char>,
    escaped: bool,
}

impl QuotedText {
    pub(super) fn consume(&mut self, character: char) -> bool {
        let Some(delimiter) = self.delimiter else {
            if matches!(character, '"' | '\'' | '`') {
                self.delimiter = Some(character);
                return true;
            }
            return false;
        };
        if self.escaped {
            self.escaped = false;
        } else if character == '\\' {
            self.escaped = true;
        } else if character == delimiter {
            self.delimiter = None;
        }
        true
    }
}

#[derive(Default)]
struct DelimiterState {
    quote: QuotedText,
    depth: i32,
}

impl DelimiterState {
    fn inside(depth: i32) -> Self {
        Self {
            depth,
            ..Self::default()
        }
    }

    fn is_code(&self) -> bool {
        self.quote.delimiter.is_none()
    }

    fn consume(&mut self, character: char, policy: DelimiterPolicy) -> bool {
        if self.quote.consume(character) {
            return false;
        }
        if policy.is_opening(character) {
            self.depth += 1;
        } else if policy.is_closing(character) {
            self.depth -= 1;
            return self.depth == 0;
        }
        false
    }
}

#[derive(Clone, Copy, Default)]
enum StaticLiteralState {
    #[default]
    LeadingWhitespace,
    Quoted {
        delimiter: char,
        escaped: bool,
        previous_dollar: bool,
    },
    TrailingWhitespace,
    Invalid,
}

impl StaticLiteralState {
    fn consume(&mut self, character: char) {
        *self = match *self {
            Self::LeadingWhitespace => Self::start(character),
            Self::Quoted {
                delimiter,
                escaped,
                previous_dollar,
            } => Self::continue_quoted(character, delimiter, escaped, previous_dollar),
            Self::TrailingWhitespace if character.is_whitespace() => Self::TrailingWhitespace,
            Self::TrailingWhitespace | Self::Invalid => Self::Invalid,
        };
    }

    fn start(character: char) -> Self {
        match character {
            character if character.is_whitespace() => Self::LeadingWhitespace,
            delimiter @ ('"' | '\'' | '`') => Self::Quoted {
                delimiter,
                escaped: false,
                previous_dollar: false,
            },
            _ => Self::Invalid,
        }
    }

    fn continue_quoted(
        character: char,
        delimiter: char,
        escaped: bool,
        previous_dollar: bool,
    ) -> Self {
        if escaped {
            return Self::quoted(delimiter, false, false);
        }
        if character == '\\' {
            return Self::quoted(delimiter, true, false);
        }
        if delimiter == '`' && previous_dollar && character == '{' {
            return Self::Invalid;
        }
        if character == delimiter {
            return Self::TrailingWhitespace;
        }
        Self::quoted(delimiter, false, character == '$')
    }

    fn quoted(delimiter: char, escaped: bool, previous_dollar: bool) -> Self {
        Self::Quoted {
            delimiter,
            escaped,
            previous_dollar,
        }
    }

    fn is_empty(self) -> bool {
        matches!(self, Self::LeadingWhitespace)
    }

    fn is_complete(self) -> bool {
        matches!(self, Self::TrailingWhitespace)
    }
}

#[derive(Default)]
struct StaticArgumentState {
    current: StaticLiteralState,
    has_separator: bool,
}

impl StaticArgumentState {
    fn consume(&mut self, character: char) {
        self.current.consume(character);
    }

    fn separate(&mut self) -> bool {
        if !self.current.is_complete() {
            return false;
        }
        self.current = StaticLiteralState::default();
        self.has_separator = true;
        true
    }

    fn is_complete(&self) -> bool {
        (!self.has_separator && self.current.is_empty()) || self.current.is_complete()
    }
}

pub(super) fn is_static_function_constructor(lines: &[&str], index: usize) -> bool {
    let source = lines[index..lines.len().min(index + 20)].join("\n");
    let Some(start) = NEW_FUNCTION.find(&source) else {
        return false;
    };
    has_only_static_function_arguments(&source[start.end()..])
}

fn has_only_static_function_arguments(source: &str) -> bool {
    let mut delimiters = DelimiterState::inside(1);
    let mut arguments = StaticArgumentState::default();
    for character in source.chars() {
        let separates_arguments = delimiters.is_code() && character == ',';
        if delimiters.consume(character, DelimiterPolicy::Grouping) {
            return arguments.is_complete();
        }
        if separates_arguments {
            if !arguments.separate() {
                return false;
            }
        } else {
            arguments.consume(character);
        }
    }
    false
}

pub(super) fn unwrapped_static_expression(source: &str) -> &str {
    let mut expression = source.trim();
    while has_wrapping_parentheses(expression) {
        expression = expression[1..expression.len() - 1].trim();
    }
    expression
}

#[derive(Default)]
struct StaticOperatorScanner {
    operators: Vec<usize>,
    delimiters: DelimiterState,
}

impl StaticOperatorScanner {
    fn scan(source: &str) -> Vec<usize> {
        let bytes = source.as_bytes();
        let mut scanner = Self::default();
        for (index, character) in source.char_indices() {
            scanner.consume(index, character, bytes);
        }
        scanner.operators
    }

    fn consume(&mut self, index: usize, character: char, bytes: &[u8]) {
        if self.delimiters.is_code()
            && self.delimiters.depth == 0
            && matches!(character, '+' | ':' | '?')
            && is_static_operator(index, character, bytes)
        {
            self.operators.push(index);
        }
        self.delimiters
            .consume(character, DelimiterPolicy::Grouping);
    }
}

fn is_static_operator(index: usize, character: char, bytes: &[u8]) -> bool {
    character != '?'
        || index + 1 >= bytes.len()
        || (bytes[index + 1] != b'?' && bytes[index + 1] != b'.')
}

pub(super) fn top_level_static_operators(source: &str) -> Vec<usize> {
    StaticOperatorScanner::scan(source)
}

fn has_wrapping_parentheses(source: &str) -> bool {
    if source.len() < 2 || !source.starts_with('(') || !source.ends_with(')') {
        return false;
    }
    let mut delimiters = DelimiterState::default();
    for (index, character) in source.char_indices() {
        if delimiters.consume(character, DelimiterPolicy::Parentheses) {
            return index == source.len() - 1;
        }
    }
    false
}

pub(super) fn is_static_string_literal(source: &str) -> bool {
    let mut literal = StaticLiteralState::default();
    for character in source.chars() {
        literal.consume(character);
    }
    literal.is_complete()
}

pub(super) fn trailing_identifier(source: &str) -> &str {
    source
        .rsplit(|c: char| !c.is_alphanumeric() && c != '_' && c != '$')
        .next()
        .unwrap_or_default()
}

// These proofs allow comments, but not expressions hidden by the whole-literal mask.
pub(super) fn has_unmasked_literal(source: &str) -> bool {
    let markers = ['\'', '"', '`', '/'];
    source.contains(markers) && super::without_comments(source).contains(markers)
}
