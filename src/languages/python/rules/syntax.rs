use super::QUOTED_STRING;
use std::borrow::Cow;

fn matching_delimiter(source: &str, open: usize) -> Option<usize> {
    let masked = mask_strings(source);
    let mut depth = 0_isize;
    for (relative, character) in masked[open..].char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + relative);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn suffix_after_matching_delimiter(source: &str, open: usize) -> Option<&str> {
    let close = matching_delimiter(source, open)?;
    source.get(close + 1..)
}

pub(super) fn delimited_parts(source: &str, open: usize) -> Option<(&str, &str)> {
    let close = matching_delimiter(source, open)?;
    Some((source.get(open + 1..close)?, source.get(close + 1..)?))
}

pub(super) fn parenthesized_body(source: &str, open: usize) -> Option<&str> {
    let close = matching_delimiter(source, open)?;
    source.get(open + 1..close)
}

pub(super) fn top_level_second_argument(source: &str) -> Option<&str> {
    let masked = mask_strings(source);
    let mut depth = 0_isize;
    for (offset, character) in masked.char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return source.get(offset + 1..),
            _ => {}
        }
    }
    None
}

pub(super) fn first_call_argument(source: &str) -> &str {
    let masked = mask_strings(source);
    let mut depth = 0_isize;
    for (offset, character) in masked.char_indices() {
        match character {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' if depth == 0 => return &source[..offset],
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => return &source[..offset],
            _ => {}
        }
    }
    source
}

pub(super) fn python_call_arguments(mut source: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        if source.trim().is_empty() {
            return None;
        }
        let argument = first_call_argument(source);
        source = source[argument.len()..].strip_prefix(',').unwrap_or("");
        Some(argument)
    })
}

pub(super) fn identifier_token_occurs(source: &str, identifier: &str) -> bool {
    source
        .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
        .any(|token| token == identifier)
}

pub(super) fn indented_block_end(
    lines: &[&str],
    sanitized: &[String],
    header: usize,
    header_indent: usize,
) -> usize {
    sanitized
        .iter()
        .enumerate()
        .skip(header + 1)
        .find(|(index, line)| {
            !line.trim().is_empty() && leading_indent(lines[*index]) <= header_indent
        })
        .map_or(sanitized.len(), |(index, _)| index)
}

pub(super) fn inline_suite(line: &str) -> Option<&str> {
    line.split_once(':')
        .map(|(_, suite)| suite.trim())
        .filter(|suite| !suite.is_empty())
}

pub(super) fn leading_indent(line: &str) -> usize {
    line.chars()
        .take_while(|character| *character == ' ' || *character == '\t')
        .count()
}

pub(super) fn bracket_delta(line: &str) -> isize {
    line.chars().fold(0, |depth, character| match character {
        '(' | '[' | '{' => depth + 1,
        ')' | ']' | '}' => depth - 1,
        _ => depth,
    })
}

pub(super) fn continued_call(lines: &[&str], start: usize) -> String {
    let mut call = String::new();
    let mut depth = 0;
    for line in lines.iter().skip(start) {
        let code = code_before_comment(line);
        if !call.is_empty() {
            call.push('\n');
        }
        call.push_str(code);
        depth += bracket_delta(&mask_strings(code));
        if depth <= 0 {
            break;
        }
    }
    call
}

pub(super) fn is_early_exit_statement(line: &str) -> bool {
    line == "return" || line.starts_with("return ") || matches!(line, "break" | "continue")
}

pub(super) fn is_raise_statement(line: &str) -> bool {
    line == "raise" || line.starts_with("raise ")
}

pub(super) fn code_before_comment(line: &str) -> &str {
    let mut state = QuoteContinuationState::Code;
    let comment_start =
        line.char_indices()
            .find_map(|(index, character)| match state.transition(character) {
                QuoteContinuationTransition::Continue(next) => {
                    state = next;
                    None
                }
                QuoteContinuationTransition::Stop => Some(index),
            });
    comment_start.map_or(line, |index| &line[..index])
}

#[derive(Clone, Copy)]
enum QuoteContinuationState {
    Code,
    Quoted(char),
    Escaped(char),
}

enum QuoteContinuationTransition {
    Continue(QuoteContinuationState),
    Stop,
}

impl QuoteContinuationState {
    fn new(quote: Option<char>) -> Self {
        quote.map_or(Self::Code, Self::Quoted)
    }

    fn transition(self, character: char) -> QuoteContinuationTransition {
        let next = match (self, character) {
            (Self::Code, '#') => return QuoteContinuationTransition::Stop,
            (Self::Code, '"' | '\'') => Self::Quoted(character),
            (Self::Quoted(delimiter), '\\') => Self::Escaped(delimiter),
            (Self::Quoted(delimiter), character) if character == delimiter => Self::Code,
            (Self::Escaped(delimiter), _) => Self::Quoted(delimiter),
            (state, _) => state,
        };
        QuoteContinuationTransition::Continue(next)
    }

    fn quote(self) -> Option<char> {
        match self {
            Self::Code => None,
            Self::Quoted(delimiter) | Self::Escaped(delimiter) => Some(delimiter),
        }
    }
}

pub(super) fn continued_string_quote_after(line: &str, quote: Option<char>) -> Option<char> {
    let mut state = QuoteContinuationState::new(quote);
    for character in line.chars() {
        match state.transition(character) {
            QuoteContinuationTransition::Continue(next) => state = next,
            QuoteContinuationTransition::Stop => break,
        }
    }
    state.quote().filter(|_| line.trim_end().ends_with('\\'))
}

enum PythonScannerState {
    Code,
    TripleQuoted(String),
}

enum PythonScanTransition {
    Continue,
    Stop,
    OpenTripleQuoted(String),
    CloseTripleQuoted,
}

struct PythonLineScanner<'a> {
    line: &'a str,
    code: String,
    cursor: usize,
    state: PythonScannerState,
}

impl<'a> PythonLineScanner<'a> {
    fn new(line: &'a str, delimiter: Option<String>) -> Self {
        let state = match delimiter {
            Some(delimiter) => PythonScannerState::TripleQuoted(delimiter),
            None => PythonScannerState::Code,
        };
        Self {
            line,
            code: String::new(),
            cursor: 0,
            state,
        }
    }

    fn scan(mut self) -> (String, Option<String>) {
        while self.cursor < self.line.len() {
            let transition = if matches!(&self.state, PythonScannerState::Code) {
                self.advance_code()
            } else {
                self.advance_triple_quoted()
            };
            match transition {
                PythonScanTransition::Continue => {}
                PythonScanTransition::Stop => break,
                PythonScanTransition::OpenTripleQuoted(delimiter) => {
                    self.state = PythonScannerState::TripleQuoted(delimiter);
                }
                PythonScanTransition::CloseTripleQuoted => {
                    self.state = PythonScannerState::Code;
                }
            }
        }
        let delimiter = match self.state {
            PythonScannerState::Code => None,
            PythonScannerState::TripleQuoted(delimiter) => Some(delimiter),
        };
        (self.code, delimiter)
    }

    fn advance_code(&mut self) -> PythonScanTransition {
        if self.line.as_bytes()[self.cursor] == b'#' {
            return PythonScanTransition::Stop;
        }
        let Some((quote, end)) = python_string_start(self.line, self.cursor) else {
            self.copy_next_character();
            return PythonScanTransition::Continue;
        };
        if !is_python_token_boundary(self.line, self.cursor) {
            self.copy_next_character();
            return PythonScanTransition::Continue;
        }
        if quote.len() == 3 {
            self.cursor = end;
            return PythonScanTransition::OpenTripleQuoted(quote.to_owned());
        }
        self.copy_quoted_literal(quote, end);
        PythonScanTransition::Continue
    }

    fn advance_triple_quoted(&mut self) -> PythonScanTransition {
        let PythonScannerState::TripleQuoted(delimiter) = &self.state else {
            return PythonScanTransition::Continue;
        };
        let Some(closing) = find_unescaped_delimiter(self.line, self.cursor, delimiter.as_str())
        else {
            return PythonScanTransition::Stop;
        };
        self.cursor = closing + delimiter.len();
        PythonScanTransition::CloseTripleQuoted
    }

    fn copy_next_character(&mut self) {
        let Some(character) = self.line[self.cursor..].chars().next() else {
            self.cursor = self.line.len();
            return;
        };
        self.code.push(character);
        self.cursor += character.len_utf8();
    }

    fn copy_quoted_literal(&mut self, quote: &str, end: usize) {
        let literal_start = self.cursor;
        self.cursor = end;
        let mut escaped = false;
        while self.cursor < self.line.len() {
            let character = self.line.as_bytes()[self.cursor];
            self.cursor += 1;
            if escaped {
                escaped = false;
            } else if character == b'\\' {
                escaped = true;
            } else if character == quote.as_bytes()[0] {
                break;
            }
        }
        self.code.push_str(&self.line[literal_start..self.cursor]);
    }
}

pub(super) fn code_outside_triple_quoted_strings(
    line: &str,
    delimiter: Option<String>,
) -> (String, Option<String>) {
    PythonLineScanner::new(line, delimiter).scan()
}

pub(super) fn is_python_token_boundary(line: &str, cursor: usize) -> bool {
    cursor == 0
        || !line.as_bytes()[cursor - 1].is_ascii_alphanumeric()
            && line.as_bytes()[cursor - 1] != b'_'
}

fn find_unescaped_delimiter(line: &str, cursor: usize, delimiter: &str) -> Option<usize> {
    let mut search_start = cursor;
    loop {
        let relative_closing = line[search_start..].find(delimiter)?;
        let closing = search_start + relative_closing;
        if !is_escaped(line, closing) {
            return Some(closing);
        }
        search_start = closing + delimiter.len();
    }
}

fn python_string_start(line: &str, cursor: usize) -> Option<(&str, usize)> {
    let tail = &line[cursor..];
    let prefix_length = tail
        .bytes()
        .take(2)
        .take_while(|byte| matches!(byte.to_ascii_lowercase(), b'r' | b'u' | b'b' | b'f'))
        .count();
    let quote_start = cursor + prefix_length;
    let quote_tail = &line[quote_start..];
    for quote in ["\"\"\"", "'''", "\"", "'"] {
        if quote_tail.starts_with(quote) {
            return Some((quote, quote_start + quote.len()));
        }
    }
    None
}

fn is_escaped(source: &str, offset: usize) -> bool {
    source.as_bytes()[..offset]
        .iter()
        .rev()
        .take_while(|byte| **byte == b'\\')
        .count()
        % 2
        == 1
}

pub(super) fn strip_quoted_strings(line: &str) -> String {
    QUOTED_STRING.replace_all(line, "").into_owned()
}

pub(super) fn mask_strings(line: &str) -> Cow<'_, str> {
    QUOTED_STRING.replace_all(line, |captures: &regex::Captures<'_>| {
        let Some(matched) = captures.get(0) else {
            return String::new();
        };
        "x".repeat(matched.as_str().len())
    })
}
