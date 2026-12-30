use regex::Regex;
use std::sync::LazyLock;

pub(crate) fn mask_javascript_strings_and_comments(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::OpaqueTemplates, false)
}

pub(crate) fn mask_javascript_strings_and_comments_with_interpolations(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::Interpolated, false)
}

/// Keep quoted text and template segments at their original byte offsets.
pub(crate) fn javascript_string_text(source: &str) -> String {
    let mut text = source
        .as_bytes()
        .iter()
        .map(|&byte| match byte {
            b'\n' | b'\r' => byte,
            _ => b' ',
        })
        .collect::<Vec<_>>();
    scan_javascript_spans(source, JavascriptScan::Interpolated, |kind, span| {
        if kind != JavascriptSpan::Comment && source.as_bytes()[span.start] != b'/' {
            text[span.clone()].copy_from_slice(&source.as_bytes()[span]);
        }
    });
    String::from_utf8(text).unwrap_or_default()
}

pub(crate) fn visit_javascript_comments(
    source: &str,
    mut visit: impl FnMut(std::ops::Range<usize>),
) {
    scan_javascript_spans(source, JavascriptScan::Interpolated, |kind, span| {
        if kind == JavascriptSpan::Comment {
            visit(span);
        }
    });
}

pub(crate) fn javascript_braced_expression_end(
    source: &str,
    opening: usize,
    first_slash_is_directive: bool,
) -> Option<usize> {
    if source.as_bytes().get(opening) != Some(&b'{') {
        return None;
    }
    scan_javascript_spans(
        source,
        JavascriptScan::Expression {
            start: opening + 1,
            first_slash_is_directive,
        },
        |_, _| {},
    )
}

#[derive(Clone, Copy)]
enum JavascriptScan {
    OpaqueTemplates,
    Interpolated,
    Expression {
        start: usize,
        first_slash_is_directive: bool,
    },
}

impl JavascriptScan {
    fn expression_start(self) -> Option<usize> {
        match self {
            Self::Expression { start, .. } => Some(start),
            _ => None,
        }
    }

    fn allows_regex(self, source: &str, at: usize, token_allows_regex: bool) -> bool {
        match self {
            Self::OpaqueTemplates => starts_javascript_regex_literal(source, at),
            Self::Expression {
                start,
                first_slash_is_directive: true,
            } if at == start => false,
            _ => token_allows_regex,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum JavascriptSpan {
    Literal,
    Interpolation,
    Comment,
}

struct JavascriptBraces {
    expression: Option<usize>,
    interpolations: Vec<usize>,
}

enum ClosedJavascriptScope {
    Expression,
    Interpolation,
}

impl JavascriptBraces {
    fn active_depth(&mut self) -> Option<&mut usize> {
        self.interpolations.last_mut().or(self.expression.as_mut())
    }

    fn open(&mut self) {
        if let Some(depth) = self.active_depth() {
            *depth += 1;
        }
    }

    fn close(&mut self) -> Option<ClosedJavascriptScope> {
        let depth = self.active_depth()?;
        *depth -= 1;
        if *depth != 0 {
            return None;
        }
        Some(if self.interpolations.pop().is_some() {
            ClosedJavascriptScope::Interpolation
        } else {
            ClosedJavascriptScope::Expression
        })
    }
}

pub(crate) fn javascript_function_syntax(source: &str) -> String {
    mask_javascript_source(source, JavascriptScan::Interpolated, true)
}

fn mask_javascript_source(source: &str, mode: JavascriptScan, keep_literal_tokens: bool) -> String {
    let mut result = source.as_bytes().to_vec();
    scan_javascript_spans(source, mode, |kind, span| {
        let start = span.start;
        for line in result[span].split_mut(|byte| matches!(*byte, b'\n' | b'\r')) {
            line.fill(b' ');
        }
        // Keep a token for quoted literal types without exposing their text.
        // Otherwise a body after a string union looks like an object type.
        if keep_literal_tokens
            && kind == JavascriptSpan::Literal
            && matches!(source.as_bytes().get(start), Some(b'\'' | b'"' | b'`'))
        {
            result[start] = b'0';
        }
    });
    String::from_utf8(result).expect("masking preserves UTF-8 bytes")
}

// Only non-code spans reach the caller. Expression scans stop at their outer
// closing brace; full-source scans can keep or hide executable interpolations.
fn scan_javascript_spans(
    source: &str,
    mode: JavascriptScan,
    mut emit: impl FnMut(JavascriptSpan, std::ops::Range<usize>),
) -> Option<usize> {
    let bytes = source.as_bytes();
    let expression_start = mode.expression_start();
    let expression = expression_start.is_some();
    let scan_templates = !matches!(mode, JavascriptScan::OpaqueTemplates);
    let mut index = expression_start.unwrap_or_default();
    let mut braces = JavascriptBraces {
        expression: expression.then_some(1),
        interpolations: Vec::new(),
    };
    let mut regex_allowed = true;
    while let Some(&byte) = bytes.get(index) {
        let span = match byte {
            b'{' => {
                braces.open();
                None
            }
            b'}' => match braces.close() {
                Some(ClosedJavascriptScope::Expression) => return Some(index + 1),
                Some(ClosedJavascriptScope::Interpolation) => {
                    Some(javascript_template_span(bytes, index + 1))
                }
                None => None,
            },
            _ => javascript_opening_span(source, mode, index, byte, regex_allowed),
        };
        if let Some((end, kind)) = span {
            emit(kind, index..end);
            index = end;
            match kind {
                JavascriptSpan::Interpolation => {
                    braces.interpolations.push(1);
                    regex_allowed = true;
                }
                JavascriptSpan::Literal => regex_allowed = false,
                JavascriptSpan::Comment => {}
            }
        } else if scan_templates {
            index =
                advance_javascript_code_token(source, index, byte, expression, &mut regex_allowed);
        } else {
            index += 1;
        }
    }
    None
}

fn javascript_opening_span(
    source: &str,
    mode: JavascriptScan,
    index: usize,
    byte: u8,
    regex_allowed: bool,
) -> Option<(usize, JavascriptSpan)> {
    let bytes = source.as_bytes();
    match byte {
        b'/' => javascript_slash_span(source, mode, index, regex_allowed),
        b'`' if !matches!(mode, JavascriptScan::OpaqueTemplates) => {
            Some(javascript_template_span(bytes, index + 1))
        }
        b'\'' | b'"' | b'`' => Some((
            javascript_string_end(bytes, index, byte),
            JavascriptSpan::Literal,
        )),
        _ => None,
    }
}

fn javascript_slash_span(
    source: &str,
    mode: JavascriptScan,
    index: usize,
    regex_allowed: bool,
) -> Option<(usize, JavascriptSpan)> {
    let bytes = source.as_bytes();
    match bytes.get(index + 1) {
        Some(b'/') => Some((
            source[index..]
                .find('\n')
                .map_or(bytes.len(), |end| index + end),
            JavascriptSpan::Comment,
        )),
        Some(b'*') => Some((
            source[index + 2..]
                .find("*/")
                .map_or(bytes.len(), |end| index + end + 4),
            JavascriptSpan::Comment,
        )),
        _ if mode.allows_regex(source, index, regex_allowed)
            && !is_jsx_closing_slash(source, index) =>
        {
            Some((javascript_regex_end(bytes, index), JavascriptSpan::Literal))
        }
        _ => None,
    }
}

fn javascript_template_span(bytes: &[u8], mut index: usize) -> (usize, JavascriptSpan) {
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\\' => {
                index = javascript_escape_end(bytes, index);
                continue;
            }
            b'$' if bytes.get(index + 1) == Some(&b'{') => {
                return (index + 2, JavascriptSpan::Interpolation);
            }
            b'`' => return (index + 1, JavascriptSpan::Literal),
            _ => {}
        }
        index += 1;
    }
    (index, JavascriptSpan::Literal)
}

fn advance_javascript_code_token(
    source: &str,
    start: usize,
    byte: u8,
    unicode_words: bool,
    regex_allowed: &mut bool,
) -> usize {
    let bytes = source.as_bytes();
    let word_byte =
        |byte: u8| is_javascript_identifier_byte(byte) || unicode_words && !byte.is_ascii();
    if word_byte(byte) {
        let mut end = start + 1;
        while bytes.get(end).copied().is_some_and(word_byte) {
            end += 1;
        }
        *regex_allowed = javascript_keyword_allows_regex(&source[start..end]);
        return end;
    }
    if matches!(byte, b'+' | b'-') && bytes.get(start + 1) == Some(&byte) {
        return start + 2;
    }
    if !byte.is_ascii_whitespace() {
        *regex_allowed = byte.is_ascii()
            && javascript_token_allows_regex(&source[start..start + 1], *regex_allowed);
    }
    start + 1
}

pub(crate) static JSX_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$-]*(?:[.:][A-Za-z_$][\w$-]*)*").unwrap());

fn is_jsx_closing_slash(source: &str, index: usize) -> bool {
    if index == 0 || source.as_bytes()[index - 1] != b'<' {
        return false;
    }
    let tail = &source[index + 1..];
    tail.starts_with('>')
        || JSX_NAME
            .find(tail)
            .is_some_and(|name| tail[name.end()..].trim_start().starts_with('>'))
}

pub(crate) fn javascript_regex_literal_end(source: &str, index: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    (bytes.get(index) == Some(&b'/')
        && !matches!(bytes.get(index + 1), Some(b'/' | b'*'))
        && !is_jsx_closing_slash(source, index)
        && starts_javascript_regex_literal(source, index))
    .then(|| javascript_regex_end(bytes, index))
}

fn javascript_regex_end(bytes: &[u8], mut index: usize) -> usize {
    let mut in_character_class = false;
    index += 1;
    while index < bytes.len() && bytes[index] != b'\n' {
        match bytes[index] {
            b'\\' => index = javascript_escape_end(bytes, index),
            b'[' => {
                in_character_class = true;
                index += 1;
            }
            b']' => {
                in_character_class = false;
                index += 1;
            }
            b'/' if !in_character_class => {
                index += 1;
                while index < bytes.len() && is_javascript_identifier_byte(bytes[index]) {
                    index += 1;
                }
                break;
            }
            _ => index += 1,
        }
    }
    index
}

pub(crate) fn javascript_string_end(bytes: &[u8], mut index: usize, quote: u8) -> usize {
    index += 1;
    while let Some(&byte) = bytes.get(index) {
        match byte {
            b'\\' if bytes[index..].starts_with(b"\\\r\n") => index += 3,
            b'\\' => index = (index + 2).min(bytes.len()),
            // An apostrophe in JSX prose cannot open a multiline JS string.
            b'\r' | b'\n' if quote != b'`' => return index,
            byte if byte == quote => return index + 1,
            _ => index += 1,
        }
    }
    index
}

fn javascript_escape_end(bytes: &[u8], index: usize) -> usize {
    let next = index + 1;
    if bytes.get(next).is_some_and(|byte| *byte != b'\n') {
        next + 1
    } else {
        next
    }
}

fn starts_javascript_regex_literal(source: &str, slash: usize) -> bool {
    let bytes = source.as_bytes();
    let mut index = slash;
    while index > 0 && matches!(bytes[index - 1], b' ' | b'\t' | b'\n' | b'\r') {
        index -= 1;
    }
    if index == 0 {
        return true;
    }
    let previous = bytes[index - 1];
    if matches!(
        previous,
        b'!' | b'%'
            | b'&'
            | b'('
            | b'*'
            | b'+'
            | b','
            | b'-'
            | b':'
            | b';'
            | b'<'
            | b'='
            | b'>'
            | b'?'
            | b'['
            | b'^'
            | b'{'
            | b'|'
            | b'~'
    ) {
        return true;
    }
    if !is_javascript_identifier_byte(previous) {
        return false;
    }
    let end = index;
    while index > 0 && is_javascript_identifier_byte(bytes[index - 1]) {
        index -= 1;
    }
    javascript_keyword_allows_regex(&source[index..end])
}

fn javascript_keyword_allows_regex(keyword: &str) -> bool {
    matches!(
        keyword,
        "await"
            | "case"
            | "delete"
            | "in"
            | "instanceof"
            | "new"
            | "of"
            | "return"
            | "throw"
            | "typeof"
            | "void"
            | "yield"
    )
}

fn javascript_token_allows_regex(token: &str, previous_regex_allowed: bool) -> bool {
    if matches!(token, "++" | "--") {
        return previous_regex_allowed;
    }
    javascript_keyword_allows_regex(token)
        || matches!(
            token,
            "!" | "%"
                | "&"
                | "("
                | "*"
                | "+"
                | ","
                | "-"
                | "/"
                | ":"
                | ";"
                | "<"
                | "="
                | ">"
                | "?"
                | "["
                | "^"
                | "{"
                | "|"
                | "~"
        )
}

pub(super) fn is_javascript_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$')
}
