use super::super::{matching_open_backward, quote_aware_split_top_level_with_angles};
use super::lexical::{is_identifier_byte, matching_delimiter};
use super::{Field, Method, Parameter, WHITESPACE, base_type};
use crate::languages::line_at;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn looks_like_callable(prefix: &str) -> bool {
    let signature = prefix.trim();
    GETTER_SIGNATURE.is_match(signature)
        || signature.ends_with(')')
        || CALLABLE_SUFFIX.is_match(signature)
}

pub(super) fn parse_method(
    source: &str,
    class_name: Option<&str>,
    start: usize,
    marker: usize,
    end: usize,
    is_empty: bool,
) -> Option<Method> {
    let header = source[start..marker].trim();
    let (name, before_name, constructor, parameters) =
        if let Some(getter) = GETTER_SIGNATURE.captures(header) {
            let whole = getter.get(0).unwrap();
            (
                getter.get(1).unwrap().as_str().to_owned(),
                header[..whole.start()].trim(),
                false,
                Some(Vec::new()),
            )
        } else if let Some((open, close, name, before_name)) =
            class_name.and_then(|class_name| constructor_signature(header, class_name))
        {
            (
                name.to_owned(),
                before_name,
                true,
                parse_parameters(&header[open + 1..close]),
            )
        } else {
            let close = header.rfind(')')?;
            let open = matching_open_backward(header.as_bytes(), close, b'(', b')')?;
            let before = header[..open].trim_end();
            if let Some(operator) = OPERATOR_SIGNATURE.captures(before) {
                let operator_name = operator.get(1)?;
                let operator_signature = operator.get(0)?;
                (
                    operator_name.as_str().to_owned(),
                    before[..operator_signature.start()].trim(),
                    false,
                    parse_parameters(&header[open + 1..close]),
                )
            } else {
                let name_match = IDENTIFIER.find_iter(before).last()?;
                let name = name_match.as_str().to_owned();
                let before_name = before[..name_match.start()].trim();
                (
                    name,
                    before_name,
                    false,
                    parse_parameters(&header[open + 1..close]),
                )
            }
        };
    let return_type = if constructor {
        None
    } else {
        method_return_type(before_name)
    };
    let body = if is_empty {
        String::new()
    } else if source[marker..].starts_with("=>") {
        source[marker + 2..end - 1].trim().to_owned()
    } else {
        source[marker + 1..end - 1].trim().to_owned()
    };
    Some(Method {
        name,
        line: line_at(
            source,
            start + source[start..marker].find(|character: char| !character.is_whitespace())?,
        ),
        return_type,
        parameters,
        body,
        is_empty,
        is_static: WORD_STATIC.is_match(header),
        is_override: header.contains("@override"),
        is_constructor: constructor,
    })
}

struct ConstructorSignatureSpan {
    class_start: usize,
    name_start: usize,
    name_end: usize,
    open: usize,
    close: usize,
}

enum ConstructorCandidate {
    NotConstructor,
    Unterminated,
    Signature(ConstructorSignatureSpan),
}

struct ConstructorSignatureScanner<'a> {
    header: &'a str,
    class_name: &'a str,
}

impl<'a> ConstructorSignatureScanner<'a> {
    fn new(header: &'a str, class_name: &'a str) -> Self {
        Self { header, class_name }
    }

    fn scan(&self) -> Option<ConstructorSignatureSpan> {
        for (start, _) in self.header.match_indices(self.class_name) {
            match self.scan_candidate(start) {
                ConstructorCandidate::NotConstructor => {}
                ConstructorCandidate::Unterminated => return None,
                ConstructorCandidate::Signature(signature) => return Some(signature),
            }
        }
        None
    }

    fn scan_candidate(&self, class_start: usize) -> ConstructorCandidate {
        let bytes = self.header.as_bytes();
        let class_end = class_start + self.class_name.len();
        if has_identifier_neighbor(bytes, class_start, class_end) {
            return ConstructorCandidate::NotConstructor;
        }

        let mut cursor = class_end;
        let mut name_start = class_start;
        if bytes.get(cursor) == Some(&b'.') {
            name_start = cursor + 1;
            cursor = identifier_end(bytes, name_start);
            if cursor == name_start {
                return ConstructorCandidate::NotConstructor;
            }
        }
        let name_end = cursor;
        cursor = whitespace_end(bytes, cursor);
        if bytes.get(cursor) != Some(&b'(') {
            return ConstructorCandidate::NotConstructor;
        }
        let Some(close) = matching_delimiter(self.header, cursor, b'(', b')') else {
            return ConstructorCandidate::Unterminated;
        };
        ConstructorCandidate::Signature(ConstructorSignatureSpan {
            class_start,
            name_start,
            name_end,
            open: cursor,
            close,
        })
    }
}

fn has_identifier_neighbor(bytes: &[u8], start: usize, end: usize) -> bool {
    start
        .checked_sub(1)
        .and_then(|index| bytes.get(index))
        .is_some_and(|byte| is_identifier_byte(*byte))
        || bytes.get(end).is_some_and(|byte| is_identifier_byte(*byte))
}

fn identifier_end(bytes: &[u8], mut cursor: usize) -> usize {
    while bytes
        .get(cursor)
        .is_some_and(|byte| is_identifier_byte(*byte))
    {
        cursor += 1;
    }
    cursor
}

fn whitespace_end(bytes: &[u8], mut cursor: usize) -> usize {
    while bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_whitespace())
    {
        cursor += 1;
    }
    cursor
}

fn constructor_signature<'a>(
    header: &'a str,
    class_name: &str,
) -> Option<(usize, usize, &'a str, &'a str)> {
    let signature = ConstructorSignatureScanner::new(header, class_name).scan()?;
    Some((
        signature.open,
        signature.close,
        &header[signature.name_start..signature.name_end],
        header[..signature.class_start].trim(),
    ))
}

fn method_return_type(before_name: &str) -> Option<String> {
    let mut source = before_name.trim();
    while let Some(annotation) = METHOD_ANNOTATION.find(source)
        && annotation.start() == 0
    {
        source = source[annotation.end()..].trim_start();
    }
    while let Some(modifier) = ["static", "external", "abstract", "covariant"]
        .into_iter()
        .find(|modifier| {
            source
                .strip_prefix(*modifier)
                .is_some_and(|rest| rest.starts_with(char::is_whitespace))
        })
    {
        source = source[modifier.len()..].trim_start();
    }
    (!source.is_empty()).then(|| base_type(source))
}

fn parse_parameters(source: &str) -> Option<Vec<Parameter>> {
    if source.trim().is_empty() {
        return Some(Vec::new());
    }
    let mut parameters = Vec::new();
    for raw in split_parameters(source) {
        let parameter = raw
            .trim()
            .trim_start_matches(['{', '['])
            .trim_end_matches(['}', ']'])
            .trim();
        if parameter.is_empty() {
            continue;
        }
        let capture = PARAMETER_DECLARATION.captures(parameter)?;
        parameters.push(Parameter {
            type_name: WHITESPACE.replace_all(&capture["type"], " ").into_owned(),
            name: capture["name"].to_owned(),
        });
    }
    Some(parameters)
}

#[derive(Default)]
struct ParameterScanState {
    round: usize,
    angle: usize,
    quote: Option<u8>,
}

enum ParameterScanTransition {
    Advance(usize),
    OptionalGroup,
}

impl ParameterScanState {
    fn advance(&mut self, byte: u8) -> ParameterScanTransition {
        if let Some(delimiter) = self.quote {
            return self.advance_quoted(byte, delimiter);
        }
        match byte {
            b'\'' | b'"' => self.quote = Some(byte),
            b'(' => self.round += 1,
            b')' => self.round = self.round.saturating_sub(1),
            b'<' => self.angle += 1,
            b'>' => self.angle = self.angle.saturating_sub(1),
            b'{' | b'[' if self.at_top_level() => {
                return ParameterScanTransition::OptionalGroup;
            }
            _ => {}
        }
        ParameterScanTransition::Advance(1)
    }

    fn advance_quoted(&mut self, byte: u8, delimiter: u8) -> ParameterScanTransition {
        if byte == b'\\' {
            return ParameterScanTransition::Advance(2);
        }
        if byte == delimiter {
            self.quote = None;
        }
        ParameterScanTransition::Advance(1)
    }

    fn at_top_level(&self) -> bool {
        self.round == 0 && self.angle == 0
    }
}

struct ParameterScanner<'a> {
    source: &'a str,
    index: usize,
    state: ParameterScanState,
}

impl<'a> ParameterScanner<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            index: 0,
            state: ParameterScanState::default(),
        }
    }

    fn next_optional_group(&mut self) -> Option<(usize, u8)> {
        let bytes = self.source.as_bytes();
        while self.index < bytes.len() {
            let index = self.index;
            let byte = bytes[index];
            match self.state.advance(byte) {
                ParameterScanTransition::Advance(width) => self.index += width,
                ParameterScanTransition::OptionalGroup => {
                    self.index += 1;
                    return Some((index, byte));
                }
            }
        }
        None
    }
}

fn split_parameters(source: &str) -> Vec<&str> {
    let mut scanner = ParameterScanner::new(source);
    while let Some((index, opening)) = scanner.next_optional_group() {
        if let Some(parameters) = split_optional_parameter_group(source, index, opening) {
            return parameters;
        }
    }
    quote_aware_split_top_level_with_angles(source, b',')
}

fn split_optional_parameter_group(
    source: &str,
    group_start: usize,
    opening: u8,
) -> Option<Vec<&str>> {
    let prefix = source[..group_start].trim_end();
    if !prefix.is_empty() && !prefix.ends_with(',') {
        return None;
    }
    let closing = if opening == b'{' { b'}' } else { b']' };
    let trimmed = source.trim_end();
    if trimmed.as_bytes().last() != Some(&closing) {
        return None;
    }
    let mut parameters =
        quote_aware_split_top_level_with_angles(prefix.strip_suffix(',').unwrap_or(prefix), b',');
    parameters.extend(quote_aware_split_top_level_with_angles(
        &source[group_start + 1..trimmed.len() - 1],
        b',',
    ));
    Some(parameters)
}

pub(super) fn parse_fields(segment: &str) -> Vec<Field> {
    let Some(capture) = FIELD_DECLARATION.captures(segment.trim()) else {
        return Vec::new();
    };
    let modifiers = capture.name("modifiers").map_or("", |value| value.as_str());
    let type_name = capture.name("type").unwrap().as_str().trim().to_owned();
    quote_aware_split_top_level_with_angles(capture.name("variables").unwrap().as_str(), b',')
        .into_iter()
        .filter_map(|variable| {
            let name = IDENTIFIER.find(variable.trim())?.as_str().to_owned();
            Some(Field {
                type_name: type_name.clone(),
                name,
                is_static: modifiers.split_whitespace().any(|value| value == "static"),
                is_final: modifiers.split_whitespace().any(|value| value == "final"),
                is_const: modifiers.split_whitespace().any(|value| value == "const"),
            })
        })
        .collect()
}

static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_$][\w$]*").unwrap());
static METHOD_ANNOTATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^@[A-Za-z_$][\w$]*(?:\s*\([^)]*\))?\s*").unwrap());
static OPERATOR_SIGNATURE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\boperator\s+([^\s(]+)\s*$").unwrap());
static GETTER_SIGNATURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\bget\s+([A-Za-z_$][\w$]*)\s*(?:async\*?|sync\*)?\s*$").unwrap()
});
static CALLABLE_SUFFIX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\)\s*(?:(?:async\*?|sync\*)|(?::|=).*)$").unwrap());
static PARAMETER_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?s)^\s*(?:required\s+)?(?:final\s+)?(?P<type>[A-Za-z_$][\w$]*(?:<[^>]+>)?(?:\s+Function\s*\(.*\))?\??)\s+(?:this\.)?(?P<name>[A-Za-z_$][\w$]*)(?:\s*=.*)?\s*$",
    )
    .unwrap()
});
static FIELD_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)^(?P<modifiers>(?:(?:late|final|const|static|external|covariant)\s+)*)(?P<type>[A-Za-z_$][\w$]*(?:<[^;=]+>)?\??)\s+(?P<variables>[^;]+);$").unwrap()
});
static WORD_STATIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bstatic\b").unwrap());
