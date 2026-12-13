use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::security::{StaticHtmlContext, is_static_inner_html_expression};
use super::syntax::{matching_block_close, matching_delimiter, skip_ascii_whitespace};
use super::{Finding, JAVASCRIPT_IDENTIFIERS, finding, line_number};

const PROP: &str = "dangerouslySetInnerHTML";

pub(super) fn analyze(path: &str, source: &str, code: &str, findings: &mut Vec<Finding>) {
    if !code.contains(PROP) {
        return;
    }
    let mut tags = JSX_OPENING.find_iter(code).peekable();
    let Some(first) = tags.peek() else {
        return;
    };
    let before_jsx = code[..first.start()].find("<>").unwrap_or(first.start());
    let sanitizers = sanitizer_bindings(source, code, before_jsx);
    for tag in tags {
        let saved = findings.len();
        let complete = visit_attributes(source, code, tag.end(), |offset, value| {
            if !is_safe_attribute(source, code, value.clone(), &sanitizers) {
                findings.push(finding(
                    "ts-inner-html",
                    path,
                    line_number(source, offset),
                    line_number(source, value.end - 1),
                    "JSX dangerouslySetInnerHTML injects HTML without proven sanitization",
                    "medium",
                ));
            }
        });
        if complete.is_none() {
            findings.truncate(saved);
        }
    }
}

fn visit_attributes(
    source: &str,
    code: &str,
    mut offset: usize,
    mut visit_sink: impl FnMut(usize, Range<usize>),
) -> Option<()> {
    if code.as_bytes().get(offset) == Some(&b'<') {
        offset = matching_delimiter(code, offset, b'<', b'>')? + 1;
    }
    loop {
        offset = skip_ascii_whitespace(source, offset);
        let tail = &source[offset..];
        if tail.starts_with('>') || tail.starts_with("/>") {
            return Some(());
        }
        if tail.starts_with('{') {
            offset = matching_block_close(code, offset)? + 1;
            continue;
        }
        let name = JSX_NAME.find(tail)?.as_str();
        let equal = skip_ascii_whitespace(source, offset + name.len());
        if source.as_bytes().get(equal) != Some(&b'=') {
            offset = equal;
            continue;
        }
        let start = skip_ascii_whitespace(source, equal + 1);
        let end = attribute_value_end(source, code, start)?;
        if name == PROP {
            visit_sink(offset, start..end);
        }
        offset = end;
    }
}

fn attribute_value_end(source: &str, code: &str, start: usize) -> Option<usize> {
    match *source.as_bytes().get(start)? {
        b'{' => matching_block_close(code, start).map(|end| end + 1),
        quote @ (b'\'' | b'"') => source[start + 1..]
            .find(char::from(quote))
            .map(|length| start + length + 2),
        _ => None,
    }
}

fn is_safe_attribute(
    source: &str,
    code: &str,
    value: Range<usize>,
    sanitizers: &BTreeMap<&str, Range<usize>>,
) -> bool {
    if !source[value.clone()].starts_with('{') {
        return false;
    }
    let object = unwrapped(source, code, value.start + 1..value.end - 1);
    if &source[object.clone()] == "null" {
        return true;
    }
    let Some(payload) = html_payload(source, code, object) else {
        return false;
    };
    is_complete_sanitize_call(source, code, payload.clone(), sanitizers)
        || is_static_inner_html_expression(&source[payload], StaticHtmlContext::Jsx)
}

fn html_payload(source: &str, code: &str, object: Range<usize>) -> Option<Range<usize>> {
    let close = matching_block_close(code, object.start)?;
    if close + 1 != object.end {
        return None;
    }
    let field = HTML_FIELD.find(&source[object.start + 1..close])?;
    let start = object.start + 1 + field.end();
    let value = source[start..close].trim_end();
    let value = value.strip_suffix(',').unwrap_or(value);
    Some(unwrapped(source, code, start..start + value.len()))
}

fn unwrapped(source: &str, code: &str, mut span: Range<usize>) -> Range<usize> {
    loop {
        let text = &source[span.clone()];
        let trimmed = text.trim_start();
        span.start += text.len() - trimmed.len();
        span.end = span.start + trimmed.trim_end().len();
        if !trimmed.starts_with('(')
            || matching_delimiter(code, span.start, b'(', b')') != Some(span.end - 1)
        {
            return span;
        }
        span = span.start + 1..span.end - 1;
    }
}

fn is_complete_sanitize_call(
    source: &str,
    code: &str,
    payload: Range<usize>,
    sanitizers: &BTreeMap<&str, Range<usize>>,
) -> bool {
    if sanitizers.is_empty() {
        return false;
    }
    let Some(call) = SANITIZE_CALL.captures(&source[payload.clone()]) else {
        return false;
    };
    let receiver = call.get(1).expect("sanitizer call has a receiver");
    let prefix = call
        .get(0)
        .expect("sanitizer call has an opening parenthesis");
    sanitizers.contains_key(receiver.as_str())
        && matching_delimiter(code, payload.start + prefix.end() - 1, b'(', b')')
            .is_some_and(|close| close + 1 == payload.end)
}

fn sanitizer_bindings<'a>(
    source: &'a str,
    code: &str,
    before_jsx: usize,
) -> BTreeMap<&'a str, Range<usize>> {
    // Look for imports before any JSX can introduce plain text that resembles a declaration.
    let mut imports = DOMPURIFY_IMPORT
        .captures_iter(&source[..before_jsx])
        .filter_map(|capture| {
            let keyword = capture.name("import")?;
            if &code[keyword.range()] != "import" {
                return None;
            }
            let binding = capture.name("local").or_else(|| capture.name("alias"))?;
            Some((binding.as_str(), binding.range()))
        })
        .collect::<BTreeMap<_, _>>();
    if imports.is_empty() {
        return imports;
    }
    // Only trust bindings used for direct sanitize calls. A declaration, parameter,
    // alias, or mutation elsewhere can invalidate identity without scope resolution.
    for token in JAVASCRIPT_IDENTIFIERS.find_iter(code) {
        let name = token.as_str();
        if imports.get(name).is_some_and(|span| *span != token.range())
            && !SANITIZE_MEMBER.is_match(&source[token.end()..])
        {
            imports.remove(name);
            if imports.is_empty() {
                break;
            }
        }
    }
    imports
}

pub(super) fn is_closing_tag(tail: &str) -> bool {
    tail.starts_with('>')
        || JSX_NAME
            .find(tail)
            .is_some_and(|name| tail[name.end()..].trim_start().starts_with('>'))
}

static JSX_OPENING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<[A-Za-z_$][\w$-]*(?:[.:][A-Za-z_$][\w$-]*)*").unwrap());
static JSX_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$][\w$-]*(?:[.:][A-Za-z_$][\w$-]*)*").unwrap());
static HTML_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*(?:__html|"__html"|'__html')\s*:\s*"#).unwrap());
static DOMPURIFY_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:^|;)\s*(?P<import>import)\s+(?:(?P<local>[A-Za-z_$][\w$]*)(?:\s*,\s*\{[^}]*\})?|\{\s*default\s+as\s+(?P<alias>[A-Za-z_$][\w$]*)\s*,?\s*\})\s+from\s*(?:'dompurify'|"dompurify")"#).unwrap()
});
static SANITIZE_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([A-Za-z_$][\w$]*)\s*\.\s*sanitize\s*\(").unwrap());
static SANITIZE_MEMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\.\s*sanitize\s*\(").unwrap());
