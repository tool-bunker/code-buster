use std::sync::LazyLock;

use regex::Regex;

use super::{execution_source, finding, is_comment_line};
use crate::findings::Finding;

pub(super) fn untrusted_prompt_constructions(candidates: &[(&str, &str)]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(path, source) in candidates {
        if !PROMPT_TARGET.is_match(source) {
            continue;
        }
        let language = crate::trivial_wrappers::source_language(path);
        let masked = matches!(language, Some("python" | "javascript" | "typescript"));
        let code = masked.then(|| execution_source(path, source));
        let mut offset = 0;
        for (index, line) in source.split('\n').enumerate() {
            let start = offset;
            offset += line.len() + 1;
            if is_comment_line(line.trim_start()) || !PROMPT_TARGET.is_match(line) {
                continue;
            }
            let evidence = match &code {
                Some(code) => prompt_evidence(
                    &source[start..],
                    &code[start..],
                    line,
                    language == Some("python"),
                ),
                None => composed_input(line, line, false),
            };
            let Some(input) = evidence else { continue };
            let end = start + input;
            let snippet =
                &source[start..end + source[end..].find('\n').unwrap_or(source.len() - end)];
            let mut result = finding(
                "ai-untrusted-prompt-construction",
                path,
                index + 1,
                "untrusted-looking data is composed into an AI instruction or prompt".to_owned(),
                "medium",
                snippet.trim().to_owned(),
                Vec::new(),
            );
            result.end_line += snippet.matches('\n').count();
            findings.push(result);
        }
    }
    findings
}

fn prompt_evidence(raw: &str, code: &str, line: &str, python: bool) -> Option<usize> {
    PROMPT_TARGET.find_iter(line).find_map(|target| {
        // A quoted role key can be masked, but its colon must be executable.
        if code[target.range()].trim().is_empty() {
            return None;
        }
        let start = target.end();
        let limit = code[start..]
            .split_inclusive('\n')
            .take(32)
            .map(str::len)
            .sum::<usize>();
        let text = &raw[start..start + limit];
        let visible = &code[start..start + limit];
        let end = expression_end(text, visible, python);
        let (text, visible) = (&text[..end], &visible[..end]);
        let input = if target.as_str().contains('.') && MESSAGE_OBJECT.is_match(visible) {
            message_content(text, visible, python)
        } else {
            composed_input(text, visible, true)
        };
        input.map(|pos| start + pos)
    })
}

fn message_content(raw: &str, code: &str, python: bool) -> Option<usize> {
    MESSAGE_CONTENT.find_iter(raw).find_map(|field| {
        let start = field.end();
        if code.as_bytes()[start - 1] != b':' {
            return None;
        }
        let end = start + expression_end(&raw[start..], &code[start..], python);
        let value = &code[start..end];
        if SANITIZED.is_match(value) {
            return None;
        }
        UNTRUSTED_INPUT
            .find(value)
            .map(|input| start + input.start())
    })
}

fn expression_end(raw: &str, code: &str, python: bool) -> usize {
    let mut at = literal_end(raw, python);
    while let Some(&byte) = code.as_bytes().get(at) {
        match byte {
            b'(' | b'[' | b'{' => {
                let close = match byte {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                at = crate::trivial_wrappers::matching_delimiter(code, at, byte, close)
                    .unwrap_or(code.len());
            }
            b';' | b',' | b')' | b']' | b'}' => return at,
            b'\n' if !continued(&raw[..at], &code[..at], python) => return at,
            _ => {}
        }
        at += 1;
    }
    code.len()
}

fn continued(raw: &str, code: &str, python: bool) -> bool {
    if python {
        return code.trim_end().ends_with('\\');
    }
    raw.trim().is_empty() || (raw.trim_end().ends_with('+') && code.trim_end().ends_with('+'))
}

// Executable masks keep newlines inside templates and triple-quoted strings.
// Skip the leading literal when looking for the statement's physical end.
fn literal_end(raw: &str, python: bool) -> usize {
    if !python {
        let start = raw.len() - raw.trim_start().len();
        return if raw.as_bytes().get(start) == Some(&b'`') {
            crate::function_sources::javascript_string_end(raw.as_bytes(), start, b'`')
        } else {
            0
        };
    }
    let rest = raw
        .trim_start_matches([' ', '\t'])
        .trim_start_matches(['f', 'F', 'r', 'R']);
    if rest.starts_with("\"\"\"") || rest.starts_with("'''") {
        return crate::languages::python::python_string_end(raw.as_bytes(), raw.len() - rest.len());
    }
    0
}

fn composed_input(raw: &str, code: &str, masked: bool) -> Option<usize> {
    if SANITIZED.is_match(code) {
        return None;
    }
    let joined = COMPOSITION_OPERATOR
        .find(code)
        .and_then(|op| UNTRUSTED_INPUT.find_at(code, op.end()))
        .map(|input| input.start());
    let braces = if masked {
        &INTERPOLATION
    } else {
        &BRACED_INPUT
    };
    let interpolated = braces.find_iter(raw).find_map(|span| {
        if masked && code.as_bytes()[span.start()] == b'{' {
            return None;
        }
        UNTRUSTED_INPUT
            .find(&code[span.range()])
            .map(|input| span.start() + input.start())
    });
    joined.into_iter().chain(interpolated).min()
}

static PROMPT_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:system|user|developer)?_?prompt\s*(?:=|:)|(?:system|user|developer).?message\s*(?:=|:)|messages?\.(?:push|add)|[\"'](?:system|user|developer)[\"']\s*:"#).unwrap()
});
static UNTRUSTED_INPUT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:user.?input|request\.(?:body|query)|req\.(?:body|query)|input\.(?:query|content|text)|retrieved|document|payload|currentHtml|evidence|headlines?|headlineText|feed.?content|story.?content)").unwrap()
});
static COMPOSITION_OPERATOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\+|\.format\s*\(").unwrap());
static MESSAGE_OBJECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\(\s*\{").unwrap());
static MESSAGE_CONTENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)[{,]\s*(?:content|"content"|'content')\s*:"#).unwrap());
static BRACED_INPUT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{[^}\n]*\}").unwrap());
static INTERPOLATION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{[^{}]*\}").unwrap());
static SANITIZED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bsanitiz(?:e|ed|er|ing)").unwrap());
