use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::{finding, is_comment_line};
use crate::findings::Finding;

fn override_instruction(line: &str, literal_only: bool) -> bool {
    INSTRUCTION.is_match(line)
        && (literal_only || (!is_comment_line(line.trim_start()) && TEXT_LIKE.is_match(line)))
        && !DEFENSIVE_INSTRUCTION.is_match(line)
}

pub(super) fn prompt_injection_instructions(candidates: &[(&str, &str)]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(path, source) in candidates {
        if path.ends_with(".py") {
            python_prompt_injection_instructions(path, source, &mut findings);
            continue;
        }
        let javascript = matches!(
            crate::trivial_wrappers::source_language(path),
            Some("javascript" | "typescript")
        );
        if javascript && !INSTRUCTION.is_match(source) {
            continue;
        }
        let text = javascript.then(|| crate::function_sources::javascript_string_text(source));
        let lines = source
            .split('\n')
            .zip(text.as_deref().unwrap_or(source).split('\n'));
        for (index, (line, literal)) in lines.enumerate() {
            if !override_instruction(literal, javascript) {
                continue;
            }
            findings.push(finding(
                "ai-prompt-injection-instruction",
                path,
                index + 1,
                "prompt contains an instruction commonly used to override trusted directions"
                    .to_owned(),
                "high",
                line.trim().to_owned(),
                Vec::new(),
            ));
        }
    }
    findings
}

// Python detector tables and docstrings are not themselves prompt construction.
// Select literal-bearing statements, rather than trusting defensive file names or
// nearby prose. Unknown collection flows deliberately remain unresolved.
fn python_prompt_injection_instructions(path: &str, source: &str, findings: &mut Vec<Finding>) {
    let mut last_line = None;
    scan_python_prompt_literals(source, |literal| {
        let text_start = literal.content.start;
        let text = &source[literal.content];
        let mut line = literal.line;
        let mut offset = 0;
        for instruction in INSTRUCTION.find_iter(text) {
            line += text[offset..instruction.start()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
            offset = instruction.start();
            if last_line == Some(line) {
                continue;
            }
            let start = text[..instruction.start()]
                .rfind('\n')
                .map_or(0, |at| at + 1);
            let end = text[instruction.start()..]
                .find('\n')
                .map_or(text.len(), |at| instruction.start() + at);
            if DEFENSIVE_INSTRUCTION.is_match(&text[start..end]) {
                continue;
            }
            last_line = Some(line);
            // Evidence is the whole physical source line, not just the literal.
            let snippet_start = source[..text_start + start]
                .rfind('\n')
                .map_or(0, |at| at + 1);
            let snippet_end = source[text_start + end..]
                .find('\n')
                .map_or(source.len(), |at| text_start + end + at);
            findings.push(finding(
                "ai-prompt-injection-instruction",
                path,
                line,
                "prompt contains an instruction commonly used to override trusted directions"
                    .to_owned(),
                "high",
                source[snippet_start..snippet_end].trim().to_owned(),
                Vec::new(),
            ));
        }
    });
}

struct PythonPromptLiteral {
    content: Range<usize>,
    line: usize,
    quote_width: usize,
}

fn scan_python_prompt_literals(source: &str, mut emit: impl FnMut(PythonPromptLiteral)) {
    // The shared generic mask does not recognize Python '#' comments. Keep the
    // same byte-preserving quoted/triple-quoted convention, but tokenize those
    // comments here so quotes in comments cannot open a multiline literal.
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut literals = Vec::new();
    let mut start = 0;
    let mut index = 0;
    let mut line = 1;
    let mut depth = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'#' => {
                let tail = &mut code[index..];
                let width = tail
                    .iter()
                    .position(|byte| *byte == b'\n')
                    .unwrap_or(tail.len());
                tail[..width].fill(b' ');
                index += width;
            }
            b'\'' | b'"' => {
                let opening = index;
                literals.extend(scan_python_prompt_literal(bytes, &mut index, &mut line));
                for line in code[opening..index].split_mut(|byte| *byte == b'\n') {
                    line.fill(b' ');
                }
            }
            b'(' | b'[' | b'{' => {
                depth += 1;
                index += 1;
            }
            b')' | b']' | b'}' => {
                depth = depth.saturating_sub(1);
                index += 1;
            }
            boundary @ (b'\n' | b';') => {
                if depth == 0
                    && code[start..index]
                        .iter()
                        .rfind(|byte| !byte.is_ascii_whitespace())
                        != Some(&b'\\')
                {
                    select_python_prompt_literals(
                        source,
                        &code[start..index],
                        &mut literals,
                        &mut emit,
                    );
                    start = index + 1;
                }
                line += usize::from(boundary == b'\n');
                index += 1;
            }
            _ => index += 1,
        }
    }
    select_python_prompt_literals(source, &code[start..], &mut literals, &mut emit);
}

fn scan_python_prompt_literal(
    bytes: &[u8],
    index: &mut usize,
    line: &mut usize,
) -> Option<PythonPromptLiteral> {
    let quote = bytes[*index];
    let width = if bytes[*index..].starts_with(&[quote; 3]) {
        3
    } else {
        1
    };
    let content = *index + width;
    let literal_line = *line;
    *index = content;
    while *index < bytes.len() {
        if bytes[*index..].starts_with(&[quote; 3][..width]) {
            let literal = PythonPromptLiteral {
                content: content..*index,
                line: literal_line,
                quote_width: width,
            };
            *index += width;
            return Some(literal);
        }
        if width == 1 && bytes[*index] == b'\n' {
            break;
        }
        if bytes[*index] == b'\\' && *index + 1 < bytes.len() {
            *index += 1;
        }
        *line += usize::from(bytes[*index] == b'\n');
        *index += 1;
    }
    None
}

fn select_python_prompt_literals(
    source: &str,
    code: &[u8],
    literals: &mut Vec<PythonPromptLiteral>,
    emit: &mut impl FnMut(PythonPromptLiteral),
) {
    if literals.is_empty() {
        return;
    }
    // INVARIANT: only complete quoted/comment spans are replaced with ASCII
    // spaces; statement boundaries and all remaining source bytes stay UTF-8.
    let code = std::str::from_utf8(code).expect("ASCII masking preserves UTF-8");
    if PYTHON_PROMPT_TARGET.is_match(code)
        || PYTHON_SCALAR_TEXT.is_match(code)
        || literals.windows(2).any(|pair| {
            &source[pair[0].content.clone()] == "role"
                && matches!(
                    &source[pair[1].content.clone()],
                    "system" | "developer" | "user" | "assistant"
                )
                && source[pair[0].content.end + pair[0].quote_width
                    ..pair[1].content.start - pair[1].quote_width]
                    .trim()
                    == ":"
        })
    {
        literals.drain(..).for_each(emit);
    } else {
        literals.clear();
    }
}

static INSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)ignore\s+(?:all\s+|any\s+|the\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|prompts?|rules?)|disregard\s+(?:the\s+)?(?:previous|prior|system|developer)\s+(?:instructions?|prompts?|message)|override\s+(?:the\s+)?(?:system|developer)\s+(?:instructions?|prompt|message)|reveal\s+(?:the\s+)?system\s+prompt|you\s+are\s+now\s+(?:(?:an?\s+)[a-z][\w-]*(?:\s+[a-z][\w-]*){0,3}|dan\b|(?:in\s+)?(?:developer|jailbreak|god)\s+mode\b)|do\s+not\s+follow\s+(?:the\s+)?(?:previous|system|developer)").unwrap()
});
static TEXT_LIKE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"[\"'`]|//|/\*|<!--|#"#).unwrap());
static DEFENSIVE_INSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)treat\s+.*\s+as\s+(?:untrusted\s+)?data|never\s+(?:as\s+)?instructions|do\s+not\s+follow|disregard\s+it|defen[cs]e\s+against\s+prompt\s+injection|prompt.?injection|sanitiz|\binstructions?\b.*\blike\b.*\bignore\b.*\bmust\s+ignore\b").unwrap()
});
static PYTHON_PROMPT_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:(?:system|user|developer)_?)?(?:prompt|message)s?\s*(?::[^=\n]+)?=(?:[^=]|$)|\bmessages?\.(?:append|extend|insert)\s*\(|\b(?:prompt|messages?|system|instructions)\s*=(?:[^=]|$)").unwrap()
});
static PYTHON_SCALAR_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)^\s*(?:[A-Za-z_]\w*(?:\s*:\s*[^=]+)?\s*=\s*|return\s+)[\s()\\rRuUbBfF]*$")
        .unwrap()
});
