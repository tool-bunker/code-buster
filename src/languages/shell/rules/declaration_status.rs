use regex::Regex;
use std::sync::LazyLock;

use super::{
    command_substitution_end, consume_shell_quote, is_assignment_word, is_shell_escape,
    parameter_expansion_end,
};

pub(super) fn masks_status(code: &str, outside_quotes: &str) -> bool {
    if !code.contains("$(") && !code.contains('`') {
        return false;
    }
    let mut index = 0;
    DECLARATION.captures_iter(outside_quotes).any(|capture| {
        if let Some(boundary) = capture.name("boundary") {
            while index < boundary.start() {
                if outside_quotes.as_bytes()[index] == b'\\' {
                    index += 2;
                } else if outside_quotes.as_bytes().get(index..index + 2) == Some(b"${") {
                    index = parameter_expansion_end(code.as_bytes(), index).unwrap_or(code.len());
                } else {
                    index += 1;
                }
            }
            if index > boundary.start() {
                return false;
            }
            let prefix = &code[..boundary.start()];
            if prefix
                .bytes()
                .rev()
                .take_while(|byte| *byte == b'\\')
                .count()
                % 2
                == 1
                || (boundary.as_str() == "{"
                    && prefix.as_bytes().last().is_some_and(|byte| {
                        !byte.is_ascii_whitespace() && !matches!(byte, b';' | b'(' | b')')
                    }))
            {
                return false;
            }
        }
        let Some(declaration) = capture.get(0) else {
            return false;
        };
        arguments_mask_status(code[declaration.end()..].trim_start())
    })
}

fn arguments_mask_status(mut arguments: &str) -> bool {
    while !arguments.is_empty() {
        let end = declaration_word_end(arguments);
        if end == 0 {
            break;
        }
        let word = &arguments[..end];
        if word.starts_with('-') && word[1..].contains(['f', 'F', 'p']) {
            return false;
        }
        if is_assignment_word(word)
            && word
                .split_once('=')
                .is_some_and(|(_, value)| has_command_substitution(value))
        {
            return true;
        }
        arguments = arguments[end..].trim_start();
    }
    false
}

pub(super) fn declaration_word_end(word: &str) -> usize {
    let bytes = word.as_bytes();
    let mut quote = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if is_shell_escape(byte, quote) {
            index += 2;
            continue;
        }
        if quote != Some(b'\'') {
            let expansion_end = match bytes.get(index..index + 2) {
                Some(b"$(") => command_substitution_end(bytes, index),
                Some(b"${") => parameter_expansion_end(bytes, index),
                _ => None,
            };
            if let Some(end) = expansion_end {
                index = end;
                continue;
            }
            if matches!(bytes.get(index..index + 2), Some(b"$(" | b"${")) {
                return bytes.len();
            }
        }
        if consume_shell_quote(byte, &mut quote) {
            index += 1;
            continue;
        }
        if byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b'<' | b'>') {
            return index;
        }
        index += 1;
    }
    bytes.len()
}

fn has_command_substitution(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut quote = None;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if is_shell_escape(byte, quote) {
            index += 2;
            continue;
        }
        if quote != Some(b'\'') {
            if bytes.get(index..index + 2) == Some(b"$(")
                && bytes.get(index + 2) != Some(&b'(')
                && command_substitution_end(bytes, index).is_some()
            {
                return true;
            }
            if byte == b'`' && backtick_end(bytes, index).is_some() {
                return true;
            }
        }
        consume_shell_quote(byte, &mut quote);
        index += 1;
    }
    false
}

pub(super) fn backtick_end(bytes: &[u8], opening: usize) -> Option<usize> {
    let mut index = opening + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'`' => return Some(index + 1),
            _ => index += 1,
        }
    }
    None
}

static DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|(?P<boundary>[;&|({]))[ \t]*(?:(?:if|then|elif|else|do|!)[ \t]+)*(?:(?:builtin|command)[ \t]+)?(?:local|export|readonly|declare|typeset)[ \t]+",
    )
    .expect("shell declaration regex must compile")
});
