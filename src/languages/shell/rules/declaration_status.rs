use regex::Regex;
use std::sync::LazyLock;

use super::{WordCursor, command_substitution_end, is_assignment_word, parameter_expansion_end};

pub(super) fn masks_status(code: &str, outside_quotes: &str) -> bool {
    if !code.contains("$(") && !code.contains('`') {
        return false;
    }
    let mut cursor = 0;
    DECLARATION.captures_iter(outside_quotes).any(|capture| {
        capture.name("boundary").is_none_or(|boundary| {
            declaration_boundary(
                code.as_bytes(),
                outside_quotes.as_bytes(),
                &mut cursor,
                boundary,
            )
        }) && capture.get(0).is_some_and(|declaration| {
            arguments_mask_status(code[declaration.end()..].trim_start())
        })
    })
}

fn declaration_boundary(
    code: &[u8],
    masked: &[u8],
    cursor: &mut usize,
    boundary: regex::Match<'_>,
) -> bool {
    let at = boundary.start();
    // Both escapes and parameter expansions advance past their contents.
    // A candidate behind the cursor therefore cannot be a separator.
    while *cursor < at {
        *cursor = match &masked[*cursor..] {
            [b'\\', ..] => *cursor + 2,
            [b'$', b'{', ..] => parameter_expansion_end(code, *cursor).unwrap_or(code.len()),
            _ => *cursor + 1,
        };
    }
    *cursor == at && (boundary.as_str() != "{" || standalone_brace(code, at))
}

fn standalone_brace(code: &[u8], at: usize) -> bool {
    code.get(at + 1).is_some_and(u8::is_ascii_whitespace)
        && code[..at]
            .last()
            .is_none_or(|byte| byte.is_ascii_whitespace() || matches!(byte, b';' | b'(' | b')'))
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
    unquoted_word_bytes(word, true)
        .find(|&(_, byte)| {
            byte.is_ascii_whitespace() || matches!(byte, b';' | b'&' | b'|' | b'<' | b'>')
        })
        .map_or(word.len(), |(index, _)| index)
}

pub(super) fn unquoted_word_bytes(
    word: &str,
    stop_at_unclosed_expansion: bool,
) -> impl Iterator<Item = (usize, u8)> + '_ {
    let mut cursor = WordCursor::new(word);
    let incomplete = stop_at_unclosed_expansion.then_some(word.len());
    std::iter::from_fn(move || {
        while let Some(token) = cursor.next() {
            if token.expands()
                && let Some(end) = skip_dollar_expansion(cursor.bytes, token.index, incomplete)
            {
                cursor.index = end;
                continue;
            }
            if token.unquoted {
                return Some((token.index, token.byte));
            }
        }
        None
    })
}

fn skip_dollar_expansion(bytes: &[u8], at: usize, incomplete: Option<usize>) -> Option<usize> {
    match bytes.get(at..at + 2) {
        Some(b"$(") => command_substitution_end(bytes, at),
        Some(b"${") => parameter_expansion_end(bytes, at),
        _ => return None,
    }
    .or(incomplete)
}

fn has_command_substitution(value: &str) -> bool {
    let mut cursor = WordCursor::new(value);
    // Unlike word splitting, this scan must see executable substitutions
    // nested in parameter defaults and arithmetic expressions.
    while let Some(token) = cursor.next() {
        if token.expands() && substitution_starts_here(cursor.bytes, token.index, token.byte) {
            return true;
        }
    }
    false
}

fn substitution_starts_here(bytes: &[u8], at: usize, byte: u8) -> bool {
    match byte {
        b'`' => backtick_end(bytes, at).is_some(),
        b'$' => {
            bytes.get(at + 1) == Some(&b'(')
                && bytes.get(at + 2) != Some(&b'(')
                && command_substitution_end(bytes, at).is_some()
        }
        _ => false,
    }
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
