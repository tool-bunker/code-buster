use super::{Call, Receiver};

pub(super) fn preceding_sibling_blocks(
    masked: &str,
    block_open: usize,
    before: usize,
) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut cursor = block_open + 1;
    std::iter::from_fn(move || {
        let open = cursor + masked[cursor..before].find('{')?;
        let close = matching_close(masked.as_bytes(), open, b'{', b'}')?;
        if close >= before {
            return None;
        }
        cursor = close + 1;
        Some((open, close))
    })
}

pub(super) fn unwrap_chain_dot(masked: &str, call_offset: usize) -> Option<usize> {
    if masked.as_bytes().get(call_offset) == Some(&b'.') {
        Some(call_offset)
    } else {
        masked[..call_offset].rfind('.')
    }
}

pub(super) fn call_before(masked: &str, end: usize) -> Option<Call<'_>> {
    let bytes = masked.as_bytes();
    let close = previous_nonspace(bytes, end)?;
    if bytes[close] != b')' {
        return None;
    }
    let open = matching_open(bytes, close, b'(', b')')?;
    let method_end = previous_nonspace(bytes, open)? + 1;
    let method_start = identifier_start(bytes, method_end);
    if method_start == method_end {
        return None;
    }
    let dot = previous_nonspace(bytes, method_start)?;
    if bytes[dot] != b'.' {
        return None;
    }
    Some(Call {
        method: &masked[method_start..method_end],
        dot,
        open,
        close,
    })
}

pub(super) fn simple_receiver<'a>(masked: &'a str, dot: usize) -> Option<Receiver<'a>> {
    let bytes = masked.as_bytes();
    let mut end = previous_nonspace(bytes, dot)? + 1;
    let original_end = end;
    loop {
        let start = identifier_start(bytes, end);
        if start == end || !is_ident_start(bytes[start]) {
            return None;
        }
        let Some(separator) = previous_nonspace(bytes, start) else {
            return Some(Receiver {
                start,
                value: &masked[start..original_end],
            });
        };
        if bytes[separator] != b'.' {
            return Some(Receiver {
                start,
                value: &masked[start..original_end],
            });
        }
        end = separator;
    }
}

pub(super) fn enclosing_block(masked: &str, offset: usize) -> Option<usize> {
    let mut stack = Vec::new();
    for (index, byte) in masked.as_bytes()[..offset].iter().enumerate() {
        match byte {
            b'{' => stack.push(index),
            b'}' => {
                stack.pop()?;
            }
            _ => {}
        }
    }
    stack.pop()
}

pub(super) fn if_condition(masked: &str, block_open: usize) -> Option<(usize, usize)> {
    let prefix = &masked[..block_open];
    let boundary = prefix.rfind([';', '{', '}']).map_or(0, |index| index + 1);
    let (mut start, _) = trim_range(masked, boundary, block_open);
    if masked[start..block_open].starts_with("else")
        && masked
            .as_bytes()
            .get(start + 4)
            .is_some_and(u8::is_ascii_whitespace)
    {
        start = trim_range(masked, start + 4, block_open).0;
    }
    if !masked[start..block_open].starts_with("if")
        || masked
            .as_bytes()
            .get(start + 2)
            .is_some_and(is_ident_continue)
    {
        return None;
    }
    Some(trim_range(masked, start + 2, block_open))
}

pub(super) fn while_condition(masked: &str, block_open: usize) -> Option<(usize, usize)> {
    let boundary = masked[..block_open]
        .rfind([';', '{', '}'])
        .map_or(0, |index| index + 1);
    let (start, _) = trim_range(masked, boundary, block_open);
    let condition = masked[start..block_open].strip_prefix("while")?;
    if condition.as_bytes().first().is_some_and(is_ident_continue) {
        return None;
    }
    Some(trim_range(masked, start + 5, block_open))
}

pub(super) fn guard_call(
    source: &str,
    masked: &str,
    mut condition: (usize, usize),
    negated: bool,
    receiver: &str,
    method: &str,
) -> Option<String> {
    condition = strip_parentheses(masked, condition);
    let mut start = condition.0;
    let has_bang = masked.as_bytes().get(start) == Some(&b'!');
    if has_bang {
        start += 1;
        condition = trim_range(masked, start, condition.1);
        condition = strip_parentheses(masked, condition);
    }
    if has_bang != negated {
        return None;
    }
    let call = call_before(masked, condition.1)?;
    if call.close + 1 != condition.1 || call.method != method {
        return None;
    }
    let guard_receiver = simple_receiver(masked, call.dot)?;
    if guard_receiver.start != condition.0 || guard_receiver.text() != receiver {
        return None;
    }
    if matches!(
        method,
        "is_empty" | "is_some" | "is_none" | "is_ok" | "is_err"
    ) {
        return call.argument(masked).trim().is_empty().then(String::new);
    }
    literal_argument(source, masked, &call)
}

pub(super) fn literal_argument(source: &str, masked: &str, call: &Call<'_>) -> Option<String> {
    let (start, end) = trim_range(source, call.open + 1, call.close);
    let argument = &source[start..end];
    if argument.is_empty() || top_level_comma(masked, start, end) {
        return None;
    }
    decode_literal(argument)
}

pub(super) fn decode_literal(literal: &str) -> Option<String> {
    if literal.starts_with('r') {
        let quote = literal.find('"')?;
        let hashes = &literal[1..quote];
        if !hashes.bytes().all(|byte| byte == b'#') {
            return None;
        }
        let suffix = format!("\"{hashes}");
        let content = literal.strip_suffix(&suffix)?.get(quote + 1..)?;
        return (!content.contains(&suffix)).then(|| content.to_owned());
    }
    let quote = literal.as_bytes().first().copied()?;
    if literal.len() < 2
        || !matches!(quote, b'\'' | b'"')
        || literal.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let mut result = String::new();
    let mut chars = literal[1..literal.len() - 1].chars();
    while let Some(character) = chars.next() {
        if character == char::from(quote) {
            return None;
        }
        if character != '\\' {
            result.push(character);
            continue;
        }
        result.push(decode_literal_escape(chars.next()?)?);
    }
    Some(result)
}

fn decode_literal_escape(character: char) -> Option<char> {
    Some(match character {
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        '\\' => '\\',
        '\'' => '\'',
        '"' => '"',
        '0' => '\0',
        _ => return None,
    })
}

pub(super) fn contains_receiver(haystack: &str, receiver: &str) -> bool {
    haystack.match_indices(receiver).any(|(index, _)| {
        let before = index
            .checked_sub(1)
            .and_then(|at| haystack.as_bytes().get(at));
        let after = haystack.as_bytes().get(index + receiver.len());
        before.is_none_or(|byte| !is_ident_continue(byte))
            && after.is_none_or(|byte| !is_ident_continue(byte))
    })
}

pub(super) fn strip_parentheses(masked: &str, mut range: (usize, usize)) -> (usize, usize) {
    loop {
        if masked.as_bytes().get(range.0) != Some(&b'(')
            || masked.as_bytes().get(range.1.saturating_sub(1)) != Some(&b')')
            || matching_close(masked.as_bytes(), range.0, b'(', b')') != Some(range.1 - 1)
        {
            return range;
        }
        range = trim_range(masked, range.0 + 1, range.1 - 1);
    }
}

pub(super) fn trim_range(text: &str, mut start: usize, mut end: usize) -> (usize, usize) {
    while start < end && text.as_bytes()[start].is_ascii_whitespace() {
        start += 1;
    }
    while start < end && text.as_bytes()[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    (start, end)
}

pub(super) fn top_level_comma(masked: &str, start: usize, end: usize) -> bool {
    let mut depth = 0usize;
    for byte in &masked.as_bytes()[start..end] {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            b',' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

pub(super) fn matching_open(bytes: &[u8], close: usize, opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0usize;
    for index in (0..=close).rev() {
        if bytes[index] == closing {
            depth += 1;
        } else if bytes[index] == opening {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

pub(super) fn matching_close(bytes: &[u8], open: usize, opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (index, byte) in bytes.iter().enumerate().skip(open) {
        if *byte == opening {
            depth += 1;
        } else if *byte == closing {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

pub(super) fn previous_nonspace(bytes: &[u8], before: usize) -> Option<usize> {
    (0..before)
        .rev()
        .find(|index| !bytes[*index].is_ascii_whitespace())
}

pub(super) fn identifier_start(bytes: &[u8], mut end: usize) -> usize {
    while end > 0 && is_ident_continue(&bytes[end - 1]) {
        end -= 1;
    }
    end
}

pub(super) fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic()
}

pub(super) fn is_ident_continue(byte: &u8) -> bool {
    *byte == b'_' || byte.is_ascii_alphanumeric()
}
