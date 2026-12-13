pub(super) fn parse_static_string(source: &str, start: usize, end: usize) -> Option<String> {
    let mut literal = source.get(start..end)?.trim();
    if let Some(without_reference) = literal.strip_prefix('&') {
        literal = without_reference.trim_start();
    }
    if let Some(without_comma) = literal.strip_suffix(',') {
        literal = without_comma.trim_end();
    }

    if let Some(raw) = decode_raw_string(literal) {
        return Some(raw);
    }
    decode_cooked_string(literal)
}

fn decode_raw_string(literal: &str) -> Option<String> {
    let bytes = literal.as_bytes();
    if bytes.first() != Some(&b'r') {
        return None;
    }
    let mut quote = 1usize;
    while bytes.get(quote) == Some(&b'#') {
        quote += 1;
    }
    if bytes.get(quote) != Some(&b'"') {
        return None;
    }
    let hashes = quote - 1;
    let suffix_len = 1 + hashes;
    if bytes.len() < quote + 1 + suffix_len
        || bytes.get(bytes.len() - suffix_len) != Some(&b'"')
        || !bytes[bytes.len() - hashes..]
            .iter()
            .all(|byte| *byte == b'#')
    {
        return None;
    }
    literal
        .get(quote + 1..bytes.len() - suffix_len)
        .map(ToOwned::to_owned)
}

fn decode_cooked_string(literal: &str) -> Option<String> {
    if !literal.starts_with('"') || !literal.ends_with('"') || literal.len() < 2 {
        return None;
    }
    let body = literal.get(1..literal.len() - 1)?;
    let mut chars = body.chars().peekable();
    let mut decoded = String::with_capacity(body.len());
    while let Some(character) = chars.next() {
        if character != '\\' {
            decoded.push(character);
        } else if let Some(escaped) = decode_cooked_escape(&mut chars)? {
            decoded.push(escaped);
        }
    }
    Some(decoded)
}

fn decode_cooked_escape(
    chars: &mut std::iter::Peekable<std::str::Chars<'_>>,
) -> Option<Option<char>> {
    match chars.next()? {
        'x' => Some(Some(decode_ascii_escape(chars)?)),
        'u' => Some(Some(decode_unicode_escape(chars)?)),
        '\n' => {
            skip_continuation_whitespace(chars);
            Some(None)
        }
        '\r' => {
            if chars.peek() == Some(&'\n') {
                chars.next();
            }
            skip_continuation_whitespace(chars);
            Some(None)
        }
        escaped => decode_simple_escape(escaped).map(Some),
    }
}

fn decode_simple_escape(escaped: char) -> Option<char> {
    match escaped {
        '\\' => Some('\\'),
        '"' => Some('"'),
        '\'' => Some('\''),
        'n' => Some('\n'),
        'r' => Some('\r'),
        't' => Some('\t'),
        '0' => Some('\0'),
        _ => None,
    }
}

fn decode_ascii_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    let high = chars.next()?.to_digit(16)?;
    let low = chars.next()?.to_digit(16)?;
    let value = high * 16 + low;
    (value <= 0x7f).then(|| char::from_u32(value)).flatten()
}

fn decode_unicode_escape(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) -> Option<char> {
    if chars.next()? != '{' {
        return None;
    }
    let mut value = 0u32;
    let mut digits = 0usize;
    loop {
        let next = chars.next()?;
        if next == '}' {
            break;
        }
        if next == '_' {
            continue;
        }
        value = value.checked_mul(16)?.checked_add(next.to_digit(16)?)?;
        digits += 1;
        if digits > 6 {
            return None;
        }
    }
    (digits != 0).then(|| char::from_u32(value)).flatten()
}

fn skip_continuation_whitespace(chars: &mut std::iter::Peekable<std::str::Chars<'_>>) {
    while chars
        .peek()
        .is_some_and(|character| character.is_whitespace())
    {
        chars.next();
    }
}
