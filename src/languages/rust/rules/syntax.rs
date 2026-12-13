use super::lexical::rust_literal_end;

pub(super) fn escaped_format_arguments(
    source: &str,
    masked: &str,
    argument: usize,
    call_offset: usize,
) -> bool {
    if !source[argument..call_offset].starts_with("format!") {
        return false;
    }
    let Some(open) = masked[argument..call_offset]
        .find('(')
        .map(|offset| argument + offset)
    else {
        return false;
    };
    let Some(close) = matching_delimiter(masked, open, b'(', b')') else {
        return false;
    };
    let arguments = top_level_ranges(masked, open + 1, close);
    let Some((format_start, format_end)) = arguments.first().copied() else {
        return false;
    };
    let format_start = format_start
        + source[format_start..format_end]
            .len()
            .saturating_sub(source[format_start..format_end].trim_start().len());
    if rust_literal_end(source.as_bytes(), format_start).is_none() || arguments.len() < 2 {
        return false;
    }
    arguments[1..].iter().all(|(start, end)| {
        let argument = source[*start..*end].trim();
        let value = argument
            .split_once('=')
            .map_or(argument, |(_, value)| value.trim());
        value.starts_with("regex::escape(")
    })
}

pub(super) fn top_level_ranges(source: &str, start: usize, end: usize) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut ranges = Vec::new();
    let mut range_start = start;
    let mut delimiters = Vec::new();
    for (offset, byte) in bytes[start..end].iter().enumerate() {
        match byte {
            b'(' => delimiters.push(b')'),
            b'[' => delimiters.push(b']'),
            b'{' => delimiters.push(b'}'),
            byte if delimiters.last() == Some(byte) => {
                delimiters.pop();
            }
            b',' if delimiters.is_empty() => {
                let comma = start + offset;
                ranges.push((range_start, comma));
                range_start = comma + 1;
            }
            _ => {}
        }
    }
    ranges.push((range_start, end));
    ranges
}

pub(super) fn matching_delimiter(
    source: &str,
    open: usize,
    opening: u8,
    closing: u8,
) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(open) != Some(&opening) {
        return None;
    }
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

pub(super) fn skip_ascii_whitespace(source: &str, mut cursor: usize) -> usize {
    while source
        .as_bytes()
        .get(cursor)
        .is_some_and(u8::is_ascii_whitespace)
    {
        cursor += 1;
    }
    cursor
}

pub(super) fn token_at(source: &str, start: usize, token: &str) -> bool {
    source[start..].starts_with(token)
        && source
            .as_bytes()
            .get(start + token.len())
            .is_none_or(|byte| !byte.is_ascii_alphanumeric() && *byte != b'_')
}

pub(super) fn matching_angle_bracket(source: &str, open: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    if bytes.get(open) != Some(&b'<') {
        return None;
    }
    let mut depth = 0usize;
    for index in open..bytes.len() {
        match bytes[index] {
            b'<' => depth += 1,
            b'>' if index == 0 || bytes[index - 1] != b'-' => {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn enclosing_block_end(masked: &str, scope_open: usize, offset: usize) -> Option<usize> {
    let mut depth = 0usize;
    for index in (scope_open..offset).rev() {
        match masked.as_bytes()[index] {
            b'}' => depth += 1,
            b'{' if depth == 0 => return matching_delimiter(masked, index, b'{', b'}'),
            b'{' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    None
}

pub(super) fn brace_delta(line: &str) -> isize {
    line.bytes().filter(|byte| *byte == b'{').count() as isize
        - line.bytes().filter(|byte| *byte == b'}').count() as isize
}
