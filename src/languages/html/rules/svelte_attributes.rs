use super::expression_end;

#[derive(Clone, Copy)]
pub(super) struct SvelteAttribute<'a> {
    pub(super) name: &'a str,
    pub(super) value: &'a str,
    pub(super) dynamic: bool,
}

pub(super) fn attributes(tag: &str) -> impl Iterator<Item = SvelteAttribute<'_>> {
    let name_end = tag
        .bytes()
        .position(attribute_separator)
        .unwrap_or(tag.len());
    let mut remaining = &tag[name_end..];
    std::iter::from_fn(move || {
        let rest = remaining.trim_ascii_start();
        match rest.as_bytes().first()? {
            b'/' | b'>' => None,
            b'{' => {
                let (value, tail) = braced_attribute(rest)?;
                remaining = tail;
                let name = if value.starts_with("...") {
                    "..."
                } else {
                    value
                };
                Some(SvelteAttribute {
                    name,
                    value,
                    dynamic: true,
                })
            }
            _ => {
                let end = rest
                    .bytes()
                    .position(|byte| byte == b'=' || attribute_separator(byte))
                    .unwrap_or(rest.len());
                let (name, tail) = rest.split_at(end);
                let tail = tail.trim_ascii_start();
                let (value, dynamic, tail) = match tail.strip_prefix('=') {
                    Some(value) => attribute_value(value.trim_ascii_start())?,
                    None => ("", false, tail),
                };
                remaining = tail;
                Some(SvelteAttribute {
                    name,
                    value,
                    dynamic,
                })
            }
        }
    })
}

fn attribute_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'/' | b'>')
}

fn braced_attribute(source: &str) -> Option<(&str, &str)> {
    let end = expression_end(source, 0)?;
    Some((source[1..end - 1].trim(), &source[end..]))
}

fn attribute_value(source: &str) -> Option<(&str, bool, &str)> {
    match source.as_bytes().first() {
        Some(b'{') => {
            let (value, tail) = braced_attribute(source)?;
            Some((value, true, tail))
        }
        Some(&quote @ (b'\'' | b'"')) => {
            let body = &source[1..];
            let (value, tail) = body.split_once(char::from(quote)).unwrap_or((body, ""));
            if value.starts_with('{')
                && let Some((expression, "")) = braced_attribute(value)
            {
                return Some((expression, true, tail));
            }
            Some((value, false, tail))
        }
        _ => {
            let end = source
                .bytes()
                .position(attribute_separator)
                .unwrap_or(source.len());
            Some((&source[..end], false, &source[end..]))
        }
    }
}

pub(in super::super) fn input_has_title(tag: &str, svelte: bool) -> bool {
    let mut titles = attributes(tag).filter(|attribute| {
        if svelte {
            attribute.name == "title"
        } else {
            attribute.name.eq_ignore_ascii_case("title")
        }
    });
    let Some(title) = titles.next() else {
        return false;
    };
    if titles.next().is_some() {
        return false;
    }
    title_supplies_name(title, svelte)
}

pub(super) fn title_supplies_name(title: SvelteAttribute<'_>, svelte: bool) -> bool {
    match (svelte, title.dynamic) {
        (true, true) => literal_title_has_text(title.value),
        (true, false) => interpolated_title_has_text(title.value).unwrap_or(false),
        (false, true) => false,
        (false, false) => {
            !title.value.contains(['{', '}'])
                && !title.value.contains("<%")
                && title_has_text(title.value, true)
        }
    }
}

fn interpolated_title_has_text(mut rest: &str) -> Option<bool> {
    let mut named = false;
    while let Some(start) = rest.find('{') {
        let end = expression_end(rest, start)?;
        let expression = rest[start + 1..end - 1].trim();
        if expression.starts_with(['#', ':', '/', '@']) {
            return None;
        }
        named = named || title_has_text(&rest[..start], true) || literal_title_has_text(expression);
        rest = &rest[end..];
    }
    Some(named || title_has_text(rest, true))
}

fn literal_title_has_text(expression: &str) -> bool {
    literal_title_expression(expression).is_some_and(|value| title_has_text(value, false))
}

pub(super) fn literal_title_expression(expression: &str) -> Option<&str> {
    let quote = *expression.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"' | b'`')
        || expression.len() < 2
        || expression.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &expression[1..expression.len() - 1];
    (!(value.contains('\\')
        || value.as_bytes().contains(&quote)
        || quote == b'`' && value.contains("${")))
    .then_some(value)
}

fn title_has_text(mut value: &str, references: bool) -> bool {
    while let Some(character) = value.chars().next() {
        if character.is_whitespace() {
            value = &value[character.len_utf8()..];
        } else if references && character == '&' {
            let Some(length) = blank_reference_len(value) else {
                return true;
            };
            value = &value[length..];
        } else {
            return true;
        }
    }
    false
}

fn blank_reference_len(source: &str) -> Option<usize> {
    if let Some(tail) = source.strip_prefix("&nbsp") {
        if tail.starts_with(';') {
            return Some(6);
        }
        if !tail
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'=')
        {
            return Some(5);
        }
    }
    if let Some(number) = source.strip_prefix("&#") {
        let (digits, radix, prefix) = match number.as_bytes().first() {
            Some(b'x' | b'X') => (&number[1..], 16, 3),
            _ => (number, 10, 2),
        };
        let length = digits
            .bytes()
            .take_while(|byte| {
                if radix == 16 {
                    byte.is_ascii_hexdigit()
                } else {
                    byte.is_ascii_digit()
                }
            })
            .count();
        let codepoint = u32::from_str_radix(&digits[..length], radix).ok()?;
        // HTML maps 0x85 to an ellipsis, not Unicode whitespace.
        if codepoint == 0x85 || !char::from_u32(codepoint)?.is_whitespace() {
            return None;
        }
        let end = prefix + length;
        return Some(end + usize::from(source.as_bytes().get(end) == Some(&b';')));
    }
    let (name, _) = source.strip_prefix('&')?.split_once(';')?;
    matches!(
        name,
        "MediumSpace"
            | "NewLine"
            | "NonBreakingSpace"
            | "Tab"
            | "ThickSpace"
            | "ThinSpace"
            | "VeryThinSpace"
            | "emsp13"
            | "emsp14"
            | "emsp"
            | "ensp"
            | "hairsp"
            | "numsp"
            | "puncsp"
            | "thinsp"
    )
    .then_some(name.len() + 2)
}

pub(super) fn overrides(tag: &str, names: &[&str]) -> bool {
    attributes(tag).any(|attr| attr.name == "..." || names.contains(&attr.name))
}
