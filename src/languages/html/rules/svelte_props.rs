use super::{
    MarkupTagScanner, SCRIPT_BINDING, attributes, contains_identifier, expression_end,
    mask_javascript_strings_and_comments, module_script, script_body, template_expressions,
};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

fn stable_template_binding(markup: &str, binding: &str) -> bool {
    MarkupTagScanner::svelte(markup)
        .filter(|tag| !tag.closing)
        .all(|tag| {
            attributes(tag.raw).all(|attribute| {
                !(attribute.name.starts_with("bind:")
                    && contains_identifier(attribute.value, binding))
                    && (!attribute.dynamic
                        || stable_binding(
                            &mask_javascript_strings_and_comments(attribute.value),
                            binding,
                            0..0,
                        ))
            })
        })
        && template_expressions(markup).all(|expression| {
            expression.is_ok_and(|expression| {
                stable_binding(
                    &mask_javascript_strings_and_comments(expression),
                    binding,
                    0..0,
                )
            })
        })
}

pub(super) fn public_default<'a>(
    source: &'a str,
    markup: &str,
    binding: &str,
) -> Option<Option<&'a str>> {
    if !stable_template_binding(markup, binding) {
        return None;
    }
    let script = instance_script(source, markup).ok()??;
    let active = mask_javascript_strings_and_comments(script);
    let mut declaration = None;
    let mut record = |value: Option<&'a str>, range: Range<usize>| {
        let default = literal_default(value)?;
        if declaration.is_some() {
            return None;
        }
        declaration = Some((default, range));
        Some(())
    };
    for capture in EXPORTED_PROP.captures_iter(script) {
        let keyword = capture.get(1)?;
        if &active[keyword.range()] == "export" && capture.get(2)?.as_str() == binding {
            record(
                capture.get(3).map(|value| value.as_str()),
                capture.get(0)?.range(),
            )?;
        }
    }
    record_destructured_props(script, &active, binding, record)?;
    let (default, declaration) = declaration?;
    stable_binding(&active, binding, declaration).then_some(default)
}

fn record_destructured_props<'a>(
    script: &'a str,
    active: &str,
    binding: &str,
    mut record: impl FnMut(Option<&'a str>, Range<usize>) -> Option<()>,
) -> Option<()> {
    for matched in PROPS_BINDING.find_iter(active) {
        let start = matched.end() - 1;
        let end = expression_end(script, start)?;
        let Some((annotation, initializer)) = active[end..].split_once('=') else {
            continue;
        };
        let annotation = annotation.trim();
        if !(annotation.is_empty() || annotation.starts_with(':'))
            || !initializer.trim_start().starts_with("$props()")
        {
            continue;
        }
        for field in script[start + 1..end - 1].split(',').map(str::trim) {
            let (name, value) = field
                .split_once('=')
                .map_or((field, None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            if name == binding {
                record(value, matched.start()..end)?;
            }
        }
    }
    Some(())
}

fn literal_default(value: Option<&str>) -> Option<Option<&str>> {
    match value {
        None => Some(None),
        Some(value) => string_literal(value.trim()).map(Some),
    }
}

pub(super) fn instance_script<'a>(source: &'a str, markup: &str) -> Result<Option<&'a str>, ()> {
    let mut scripts =
        MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "script");
    let Some(tag) = scripts.next() else {
        return Ok(None);
    };
    if module_script(&tag) || scripts.next().is_some() {
        return Err(());
    }
    script_body(source, &tag).map(Some).ok_or(())
}

fn stable_binding(active: &str, binding: &str, declaration: Range<usize>) -> bool {
    let Some(shadows) = binding_shadows(active, binding, &declaration) else {
        return false;
    };
    identifier_ranges(active, binding).all(|range| {
        if declaration.contains(&range.start)
            || shadows.iter().any(|scope| scope.contains(&range.start))
        {
            return true;
        }
        let before = active[..range.start].trim_end();
        if before.ends_with('.') && !before.ends_with("...") {
            return true;
        }
        let after = active[range.end..].trim_start();
        !(assigns(after)
            || [
                "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**=", "<<=", ">>=", ">>>=", "&&=",
                "||=", "??=", "++", "--",
            ]
            .iter()
            .any(|operator| after.starts_with(operator))
            || before.ends_with("++")
            || before.ends_with("--")
            || destructuring_writes(active, binding, range.start))
    })
}

fn binding_shadows(
    active: &str,
    binding: &str,
    declaration: &Range<usize>,
) -> Option<Vec<Range<usize>>> {
    let mut shadows: Vec<Range<usize>> = Vec::new();
    let mut braces = Vec::new();
    let mut cursor = 0;
    for capture in SCRIPT_BINDING.captures_iter(active) {
        let Some(names) = capture.get(1) else {
            continue;
        };
        let binds =
            if let Some(opening @ (b'[' | b'{')) = active.as_bytes().get(names.start()).copied() {
                let end = pattern_end(active, names.start(), opening)?;
                pattern_binds(&active[names.start()..=end], binding)
            } else {
                contains_identifier(names.as_str(), binding)
            };
        if !binds || declaration.contains(&capture.get(0).unwrap().start()) {
            continue;
        }
        // Declarations arrive in source order; keep the prefix's enclosing braces.
        for (offset, &byte) in active.as_bytes()[cursor..names.start()].iter().enumerate() {
            match byte {
                b'{' => braces.push(cursor + offset),
                b'}' => {
                    braces.pop();
                }
                _ => {}
            }
        }
        cursor = names.start();
        let start = *braces.last()?;
        if shadows.last().is_none_or(|scope| scope.start != start) {
            shadows.push(start..expression_end(active, start)?);
        }
    }
    Some(shadows)
}

fn destructuring_writes(active: &str, binding: &str, offset: usize) -> bool {
    let mut depth = 0usize;
    for (start, &byte) in active.as_bytes()[..offset].iter().enumerate().rev() {
        match byte {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            opening @ (b'[' | b'{') => {
                let Some(end) = pattern_end(active, start, opening) else {
                    return true;
                };
                let after = active[end + 1..].trim_start();
                if assigns(after) && pattern_binds(&active[start..=end], binding) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn assigns(after: &str) -> bool {
    after.starts_with("of ")
        || after.starts_with("in ")
        || after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
}

fn pattern_binds(pattern: &str, binding: &str) -> bool {
    if !contains_identifier(pattern, binding) {
        return false;
    }
    let mut pending = vec![pattern];
    while let Some(pattern) = pending.pop() {
        let pattern = pattern.trim();
        let pattern = pattern.strip_prefix("...").unwrap_or(pattern).trim_start();
        let pattern =
            top_level_separator(pattern, b'=').map_or(pattern, |end| pattern[..end].trim_end());
        if pattern == binding {
            return true;
        }
        let Some(opening @ (b'[' | b'{')) = pattern.as_bytes().first().copied() else {
            // Member targets write their object, not the public binding used as a key.
            continue;
        };
        if pattern_end(pattern, 0, opening) != Some(pattern.len() - 1) {
            continue;
        }
        let mut fields = &pattern[1..pattern.len() - 1];
        loop {
            let end = top_level_separator(fields, b',').unwrap_or(fields.len());
            let field = &fields[..end];
            let target = if opening == b'{' {
                top_level_separator(field, b':').map_or(field, |colon| &field[colon + 1..])
            } else {
                field
            };
            pending.push(target);
            if end == fields.len() {
                break;
            }
            fields = &fields[end + 1..];
        }
    }
    false
}

fn pattern_end(active: &str, start: usize, opening: u8) -> Option<usize> {
    let closing = if opening == b'[' { b']' } else { b'}' };
    matching_delimiter(active, start, opening, closing)
}

fn top_level_separator(source: &str, separator: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in source.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            byte if depth == 0 && byte == separator => return Some(offset),
            _ => {}
        }
    }
    None
}

pub(super) fn identifier_ranges<'a>(
    source: &'a str,
    name: &'a str,
) -> impl Iterator<Item = Range<usize>> + 'a {
    source.match_indices(name).filter_map(move |(start, _)| {
        let end = start + name.len();
        let identifier_byte =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$');
        (!source
            .as_bytes()
            .get(start.wrapping_sub(1))
            .is_some_and(|byte| identifier_byte(*byte))
            && !source
                .as_bytes()
                .get(end)
                .is_some_and(|byte| identifier_byte(*byte)))
        .then_some(start..end)
    })
}

pub(super) fn string_literal(value: &str) -> Option<&str> {
    let quote = *value.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"' | b'`')
        || value.len() < 2
        || value.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &value[1..value.len() - 1];
    (!value.contains(['\\', '{', '}', '&']) && !value.as_bytes().contains(&quote)).then_some(value)
}

static EXPORTED_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(export)\s+let\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\r\n]+)?(?:=\s*([^;\r\n]+))?\s*;"#,
    )
    .unwrap()
});
static PROPS_BINDING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blet\s*\{").unwrap());
