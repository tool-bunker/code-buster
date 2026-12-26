use super::super::JAVASCRIPT_IDENTIFIERS;
use super::super::scopes::{Block, block_header};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static LOCAL_VARIABLE_BINDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\b").unwrap());

static CONCAT_FUNCTION_HEADER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:export|default|async|public|private|protected|static|override|abstract|get|set)\s+)*(?:function\s*\*?\s*)?([A-Za-z_$][\w$]*)\s*\([^{}]*\)\s*(?::[^{}]+)?$").unwrap()
});

static STRING_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\b(?:\s*=[^;\n]+)?|=\s*(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`))"#,
    )
    .unwrap()
});

static IN_PLACE_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\+=").unwrap());

enum StringConcatEvent<'a> {
    Open(usize),
    Close,
    Binding(&'a str, bool),
    Append(&'a str),
}

fn string_concat_events<'a>(source: &str, syntax: &'a str) -> Vec<(usize, StringConcatEvent<'a>)> {
    if !syntax.contains("+=") {
        return Vec::new();
    }
    let string_bindings = STRING_DECLARATION
        .captures_iter(source)
        .filter_map(|capture| capture.get(1))
        .filter(|name| &syntax[name.range()] == name.as_str())
        .map(|name| name.start())
        .collect::<BTreeSet<_>>();
    if string_bindings.is_empty() {
        return Vec::new();
    }
    let mut events = syntax
        .char_indices()
        .filter_map(|(offset, character)| match character {
            '{' => Some((offset, StringConcatEvent::Open(offset))),
            '}' => Some((offset, StringConcatEvent::Close)),
            _ => None,
        })
        .collect::<Vec<_>>();
    events.extend(
        LOCAL_VARIABLE_BINDING
            .captures_iter(syntax)
            .filter_map(|capture| {
                let name = capture.get(1)?;
                Some((
                    name.start(),
                    StringConcatEvent::Binding(
                        name.as_str(),
                        string_bindings.contains(&name.start()),
                    ),
                ))
            }),
    );
    events.extend(IN_PLACE_CONCAT.captures_iter(syntax).filter_map(|capture| {
        let name = capture.get(1)?;
        // A field with the same name as a local string is not that binding.
        if syntax[..name.start()].trim_end().ends_with(['.', '#']) {
            return None;
        }
        Some((name.start(), StringConcatEvent::Append(name.as_str())))
    }));
    events.sort_unstable_by_key(|(offset, _)| *offset);
    events
}

struct StringConcatScope<'a> {
    block: Block,
    bindings: BTreeMap<&'a str, bool>,
}

impl<'a> StringConcatScope<'a> {
    fn from_opening(syntax: &'a str, open: usize) -> Self {
        let line_start = syntax[..open].rfind('\n').map_or(0, |index| index + 1);
        let prefix = &syntax[line_start..open];
        let previous = syntax[..line_start].trim_end().rsplit('\n').next();
        let mut block = Block::from_prefix(block_header(prefix, previous));
        let header_start = syntax[..open]
            .rfind([';', '{', '}'])
            .map_or(0, |index| index + 1);
        let header = &syntax[header_start..open];
        block.function |= Block::from_prefix(header).function;
        block.function |= CONCAT_FUNCTION_HEADER
            .captures(header.trim())
            .is_some_and(|capture| {
                !matches!(
                    &capture[1],
                    "if" | "for" | "while" | "switch" | "catch" | "with"
                )
            });
        let mut bindings = BTreeMap::new();
        if block.function {
            for identifier in JAVASCRIPT_IDENTIFIERS.find_iter(header) {
                bindings.insert(identifier.as_str(), false);
            }
        }
        Self { block, bindings }
    }
}

fn appends_to_surviving_string(scopes: &[StringConcatScope<'_>], name: &str) -> bool {
    let mut loop_scope = None;
    for (index, scope) in scopes.iter().enumerate().rev() {
        if let Some(string) = scope.bindings.get(name) {
            return *string && loop_scope.is_some_and(|loop_index| index < loop_index);
        }
        if scope.block.function && loop_scope.is_none() {
            return false;
        }
        if scope.block.loop_block && loop_scope.is_none() {
            loop_scope = Some(index);
        }
    }
    false
}

pub(super) fn growing_lines(source: &str, syntax: &str) -> BTreeSet<usize> {
    let events = string_concat_events(source, syntax);
    let mut scopes = vec![StringConcatScope {
        block: Block::from_prefix(""),
        bindings: BTreeMap::new(),
    }];
    let mut lines = BTreeSet::new();
    let mut line = 0;
    let mut previous_offset = 0;
    for (offset, event) in events {
        line += syntax[previous_offset..offset]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        previous_offset = offset;
        match event {
            StringConcatEvent::Open(open) => {
                scopes.push(StringConcatScope::from_opening(syntax, open));
            }
            StringConcatEvent::Close => {
                if scopes.len() > 1 {
                    scopes.pop();
                }
            }
            StringConcatEvent::Binding(name, string) => {
                if let Some(scope) = scopes.last_mut() {
                    scope.bindings.insert(name, string);
                }
            }
            StringConcatEvent::Append(name) => {
                if appends_to_surviving_string(&scopes, name) {
                    lines.insert(line);
                }
            }
        }
    }
    lines
}
