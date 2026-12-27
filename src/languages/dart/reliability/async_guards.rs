use super::{LazyLock, Regex, Scope, matching_delimiter};
use crate::languages::dart::{contains, skip_whitespace};
use std::cell::OnceCell;

pub(super) struct AsyncGuards<'a> {
    source: &'a str,
    regions: OnceCell<Vec<IfRegion>>,
}

impl<'a> AsyncGuards<'a> {
    pub(super) fn new(source: &'a str) -> Self {
        Self {
            source,
            regions: OnceCell::new(),
        }
    }

    pub(super) fn unguarded_after_await(&self, scope: &Scope, offset: usize) -> bool {
        let regions = self.regions.get_or_init(|| parse_if_regions(self.source));
        has_reachable_await_before(self.source, scope, offset, regions)
            && !has_mounted_guard(self.source, scope, offset, regions)
    }
}

#[derive(Debug)]
struct IfRegion {
    start: usize,
    condition: String,
    then_range: (usize, usize),
    else_range: Option<(usize, usize)>,
    then_exits: bool,
    else_exits: bool,
    end: usize,
}

fn parse_if_regions(source: &str) -> Vec<IfRegion> {
    let mut regions = Vec::new();
    for matched in IF_START.find_iter(source) {
        let open = matched.end() - 1;
        let Some(close) = matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        let Some((then_start, then_end, then_exits)) = statement_range(source, close + 1) else {
            continue;
        };
        let after_then = skip_whitespace(source, then_end);
        let mut else_range = None;
        let mut else_exits = false;
        let mut end = then_end;
        if source[after_then..].starts_with("else")
            && let Some((start, finish, exits)) = statement_range(source, after_then + 4)
        {
            else_range = Some((start, finish));
            else_exits = exits;
            end = finish;
        }
        regions.push(IfRegion {
            start: matched.start(),
            condition: source[open + 1..close].trim().to_owned(),
            then_range: (then_start, then_end),
            else_range,
            then_exits,
            else_exits,
            end,
        });
    }
    regions
}

fn statement_range(source: &str, offset: usize) -> Option<(usize, usize, bool)> {
    let start = skip_whitespace(source, offset);
    if source.as_bytes().get(start) == Some(&b'{') {
        let close = matching_delimiter(source, start, b'{', b'}')?;
        let body = source[start + 1..close].trim_end();
        return Some((start, close + 1, EXITING_STATEMENT_END.is_match(body)));
    }
    let end = source[start..]
        .find(';')
        .map(|relative| start + relative + 1)?;
    Some((
        start,
        end,
        EXITING_STATEMENT_START.is_match(source[start..end].trim_start()),
    ))
}

fn has_reachable_await_before(
    source: &str,
    scope: &Scope,
    invocation: usize,
    if_regions: &[IfRegion],
) -> bool {
    if invocation <= scope.body_start {
        return false;
    }
    AWAIT
        .find_iter(&source[scope.body_start..invocation])
        .map(|matched| {
            (
                scope.body_start + matched.start(),
                scope.body_start + matched.end(),
            )
        })
        .any(|(await_offset, await_end)| {
            await_completes_before(source, await_end, invocation)
                && !if_regions.iter().any(|region| {
                    region.start >= scope.start
                        && region.end <= scope.end
                        && mutually_exclusive(region, await_offset, invocation)
                })
        })
}

fn await_completes_before(source: &str, await_end: usize, invocation: usize) -> bool {
    source[await_end..invocation]
        .bytes()
        .any(|byte| matches!(byte, b';' | b'}'))
}

fn mutually_exclusive(region: &IfRegion, await_offset: usize, invocation: usize) -> bool {
    let await_then = contains(region.then_range, await_offset);
    let await_else = region
        .else_range
        .is_some_and(|range| contains(range, await_offset));
    let target_then = contains(region.then_range, invocation);
    let target_else = region
        .else_range
        .is_some_and(|range| contains(range, invocation));
    (await_then && target_else)
        || (await_else && target_then)
        || (invocation >= region.end
            && (await_then && region.then_exits || await_else && region.else_exits))
}

fn has_mounted_guard(
    source: &str,
    scope: &Scope,
    invocation: usize,
    if_regions: &[IfRegion],
) -> bool {
    for region in if_regions
        .iter()
        .filter(|region| region.start >= scope.start && region.end <= scope.end)
    {
        if contains(region.then_range, invocation) && requires_mounted_true(&region.condition) {
            return true;
        }
        if region
            .else_range
            .is_some_and(|range| contains(range, invocation))
            && requires_mounted_false(&region.condition)
        {
            return true;
        }
    }
    let Some(last_await) = AWAIT
        .find_iter(&source[scope.body_start..invocation])
        .map(|matched| scope.body_start + matched.start())
        .max()
    else {
        return false;
    };
    if_regions.iter().any(|region| {
        region.start > last_await
            && region.end <= invocation
            && region.then_exits
            && requires_mounted_false(&region.condition)
    })
}

fn requires_mounted_true(condition: &str) -> bool {
    let condition = strip_outer_parentheses(condition.trim());
    if let Some(index) = top_level_operator(condition, "&&") {
        return requires_mounted_true(&condition[..index])
            || requires_mounted_true(&condition[index + 2..]);
    }
    if let Some(index) = top_level_operator(condition, "||") {
        return requires_mounted_true(&condition[..index])
            && requires_mounted_true(&condition[index + 2..]);
    }
    MOUNTED.is_match(condition.trim())
}

fn requires_mounted_false(condition: &str) -> bool {
    let condition = strip_outer_parentheses(condition.trim());
    if let Some(operand) = condition.strip_prefix('!') {
        return requires_mounted_true(operand);
    }
    if let Some(index) = top_level_operator(condition, "&&") {
        return requires_mounted_false(&condition[..index])
            && requires_mounted_false(&condition[index + 2..]);
    }
    if let Some(index) = top_level_operator(condition, "||") {
        return requires_mounted_false(&condition[..index])
            || requires_mounted_false(&condition[index + 2..]);
    }
    false
}

fn strip_outer_parentheses(mut source: &str) -> &str {
    while source.starts_with('(')
        && source.ends_with(')')
        && matching_delimiter(source, 0, b'(', b')') == Some(source.len() - 1)
    {
        source = source[1..source.len() - 1].trim();
    }
    source
}

fn top_level_operator(source: &str, operator: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    let operator = operator.as_bytes();
    let mut depth = 0usize;
    for index in 0..=bytes.len().saturating_sub(operator.len()) {
        match bytes[index] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            _ if depth == 0 && bytes[index..].starts_with(operator) => return Some(index),
            _ => {}
        }
    }
    None
}

static IF_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\s*\(").unwrap());
static AWAIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bawait\b").unwrap());
static MOUNTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:(?:this|context)\.)?mounted$").unwrap());
static EXITING_STATEMENT_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^return\b").unwrap());
static EXITING_STATEMENT_END: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\breturn\b[^;]*;\s*$").unwrap());
