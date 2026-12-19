use super::{Finding, finding};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::sync::LazyLock;

static BRACED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)(?:^|[;{}])\s*(?:else\s+)?(if)\b\s*(?:\(\s*(true|false)\s*\)|(true|false))\s*\{",
    )
    .unwrap()
});
static PYTHON: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^if\s+(True|False)\s*:\s*$").unwrap());

pub(super) fn check(path: &str, code: &str, findings: &mut Vec<Finding>) {
    let mut spans = Vec::new();
    if path.ends_with(".py") {
        python(code, &mut spans);
    } else {
        braced(code, &mut spans);
    }
    let Some(&(line, end)) = spans.first() else {
        return;
    };
    let message = if spans.len() == 1 {
        "literal condition makes this branch unreachable".to_owned()
    } else {
        format!(
            "literal conditions make {} branches unreachable",
            spans.len()
        )
    };
    let mut item = finding("unreachable-branch", path, line, end, message);
    item.related_files = spans
        .iter()
        .skip(1)
        .map(|(line, _)| format!("{path}:{line}"))
        .collect();
    findings.push(item);
}

fn braced(code: &str, spans: &mut Vec<(usize, usize)>) {
    let breaks = code.match_indices('\n').map(|(i, _)| i).collect::<Vec<_>>();
    let line_at = |offset| breaks.partition_point(|&i| i < offset) + 1;
    let mut until = 0;
    for capture in BRACED.captures_iter(code) {
        let Some(condition) = capture.get(1) else {
            continue;
        };
        if condition.start() < until {
            continue;
        }
        let Some(block) = capture.get(0) else {
            continue;
        };
        let Some((start, open, end)) = dead_block(
            code,
            condition.start(),
            block.end() - 1,
            capture
                .get(2)
                .or_else(|| capture.get(3))
                .is_some_and(|v| v.as_str() == "true"),
        ) else {
            continue;
        };
        until = end;
        if !code[open + 1..end].trim().is_empty() {
            spans.push((line_at(start), line_at(end)));
        }
    }
}

fn dead_block(code: &str, start: usize, open: usize, truth: bool) -> Option<(usize, usize, usize)> {
    let end = matching_delimiter(code, open, b'{', b'}')?;
    if !truth {
        return Some((start, open, end));
    }
    let tail = code[end + 1..].trim_start();
    let body = tail.strip_prefix("else")?.trim_start();
    if !body.starts_with('{') {
        return None;
    }
    let open = code.len() - body.len();
    Some((
        code.len() - tail.len(),
        open,
        matching_delimiter(code, open, b'{', b'}')?,
    ))
}

fn python(code: &str, spans: &mut Vec<(usize, usize)>) {
    let lines = code.lines().collect::<Vec<_>>();
    let mut until = 0;
    for (index, line) in lines.iter().enumerate() {
        if index < until {
            continue;
        }
        let Some(captures) = PYTHON.captures(line.trim()) else {
            continue;
        };
        let indent = line.len() - line.trim_start().len();
        let mut start = index;
        if &captures[1] == "True" {
            start = block_end(&lines, index, indent);
            if !lines.get(start).is_some_and(|line| {
                line.trim() == "else:" && line.len() - line.trim_start().len() == indent
            }) {
                continue;
            }
        }
        until = block_end(&lines, start, indent);
        let body = &lines[start + 1..until];
        if let Some(last) = executable_body(body) {
            spans.push((start + 1, start + 2 + last));
        }
    }
}

fn executable_body(body: &[&str]) -> Option<usize> {
    let mut importing = false;
    let mut executable = false;
    let mut last = 0;
    for (index, line) in body.iter().map(|line| line.trim()).enumerate() {
        if line.is_empty() {
            continue;
        }
        last = index;
        if importing || line.starts_with("from ") || line.starts_with("import ") {
            importing = (importing || line.contains('(')) && !line.contains(')');
        } else if !matches!(line, "pass" | "...") {
            executable = true;
        }
    }
    executable.then_some(last)
}

pub(super) fn block_end(lines: &[&str], start: usize, indent: usize) -> usize {
    lines
        .iter()
        .enumerate()
        .skip(start + 1)
        .find(|(_, line)| !line.trim().is_empty() && line.len() - line.trim_start().len() <= indent)
        .map_or(lines.len(), |(i, _)| i)
}
