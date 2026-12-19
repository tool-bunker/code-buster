use super::{Checks, Finding, finding};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::sync::LazyLock;

pub(super) static BRACED_IF: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*if(?:\s*\(\s*|\s+)!?\s*([a-zA-Z_$][\w$]*)\s*\)?\s*\{").unwrap()
});
pub(super) static PYTHON_IF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^if\s+(?:not\s+)?([a-zA-Z_]\w*)\s*:$").unwrap());
static STATEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:await|return|throw|raise|const|let|var|assert|del)\b|[\w$]+(?:\.[\w$]+)*\s*(?:\(|=))").unwrap()
});

pub(super) fn check(
    path: &str,
    source: &str,
    code: &str,
    checks: &Checks,
    only: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    let python = path.ends_with(".py");
    let lines = code.lines().collect::<Vec<_>>();
    if checks.simplify {
        super::simplify::check(path, code, &lines, only, findings);
    }
    if checks.returns {
        let spans = after_return(&lines, path);
        report(
            path,
            "unreachable-statement",
            "statement follows an unconditional return",
            spans,
            findings,
        );
    }
    if checks.identical {
        let spans = if python {
            python_branches(source, &lines)
        } else {
            braced_branches(source, code)
        };
        report(
            path,
            "identical-branches",
            "both conditional branches have the same body",
            spans,
            findings,
        );
    }
}

pub(super) fn report(
    path: &str,
    id: &str,
    message: &str,
    spans: Vec<(usize, usize)>,
    findings: &mut Vec<Finding>,
) {
    let Some(&(line, end)) = spans.first() else {
        return;
    };
    let mut item = finding(id, path, line, end, message.to_owned());
    item.related_files = spans
        .iter()
        .skip(1)
        .map(|(line, _)| format!("{path}:{line}"))
        .collect();
    findings.push(item);
}

fn after_return(lines: &[&str], path: &str) -> Vec<(usize, usize)> {
    let ext = path.rsplit_once('.').map(|(_, ext)| ext);
    let optional_semi = matches!(ext, Some("py" | "go"));
    let unbraced = !matches!(ext, Some("rs" | "go" | "py"));
    let mut spans = Vec::new();
    let mut previous = "";
    let mut pending = false;
    for (index, line) in lines.iter().enumerate() {
        let text = line.trim();
        if text.is_empty() {
            continue;
        }
        let same_indent = indent(previous) == indent(line);
        if pending && same_indent && STATEMENT.is_match(text) {
            spans.push((index + 1, index + 1));
        }
        pending = is_return(text, optional_semi, ext == Some("go"))
            && (!unbraced || previous.trim_end().ends_with(['{', ';', '}']));
        previous = line;
    }
    spans
}

pub(super) fn indent(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_return(text: &str, optional_semi: bool, go: bool) -> bool {
    let Some(rest) = text.strip_prefix("return") else {
        return false;
    };
    if rest.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '$')) {
        return false;
    }
    if !optional_semi || text.ends_with(';') {
        return text.ends_with(';');
    }
    if go && !text.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | ')' | ']' | '}')) {
        return false;
    }
    !rest.ends_with('\\') && !rest.contains(';') && closed_expression(rest)
}

fn closed_expression(text: &str) -> bool {
    let mut depth = 0i32;
    for byte in text.bytes() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
    }
    depth == 0
}

fn python_branches(source: &str, lines: &[&str]) -> Vec<(usize, usize)> {
    let raw = source.lines().collect::<Vec<_>>();
    let mut spans = Vec::new();
    for (i, block) in lines.windows(4).enumerate() {
        if block[2].trim() != "else:" || !python_pair(block) {
            continue;
        }
        let Some(condition) = PYTHON_IF.captures(block[0].trim()) else {
            continue;
        };
        if matches!(&condition[1], "True" | "False" | "None") {
            continue;
        }
        let next = lines[i + 4..].iter().find(|line| !line.trim().is_empty());
        if next.is_some_and(|line| indent(line) > indent(block[0])) {
            continue;
        }
        if raw[i + 1] == raw[i + 3] {
            spans.push((i + 1, i + 4));
        }
    }
    spans
}

fn python_pair(block: &[&str]) -> bool {
    indent(block[0]) == indent(block[2])
        && indent(block[1]) > indent(block[0])
        && indent(block[1]) == indent(block[3])
        && STATEMENT.is_match(block[1].trim())
        && closed_expression(block[1])
        && !block[1].trim_end().ends_with('\\')
}

fn braced_branches(source: &str, code: &str) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let breaks = code.match_indices('\n').map(|(i, _)| i).collect::<Vec<_>>();
    let line_at = |pos| breaks.partition_point(|&i| i < pos) + 1;
    for captures in BRACED_IF.captures_iter(code) {
        if matches!(&captures[1], "true" | "false" | "null") {
            continue;
        }
        let Some(header) = captures.get(0) else {
            continue;
        };
        if let Some(end) = identical_end(source, code, header.end() - 1) {
            spans.push((line_at(header.start()), line_at(end)));
        }
    }
    spans
}

fn identical_end(source: &str, code: &str, open: usize) -> Option<usize> {
    let close = matching_delimiter(code, open, b'{', b'}')?;
    let tail = code[close + 1..]
        .trim_start()
        .strip_prefix("else")?
        .trim_start();
    if !tail.starts_with('{') || code[open + 1..close].trim().is_empty() {
        return None;
    }
    let other = code.len() - tail.len();
    let end = matching_delimiter(code, other, b'{', b'}')?;
    (source[open + 1..close].trim() == source[other + 1..end].trim()).then_some(end)
}
