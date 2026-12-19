use super::Finding;
use super::branches::block_end;
use super::flow::{BRACED_IF, PYTHON_IF, indent, report};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::sync::LazyLock;

const BOOLEAN: &str = "redundant-boolean-expression";
const GUARD: &str = "else-after-return";
const NESTED: &str = "collapsible-if";

static SCRIPT_BOOLEAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^return\s+!?[a-zA-Z_$][\w$]*\s*\?\s*(?:true\s*:\s*false|false\s*:\s*true)\s*;?$")
        .unwrap()
});
static PYTHON_BOOLEAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^return\s+(True|False)\s+if\s+(?:not\s+)?[a-zA-Z_]\w*\s+else\s+(True|False)$")
        .unwrap()
});
static WORK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:await\s+)?[a-zA-Z_$][\w$]*(?:\.[\w$]+)*\s*(?:\(|=[^=>])").unwrap()
});

pub(super) fn candidate(source: &str, only: Option<&str>) -> bool {
    match only {
        Some(BOOLEAN) => source.contains("return") || source.contains("else"),
        Some(GUARD) => source.contains("else") && source.contains("return"),
        Some(NESTED) => source.contains("if"),
        None => source.contains("if") || source.contains('?'),
        _ => false,
    }
}

#[derive(Default)]
struct Evidence {
    boolean: Vec<(usize, usize)>,
    guard: Vec<(usize, usize)>,
    nested: Vec<(usize, usize)>,
}

pub(super) fn check(
    path: &str,
    code: &str,
    lines: &[&str],
    only: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    let mut evidence = Evidence::default();
    let python = path.ends_with(".py");
    if python {
        python_blocks(lines, &mut evidence);
    } else {
        braced_blocks(code, path.ends_with(".rs"), &mut evidence);
    }
    if only.is_none_or(|id| id == BOOLEAN) {
        for (i, line) in lines.iter().enumerate() {
            if conditional_return(line.trim(), python) {
                evidence.boolean.push((i + 1, i + 1));
            }
        }
        evidence.boolean.sort_unstable();
    }
    for (id, message, spans) in [
        (
            BOOLEAN,
            "conditional returns opposite boolean literals",
            evidence.boolean,
        ),
        (
            GUARD,
            "else follows an unconditional return",
            evidence.guard,
        ),
        (
            NESTED,
            "outer guard contains only another guard",
            evidence.nested,
        ),
    ] {
        if only.is_none_or(|rule| rule == id) {
            report(path, id, message, spans, findings);
        }
    }
}

fn conditional_return(text: &str, python: bool) -> bool {
    if !text.starts_with("return") {
        return false;
    }
    if python {
        PYTHON_BOOLEAN.captures(text).is_some_and(|c| c[1] != c[2])
    } else {
        SCRIPT_BOOLEAN.is_match(text)
    }
}

fn classify(
    first: &str,
    second: &str,
    span: (usize, usize),
    python: bool,
    evidence: &mut Evidence,
) {
    let first = first.trim().trim_end_matches(';').trim_end();
    let second = second.trim().trim_end_matches(';').trim_end();
    let (yes, no) = if python {
        ("return True", "return False")
    } else {
        ("return true", "return false")
    };
    if (first == yes && second == no) || (first == no && second == yes) {
        evidence.boolean.push(span);
    } else if single_return(first) && plain_work(second, python) {
        evidence.guard.push(span);
    }
}

fn plain_work(text: &str, python: bool) -> bool {
    static KEYWORD: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^(?:return|if|for|while|throw|raise|switch|with|yield|assert)\b").unwrap()
    });
    static SCOPED: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:const|let|class|function)\b").unwrap());
    WORK.is_match(text) && !KEYWORD.is_match(text) && (python || !SCOPED.is_match(text))
}

fn single_return(text: &str) -> bool {
    text == "return" || (text.starts_with("return ") && !text.contains([';', '\n', '{', '}']))
}

fn braced_blocks(code: &str, rust: bool, evidence: &mut Evidence) {
    let breaks = code.match_indices('\n').map(|(i, _)| i).collect::<Vec<_>>();
    let line_at = |pos| breaks.partition_point(|&i| i < pos) + 1;
    for captures in BRACED_IF.captures_iter(code) {
        if matches!(&captures[1], "true" | "false" | "null") {
            continue;
        }
        let Some(header) = captures.get(0) else {
            continue;
        };
        let Some(close) = matching_delimiter(code, header.end() - 1, b'{', b'}') else {
            continue;
        };
        let body = code[header.end()..close].trim();
        let tail = code[close + 1..].trim_start();
        let start = line_at(header.start());
        if let Some(other) = tail.strip_prefix("else") {
            let other = other.trim_start();
            if let Some(end) = block_close(other) {
                let span = (start, line_at(code.len() - other.len() + end));
                classify_braced(body, other[1..end].trim(), span, rust, evidence);
            }
        } else if sole_guard(body) {
            evidence.nested.push((start, line_at(close)));
        }
    }
}

fn classify_braced(
    first: &str,
    second: &str,
    span: (usize, usize),
    rust: bool,
    evidence: &mut Evidence,
) {
    if rust && matches!((first, second), ("true", "false") | ("false", "true")) {
        evidence.boolean.push(span);
    } else {
        classify(first, second, span, false, evidence);
    }
}

fn block_close(body: &str) -> Option<usize> {
    body.strip_prefix('{')?;
    matching_delimiter(body, 0, b'{', b'}')
}

fn sole_guard(body: &str) -> bool {
    if !body.starts_with("if") {
        return false;
    }
    let Some(captures) = BRACED_IF.captures(body) else {
        return false;
    };
    let Some(header) = captures.get(0) else {
        return false;
    };
    if header.start() != 0 || matches!(&captures[1], "true" | "false" | "null") {
        return false;
    }
    let open = header.end() - 1;
    matching_delimiter(body, open, b'{', b'}')
        .is_some_and(|end| end + 1 == body.len() && !body[open + 1..end].trim().is_empty())
}

fn python_guard(line: &str) -> bool {
    line.trim_start().starts_with("if")
        && PYTHON_IF
            .captures(line.trim())
            .is_some_and(|c| !matches!(&c[1], "True" | "False" | "None"))
}

fn python_blocks(lines: &[&str], evidence: &mut Evidence) {
    for (i, line) in lines.iter().enumerate() {
        if !python_guard(line) {
            continue;
        }
        let depth = indent(line);
        let end = block_end(lines, i, depth);
        let next = lines
            .get(end)
            .filter(|s| indent(s) == depth)
            .map(|s| s.trim())
            .unwrap_or_default();
        if next == "else:" {
            let stop = block_end(lines, end, depth);
            let first = lines[i + 1..end].join("\n");
            let second = lines[end + 1..stop].join("\n");
            classify(
                &first,
                &second,
                (i + 1, last_line(lines, stop)),
                true,
                evidence,
            );
        } else if !next.starts_with("elif") && python_nested(lines, i, end) {
            evidence.nested.push((i + 1, last_line(lines, end)));
        }
    }
}

fn python_nested(lines: &[&str], start: usize, end: usize) -> bool {
    let Some(inner) = (start + 1..end).find(|&i| !lines[i].trim().is_empty()) else {
        return false;
    };
    python_guard(lines[inner])
        && block_end(lines, inner, indent(lines[inner])) == end
        && lines[inner + 1..end]
            .iter()
            .any(|s| !matches!(s.trim(), "" | "pass" | "..."))
}

fn last_line(lines: &[&str], end: usize) -> usize {
    lines[..end]
        .iter()
        .rposition(|line| !line.trim().is_empty())
        .map_or(end, |index| index + 1)
}
