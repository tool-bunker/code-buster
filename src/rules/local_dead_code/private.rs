use super::{Finding, FunctionSource, finding, source_language};
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

static MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(?:export\b|import[ \t]+[\w*{])").unwrap());
static DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?:async\s+)?function\s+|const\s+)([a-zA-Z_$][\w$]*)\b").unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());

pub(super) fn supported(path: &str) -> bool {
    path.ends_with(".c") || matches!(source_language(path), Some("javascript" | "typescript"))
}

pub(super) fn check(
    path: &str,
    source: &str,
    code: &str,
    declarations: &[&FunctionSource],
    findings: &mut Vec<Finding>,
) {
    let c = path.ends_with(".c");
    if !c && !is_module(path, code) {
        return;
    }
    let lines = code.lines().collect::<Vec<_>>();
    let candidates = declarations
        .iter()
        .copied()
        .filter(|function| local_declaration(function, &lines, c))
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return;
    }
    let mut counts = HashMap::new();
    for candidate in &candidates {
        counts.insert(candidate.name.as_str(), 0usize);
    }
    // JSX text can confuse the string mask and hide a later tag or expression.
    let references = if crate::trivial_wrappers::may_contain_jsx(path, source) {
        source
    } else {
        code
    };
    for token in IDENTIFIER.find_iter(references) {
        if let Some(count) = counts.get_mut(token.as_str()) {
            *count += 1;
        }
    }
    for candidate in candidates {
        if counts[candidate.name.as_str()] == 1 {
            findings.push(finding(
                "unused-private-function",
                path,
                candidate.line,
                candidate.end_line,
                format!(
                    "file-local function `{}` has no visible references",
                    candidate.name
                ),
            ));
        }
    }
}

fn is_module(path: &str, code: &str) -> bool {
    static EVAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\beval\s*\(").unwrap());
    (path.ends_with(".mjs") || path.ends_with(".mts") || MODULE.is_match(code))
        && !EVAL.is_match(code)
}

fn local_declaration(function: &FunctionSource, lines: &[&str], c: bool) -> bool {
    let Some(line) = lines.get(function.line - 1) else {
        return false;
    };
    let previous = lines[..function.line - 1]
        .iter()
        .rev()
        .map(|line| line.trim())
        .find(|line| !line.is_empty())
        .unwrap_or_default();
    if c {
        return line.starts_with("static ")
            && !function.source.contains("__attribute__")
            && !previous.contains("__attribute__");
    }
    DECLARATION
        .captures(line)
        .and_then(|capture| capture.get(1))
        .is_some_and(|name| name.as_str() == function.name)
        && !["export", "default", "="]
            .iter()
            .any(|suffix| previous.ends_with(suffix))
}
