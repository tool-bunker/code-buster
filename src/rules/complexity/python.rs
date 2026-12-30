use super::{FunctionMetrics, FunctionSource, cognitive_increment, scripts, update_indent_depth};
use crate::languages::python::executable_source;
use regex::Regex;
use std::sync::LazyLock;

static CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|elif|for|while|except)\b").unwrap());
static BOOLEAN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:and|or)\b").unwrap());
static MATCH: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^match\b.*:$").unwrap());
static CASE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^case\b").unwrap());

pub(super) fn measure(function: &FunctionSource, following: &[FunctionSource]) -> FunctionMetrics {
    let source = scripts::python_source(function, following);
    let code = executable_source(&source);
    let mut cyclomatic = 1;
    let mut cognitive = 0;
    let mut depth = 0;
    let mut scopes = Vec::new();
    let mut matches = Vec::new();
    for line in code.lines() {
        let trimmed = line.trim();
        let Some(indent) = update_indent_depth(line, trimmed, true, &mut scopes, &mut depth) else {
            continue;
        };
        let controls = CONTROL.find_iter(line).count();
        let (header, arm) = match_signals(&mut matches, indent, trimmed);
        cyclomatic += controls + BOOLEAN.find_iter(line).count() + usize::from(arm);
        let cognitive_controls = controls + usize::from(header);
        cognitive += cognitive_increment(cognitive_controls, depth, line, true);
        if cognitive_controls > 0 && trimmed.ends_with(':') {
            scopes.push(indent);
        }
    }
    FunctionMetrics {
        cyclomatic,
        cognitive,
        length: function.source.trim_end().lines().count(),
        declarative_map: false,
    }
}

// Only the first indentation level of a match suite contains pattern arms.
// Both "match" and "case" are legal variable names elsewhere.
fn match_signals(
    stack: &mut Vec<(usize, Option<usize>)>,
    indent: usize,
    code: &str,
) -> (bool, bool) {
    while stack.last().is_some_and(|(base, _)| indent <= *base) {
        stack.pop();
    }
    let arm = stack
        .last_mut()
        .is_some_and(|(_, level)| *level.get_or_insert(indent) == indent && CASE.is_match(code));
    let header = MATCH.is_match(code);
    if header {
        stack.push((indent, None));
    }
    (header, arm)
}
