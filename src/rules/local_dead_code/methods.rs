use super::{Finding, FunctionSource, finding};
use crate::function_sources::javascript_private_methods;
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"#?[\w$]+").unwrap());
static METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:private\s+)?(?:static\s+)?(?:async\s+)?#?[\w$]+\s*[<(]").unwrap()
});

pub(super) fn check(path: &str, source: &str, code: &str, findings: &mut Vec<Finding>) {
    if !code.contains("class") || code.contains("eval(") {
        return;
    }
    let methods = javascript_private_methods(path, source, code);
    if methods.is_empty() {
        return;
    }
    let mut counts: HashMap<_, usize> = methods.iter().map(|m| (m.name.as_str(), 0)).collect();
    // Quoted member lookups and JSX expressions can also reference TS methods.
    let mut references = source.to_owned();
    crate::function_sources::visit_javascript_comments(source, |range| {
        references.replace_range(range.clone(), &" ".repeat(range.len()));
    });
    for token in NAME.find_iter(&references) {
        if let Some(count) = counts.get_mut(token.as_str()) {
            *count += 1;
        }
    }
    let lines = code.lines().collect::<Vec<_>>();
    for method in &methods {
        if counts[method.name.as_str()] != 1 || !eligible(method, &lines) {
            continue;
        }
        findings.push(finding(
            "unused-private-method",
            path,
            method.line,
            method.end_line,
            format!("private method `{}` has no visible references", method.name),
        ));
    }
}

fn eligible(method: &FunctionSource, lines: &[&str]) -> bool {
    let previous = lines[..method.line - 1]
        .iter()
        .rev()
        .map(|s| s.trim())
        .find(|s| !s.is_empty());
    method.name != "constructor"
        && METHOD.is_match(&method.source)
        && !previous.is_some_and(|s| s.starts_with('@') || s.ends_with(')'))
}

pub(super) fn candidate(source: &str) -> bool {
    source.contains("class") && (source.contains('#') || source.contains("private "))
}
