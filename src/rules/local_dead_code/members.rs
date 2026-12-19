use super::{Finding, FunctionSource, finding, source_language};
use regex::Regex;
use std::collections::HashMap;
use std::sync::LazyLock;

const FUNCTION: &str = "unused-private-function";
const METHOD: &str = "unused-private-method";
static PART: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?m)^\s*part\b").unwrap());
static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());
static PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^private\s+(?:(?:static|async|unsafe)\s+)*[\w.<>?,\[\]]+\s+(\w+)\s*\(").unwrap()
});

pub(super) fn candidate(f: &FunctionSource, only: Option<&str>) -> bool {
    match source_language(&f.path) {
        Some("csharp") => only != Some(FUNCTION) && f.source.trim_start().starts_with("private "),
        Some("dart") => f.name.starts_with('_') && f.name.len() > 1,
        Some("cpp") => {
            only != Some(METHOD)
                && matches!(f.path.rsplit('.').next(), Some("cpp" | "cc" | "cxx"))
                && f.source.trim_start().starts_with("static ")
                && f.source.trim_end().ends_with('}')
        }
        _ => false,
    }
}

pub(super) fn check(
    path: &str,
    source: &str,
    code: &str,
    functions: &[&FunctionSource],
    only: Option<&str>,
    findings: &mut Vec<Finding>,
) {
    if super::private::supported(path) {
        return super::private::check(path, source, code, functions, findings);
    }
    if code.contains("partial ") || PART.is_match(code) {
        return;
    }
    let lines = code.lines().collect::<Vec<_>>();
    let depths = brace_depths(&lines);
    let counts = reference_counts(path, source, code, functions);
    for f in functions {
        if counts[f.name.as_str()] != 1 {
            continue;
        }
        let Some(rule) = declaration(f, &lines, &depths) else {
            continue;
        };
        if only.is_some_and(|id| id != rule) {
            continue;
        }
        let kind = if rule == FUNCTION {
            "function"
        } else {
            "method"
        };
        findings.push(finding(
            rule,
            path,
            f.line,
            f.end_line,
            format!("private {kind} `{}` has no visible references", f.name),
        ));
    }
}

fn declaration(f: &FunctionSource, lines: &[&str], depths: &[i32]) -> Option<&'static str> {
    let index = f.line - 1;
    let line = lines.get(index)?.trim_start();
    let previous = lines[..index]
        .iter()
        .rev()
        .map(|s| s.trim())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    if line.starts_with('@')
        || previous.ends_with(']')
        || previous.starts_with('@')
        || !line.contains(&f.name)
    {
        return None;
    }
    declaration_rule(f, line, depths[index])
}

fn declaration_rule(f: &FunctionSource, line: &str, depth: i32) -> Option<&'static str> {
    match (source_language(&f.path)?, depth) {
        ("csharp", _)
            if f.name != "Main" && PRIVATE.captures(line).is_some_and(|m| m[1] == f.name) =>
        {
            Some(METHOD)
        }
        ("cpp", 0) if line.starts_with("static ") && !line.contains("::") => Some(FUNCTION),
        ("dart", 0) => Some(FUNCTION),
        ("dart", 1) => Some(METHOD),
        _ => None,
    }
}

fn brace_depths(lines: &[&str]) -> Vec<i32> {
    let mut depths = Vec::with_capacity(lines.len());
    let mut depth = 0i32;
    for line in lines {
        depths.push(depth);
        depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
    }
    depths
}

fn reference_counts<'a>(
    path: &str,
    source: &str,
    code: &str,
    functions: &[&'a FunctionSource],
) -> HashMap<&'a str, usize> {
    let interpolations;
    let tokens = if path.ends_with(".dart") {
        interpolations = crate::dart_null_assertion::dart_source_with_interpolations(source, code);
        &interpolations
    } else {
        code
    };
    let mut counts: HashMap<_, usize> = functions.iter().map(|f| (f.name.as_str(), 0)).collect();
    for token in NAME.find_iter(tokens) {
        if let Some(count) = counts.get_mut(token.as_str()) {
            *count += 1;
        }
    }
    counts
}

// Generated local headers can register callbacks without a reference in the implementation file.
pub(super) fn has_local_headers(context: &super::SourceAnalysisContext<'_>, path: &str) -> bool {
    if !matches!(path.rsplit('.').next(), Some("cpp" | "cc" | "cxx")) {
        return true;
    }
    let Some(source) = context.sources().get(path) else {
        return false;
    };
    let parent = super::native::directory(path);
    crate::dependency_graph::cpp_local_include_labels(source).all(|label| {
        context
            .sources()
            .contains_key(&super::native::include_path(parent, label))
    })
}
