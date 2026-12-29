use super::{brace_delta, comment_only_lines, extension, finding, is_production_source};
use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::sync::LazyLock;

struct PlaceholderIdentifierCandidate<'a> {
    name: &'a str,
    declaration_line: &'a str,
    line: usize,
    scope_depth: isize,
}

pub(super) fn placeholder_identifiers(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| is_production_source(path))
    {
        if !PLACEHOLDER_NAME.is_match(&context.sources()[path]) {
            continue;
        }
        let lines = context.masked_lines(path);
        let candidates = placeholder_identifier_candidates(path, lines);
        findings.extend(
            candidates
                .into_iter()
                .filter(|candidate| qualifies_placeholder_identifier(candidate, lines))
                .map(|candidate| placeholder_identifier_finding(path, candidate)),
        );
    }
    findings
}

fn placeholder_identifier_candidates<'a>(
    path: &str,
    lines: &'a [String],
) -> Vec<PlaceholderIdentifierCandidate<'a>> {
    let python = extension(path) == ".py";
    let comment_only = comment_only_lines(lines, python);
    let mut depth = 0;
    let mut main_guard_indent = None;
    let mut candidates = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let in_main_guard = python && advance_python_main_guard(line, &mut main_guard_indent);
        if !(comment_only[index] || in_main_guard) && PLACEHOLDER_NAME.is_match(line) {
            candidates.extend(PLACEHOLDER_DECLARATION.captures_iter(line).filter_map(
                |declaration| {
                    let complete = declaration.get(0).unwrap();
                    let name = declaration.name("name").unwrap().as_str();
                    if !is_placeholder_name(name) {
                        return None;
                    }
                    Some(PlaceholderIdentifierCandidate {
                        name,
                        declaration_line: line,
                        line: index + 1,
                        scope_depth: depth + brace_delta(&line[..complete.start()]),
                    })
                },
            ));
        }
        depth += brace_delta(line);
    }
    candidates
}

fn advance_python_main_guard(line: &str, guard_indent: &mut Option<usize>) -> bool {
    let trimmed = line.trim();
    let indent = leading_whitespace_width(line);
    if !trimmed.is_empty()
        && !trimmed.starts_with('#')
        && guard_indent.is_some_and(|guard| indent <= guard)
    {
        *guard_indent = None;
    }
    let in_guard = guard_indent.is_some_and(|guard| indent > guard);
    // The outermost active guard also covers any nested main guards.
    if guard_indent.is_none() && PYTHON_MAIN_GUARD_MASKED.is_match(trimmed) {
        *guard_indent = Some(indent);
    }
    in_guard
}

fn leading_whitespace_width(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn is_placeholder_name(name: &str) -> bool {
    let normalized = TRAILING_DIGITS.replace(name, "");
    PLACEHOLDER_NAME
        .find(&normalized)
        .is_some_and(|matched| matched.start() == 0 && matched.end() == normalized.len())
}

fn qualifies_placeholder_identifier(
    candidate: &PlaceholderIdentifierCandidate<'_>,
    lines: &[String],
) -> bool {
    if EXPOSED.is_match(candidate.declaration_line)
        || (candidate.scope_depth == 0
            && candidate.declaration_line.trim_start() == candidate.declaration_line)
    {
        return true;
    }
    let (uses, last_use_line) = placeholder_identifier_usage(candidate, lines);
    uses >= 3 && last_use_line.saturating_sub(candidate.line) >= 6
}

fn placeholder_identifier_usage(
    candidate: &PlaceholderIdentifierCandidate<'_>,
    lines: &[String],
) -> (usize, usize) {
    let identifier = Regex::new(&format!(r"\b{}\b", regex::escape(candidate.name))).unwrap();
    let mut depth = lines[..candidate.line - 1]
        .iter()
        .map(|line| brace_delta(line))
        .sum::<isize>();
    let mut uses = 0;
    let mut last_use_line = candidate.line;
    for (offset, line) in lines[candidate.line - 1..].iter().enumerate() {
        let line_uses = identifier.find_iter(line).count();
        if line_uses > 0 {
            uses += line_uses;
            last_use_line = candidate.line + offset;
        }
        depth += brace_delta(line);
        if candidate.scope_depth > 0 && depth < candidate.scope_depth {
            break;
        }
    }
    (uses, last_use_line)
}

fn placeholder_identifier_finding(
    path: &str,
    candidate: PlaceholderIdentifierCandidate<'_>,
) -> Finding {
    finding(
        "placeholder-identifier",
        path,
        candidate.line,
        format!(
            "`{}` is a placeholder name used beyond a tiny local scope",
            candidate.name
        ),
        "high",
        Vec::new(),
    )
}

static PLACEHOLDER_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:export\s+|public\s+)?(?:class|interface|enum|struct|def|function|fn|proc|func|void|var|let|const|final|[A-Z][\w$<>,?\[\].]*)\s+(?P<name>[A-Za-z_$][\w$]*)").unwrap()
});

static PLACEHOLDER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u:asdf|bar|baz|dummy|foo|stuff|thing|whatever)").unwrap());

static TRAILING_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+$").unwrap());

static EXPOSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:export|public)\b").unwrap());

static PYTHON_MAIN_GUARD_MASKED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^if\s+__name__\s*==\s*:\s*$").unwrap());
