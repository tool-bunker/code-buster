use super::exclusions::mechanical_shell_completion;
use super::{WHITESPACE, structural_tokens};
use crate::findings::{Finding, Severity};
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::borrow::Cow;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Debug)]
struct ConditionOccurrence {
    path: String,
    line: usize,
    source: String,
}

type ConditionIndex = BTreeMap<String, Vec<ConditionOccurrence>>;

pub(crate) fn repeated_condition_findings(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    qualified_repeated_conditions(&index_repeated_conditions(context))
        .take(20)
        .map(repeated_condition_finding)
        .collect()
}

fn index_repeated_conditions(context: &SourceAnalysisContext<'_>) -> ConditionIndex {
    let mut occurrences = BTreeMap::new();
    for (path, source) in context.sources() {
        if mechanical_shell_completion(path, source) {
            continue;
        }
        index_file_conditions(context, path, source, &mut occurrences);
    }
    occurrences
}

fn index_file_conditions(
    context: &SourceAnalysisContext<'_>,
    path: &str,
    source: &str,
    occurrences: &mut ConditionIndex,
) {
    let rust_facts = path.ends_with(".rs").then(|| context.rust_facts(path));
    let mask = LazyCell::new(|| match rust_facts {
        Some((code, _)) => Some(Cow::Borrowed(code.as_str())),
        None if path.ends_with(".py") => Some(Cow::Owned(
            crate::dependency_graph::mask_python_strings_and_comments(source),
        )),
        None => super::duplication_mask(path, source).map(Cow::Owned),
    });
    let mut offset = 0;
    for (index, line) in source.split('\n').enumerate() {
        let start = offset;
        offset += line.len() + 1;
        if rust_facts.is_some_and(|(_, tests)| tests.contains(&index)) {
            continue;
        }
        let Some((mut normalized, condition)) = qualified_condition(line.trim()) else {
            continue;
        };
        if let Some(code) = mask.as_deref() {
            let visible = code.get(start..start + line.len()).unwrap_or_default();
            if !complete_condition(line, visible) {
                continue;
            }
            if !path.ends_with(".py") {
                normalized = validation_key(&normalized).unwrap_or(normalized);
            }
        }
        occurrences
            .entry(format!("{path} | {normalized}"))
            .or_default()
            .push(ConditionOccurrence {
                path: path.to_owned(),
                line: index + 1,
                source: condition,
            });
    }
}

fn complete_condition(line: &str, visible: &str) -> bool {
    if visible.split_whitespace().next() != line.split_whitespace().next()
        || !has_compound_operator(visible)
        || visible.trim_end().ends_with(['\\', '&', '|'])
    {
        return false;
    }
    // Count delimiters in code only. Quoted punctuation is part of the
    // comparison key, but cannot open or close a multiline expression.
    let mut depth = 0;
    for byte in visible.bytes() {
        match byte {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'{' | b':' if depth == 0 => break,
            _ => {}
        }
    }
    depth == 0
}

fn has_compound_operator(code: &str) -> bool {
    [" and ", " or ", "&&", "||"]
        .iter()
        .any(|operator| code.contains(operator))
}

// Normalize only a single receiver shared by every clause. Keep the actual
// members, comparisons, thresholds and boolean operators in the key.
fn validation_key(condition: &str) -> Option<String> {
    static CLAUSE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^!?([a-z_]\w*)\.([A-Za-z_]\w*(?:\(\))?)(?:\s*(?:[!=]==?|[<>]=?)\s*(?:\d+|true|false|null|nil))?$").unwrap()
    });
    let mut receiver = None;
    let mut members = BTreeSet::new();
    for clause in condition.split("&&").flat_map(|part| part.split("||")) {
        let capture = CLAUSE.captures(clause.trim())?;
        let name = capture.get(1)?;
        if *receiver.get_or_insert(name.as_str()) != name.as_str() {
            return None;
        }
        members.insert(capture.get(2)?.as_str());
    }
    let receiver = receiver?;
    (members.len() >= 2).then(|| condition.replace(&format!("{receiver}."), "@receiver."))
}

fn qualified_condition(raw: &str) -> Option<(String, String)> {
    let is_condition = ["if ", "elif ", "elseif ", "else if ", "while "]
        .iter()
        .any(|prefix| raw.starts_with(prefix));
    if !is_condition {
        return None;
    }
    let condition = condition_source(raw);
    if mechanical_scanner_condition(&condition)
        || !has_compound_operator(&condition)
        || structural_tokens(&condition).len() < 8
    {
        return None;
    }
    let normalized = WHITESPACE.replace_all(&condition, " ").trim().to_owned();
    Some((normalized, condition))
}

fn qualified_repeated_conditions(
    occurrences: &ConditionIndex,
) -> impl Iterator<Item = &[ConditionOccurrence]> {
    occurrences
        .values()
        .filter(|locations| locations.len() >= 3)
        .map(Vec::as_slice)
}

fn repeated_condition_finding(locations: &[ConditionOccurrence]) -> Finding {
    let first = &locations[0];
    Finding {
        code: "repeated-condition".to_owned(),
        severity: Severity::Info,
        path: first.path.clone(),
        line: first.line,
        end_line: first.line,
        message: format!(
            "complex condition is repeated in {} locations",
            locations.len()
        ),
        confidence: "medium".to_owned(),
        why: "Repeated policy conditions can drift when one copy changes without the others."
            .to_owned(),
        suggestion: "Consider a named predicate if these checks express the same business rule and should evolve together.".to_owned(),
        related_files: locations
            .iter()
            .skip(1)
            .map(|location| format!("{}:{}", location.path, location.line))
            .collect(),
        snippet: first.source.clone(),
        code_flow: Vec::new(),
    }
}

fn mechanical_scanner_condition(condition: &str) -> bool {
    let byte_access = condition.contains("bytes[")
        || condition.contains("bytes.get(")
        || condition.contains("bytes.len()")
        || condition.contains("*byte");
    byte_access
        && (condition.contains("cursor")
            || condition.contains("index")
            || condition.contains("*byte"))
}

pub(crate) fn condition_source(value: &str) -> String {
    let mut result = value;
    for prefix in ["else if ", "elseif ", "elif ", "if ", "while "] {
        if let Some(rest) = result.strip_prefix(prefix) {
            result = rest;
            break;
        }
    }
    if result.starts_with('(') && result.ends_with(") {") {
        result = &result[1..result.len() - 3];
    } else if let Some(stripped) = result.strip_suffix(" then") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(" {") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(':') {
        result = stripped;
    }
    result.trim().to_owned()
}
