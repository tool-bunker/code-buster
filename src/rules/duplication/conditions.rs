use super::exclusions::mechanical_shell_completion;
use super::{WHITESPACE, structural_tokens};
use crate::findings::{Finding, Severity};
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[derive(Debug)]
struct ConditionOccurrence {
    path: String,
    line: usize,
    source: String,
}

type ConditionIndex = BTreeMap<String, Vec<ConditionOccurrence>>;

pub fn repeated_condition_findings(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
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
        let rust_facts = path.ends_with(".rs").then(|| context.rust_facts(path));
        let masked_lines = rust_facts.map(|(masked, _)| masked.split('\n').collect::<Vec<_>>());
        for (index, line) in source.split('\n').enumerate() {
            if rust_facts.is_some_and(|(_, tests)| tests.contains(&index))
                || masked_lines.as_ref().is_some_and(|lines| {
                    !["if ", "else if ", "while "]
                        .iter()
                        .any(|prefix| lines[index].trim_start().starts_with(prefix))
                })
            {
                continue;
            }
            let Some((normalized, condition)) = qualified_condition(line.trim()) else {
                continue;
            };
            occurrences
                .entry(format!("{path} | {normalized}"))
                .or_insert_with(Vec::new)
                .push(ConditionOccurrence {
                    path: path.clone(),
                    line: index + 1,
                    source: condition,
                });
        }
    }
    occurrences
}

fn qualified_condition(raw: &str) -> Option<(String, String)> {
    let is_condition = ["if ", "elif ", "elseif ", "else if ", "while "]
        .iter()
        .any(|prefix| raw.starts_with(prefix));
    if !is_condition {
        return None;
    }
    let condition = condition_source(raw);
    let has_compound_operator = [" and ", " or ", "&&", "||"]
        .iter()
        .any(|operator| condition.contains(operator));
    if mechanical_scanner_condition(&condition)
        || !has_compound_operator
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

fn condition_source(value: &str) -> String {
    let mut result = value;
    for prefix in ["else if ", "elseif ", "elif ", "if ", "while "] {
        if let Some(rest) = result.strip_prefix(prefix) {
            result = rest;
            break;
        }
    }
    if result.starts_with('(') && result.ends_with(") {") {
        result = &result[1..result.len() - 2];
    } else if let Some(stripped) = result.strip_suffix(" then") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(" {") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(':') {
        result = stripped;
    }
    result.trim().to_owned()
}
