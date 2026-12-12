use std::collections::BTreeSet;

use saphyr::MarkedYaml;
use saphyr_parser::Marker;

use super::finding;
use crate::config::{Table, parse_document};
use crate::findings::Finding;
use crate::model::github_actions_config::{Gate, Gates, must_pass};
use crate::model::yaml;
use crate::source_analysis_context::SourceAnalysisContext;

pub(crate) const RULE: &str = "github-actions-verification-soft-failed";
pub(crate) const BASE_CONFIG: &str = "@base/code-buster.toml";

pub(super) fn base_policy(context: &SourceAnalysisContext<'_>) -> Result<Option<Table>, String> {
    context
        .auxiliary_files()
        .get(BASE_CONFIG)
        .map(|source| parse_document(source).map_err(base_error))
        .transpose()
}

pub(super) fn gates(policy: Option<&Table>) -> Result<Gates<'_>, String> {
    policy
        .map(must_pass)
        .transpose()
        .map(Option::unwrap_or_default)
        .map_err(base_error)
}

fn base_error(error: String) -> String {
    format!("invalid base revision code-buster.toml: {error}")
}

pub(super) fn analyze(
    path: &str,
    workflow: &MarkedYaml<'_>,
    source: &str,
    base_source: &str,
    gates: &BTreeSet<Gate<'_>>,
) -> Vec<Finding> {
    let Some(base) = yaml::load_one(base_source) else {
        return Vec::new();
    };
    let current_lines = source.lines().collect::<Vec<_>>();
    let base_lines = base_source.lines().collect::<Vec<_>>();
    gates
        .iter()
        .filter_map(|gate| {
            let current = gate_node(workflow, *gate)?;
            let prior = gate_node(&base, *gate)?;
            let (key, value) = failure_setting(current)?;
            if key.span.start.index() < current.span.start.index()
                || !literal_boolean(value, &current_lines, true)
                || !previously_required(prior, &base_lines)
            {
                return None;
            }
            Some(soft_failed(path, *gate, key.span.start, value.span.start))
        })
        .collect()
}

fn soft_failed(path: &str, gate: Gate<'_>, key: Marker, value: Marker) -> Finding {
    let label = match gate.step {
        Some(step) => format!("job `{}`, step `{step}`", gate.job),
        None => format!("job `{}`", gate.job),
    };
    let mut finding = finding(
        RULE,
        path,
        key.line(),
        format!("Must-pass {label} now allows failure"),
    );
    finding.end_line = value.line();
    finding
}

fn gate_node<'a, 'input>(
    workflow: &'a MarkedYaml<'input>,
    gate: Gate<'_>,
) -> Option<&'a MarkedYaml<'input>> {
    let job = workflow
        .data
        .as_mapping_get("jobs")?
        .data
        .as_mapping_get(gate.job)?;
    let Some(step_id) = gate.step else {
        return job.data.is_mapping().then_some(job);
    };
    let mut matching_steps = job
        .data
        .as_mapping_get("steps")?
        .data
        .as_sequence()?
        .iter()
        .filter(|step| {
            step.data
                .as_mapping_get("id")
                .and_then(|id| id.data.as_str())
                == Some(step_id)
        });
    let step = matching_steps.next()?;
    matching_steps.next().is_none().then_some(step)
}

fn failure_setting<'a, 'input>(
    node: &'a MarkedYaml<'input>,
) -> Option<(&'a MarkedYaml<'input>, &'a MarkedYaml<'input>)> {
    node.data
        .as_mapping()?
        .iter()
        .find(|(key, _)| key.data.as_str() == Some("continue-on-error"))
}

fn previously_required(node: &MarkedYaml<'_>, lines: &[&str]) -> bool {
    node.data.is_mapping()
        && node.data.as_mapping_get("<<").is_none()
        && failure_setting(node).is_none_or(|(_, value)| literal_boolean(value, lines, false))
}

fn literal_boolean(node: &MarkedYaml<'_>, lines: &[&str], expected: bool) -> bool {
    let literal = if expected { "true" } else { "false" };
    node.data.as_bool() == Some(expected)
        && at_marker(lines, node.span.start)
            .and_then(|tail| tail.get(..literal.len()))
            .is_some_and(|token| token.eq_ignore_ascii_case(literal))
}

fn at_marker<'a>(lines: &[&'a str], marker: Marker) -> Option<&'a str> {
    let line = lines.get(marker.line().checked_sub(1)?)?;
    let offset = line.char_indices().nth(marker.col())?.0;
    line.get(offset..)
}
