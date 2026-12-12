use std::collections::BTreeMap;
use std::path::Path;

use saphyr::MarkedYaml;

use crate::findings::Finding;
use crate::model::yaml;
use crate::repository_defaults::skill_directory;

const RULE: &str = "invalid-agent-skill-metadata";

pub(super) fn analyze(auxiliary: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in auxiliary {
        let Some(directory) = skill_directory(Path::new(path)) else {
            continue;
        };
        validate(path, directory, source, &mut findings);
    }
    findings
}

fn validate(path: &str, directory: &str, source: &str, findings: &mut Vec<Finding>) {
    let Some(header) = frontmatter(source) else {
        findings.push(problem(
            path,
            1,
            "Expected YAML frontmatter between `---` lines",
        ));
        return;
    };
    let documents = match yaml::load(header) {
        Ok(documents) => documents,
        Err((line, reason)) => {
            findings.push(problem(
                path,
                line + 1,
                format!("Skill frontmatter {reason}"),
            ));
            return;
        }
    };
    let [metadata] = documents.as_slice() else {
        findings.push(problem(
            path,
            1,
            "Skill frontmatter must contain one YAML mapping",
        ));
        return;
    };
    if !metadata.data.is_mapping() {
        findings.push(problem(path, 1, "Skill frontmatter must be a YAML mapping"));
        return;
    }
    validate_fields(path, directory, metadata, findings);
}

fn validate_fields(
    path: &str,
    directory: &str,
    metadata: &MarkedYaml<'_>,
    findings: &mut Vec<Finding>,
) {
    let name = metadata.data.as_mapping_get("name");
    validate_name(path, directory, name, findings);
    let description = metadata.data.as_mapping_get("description");
    if description
        .and_then(|value| value.data.as_str())
        .is_none_or(|value| value.trim().is_empty() || value.chars().take(1025).count() > 1024)
    {
        findings.push(problem(
            path,
            field_line(description),
            "Skill `description` must be a nonempty string of at most 1024 characters",
        ));
    }
}

fn validate_name(
    path: &str,
    directory: &str,
    name: Option<&MarkedYaml<'_>>,
    findings: &mut Vec<Finding>,
) {
    let line = field_line(name);
    match name.and_then(|value| value.data.as_str()) {
        Some(value) if valid_skill_name(value) && value == directory => {}
        Some(value) if valid_skill_name(value) => findings.push(problem(
            path,
            line,
            format!("Skill `name` {value:?} must match its directory {directory:?}"),
        )),
        _ => findings.push(problem(
            path,
            line,
            "Skill `name` must contain 1–64 lowercase letters, digits, or single hyphens between words",
        )),
    }
}

fn valid_skill_name(name: &str) -> bool {
    name.len() <= 64
        && name.split('-').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
}

fn frontmatter(source: &str) -> Option<&str> {
    let (opening, body) = source
        .strip_prefix('\u{feff}')
        .unwrap_or(source)
        .split_once('\n')?;
    if opening.trim_end() != "---" {
        return None;
    }
    let mut offset = 0;
    for line in body.split_inclusive('\n') {
        if line.trim_end() == "---" {
            return Some(&body[..offset]);
        }
        offset += line.len();
    }
    None
}

fn field_line(field: Option<&MarkedYaml<'_>>) -> usize {
    field.map_or(1, |value| value.span.start.line() + 1)
}

fn problem(path: &str, line: usize, message: impl Into<String>) -> Finding {
    super::finding(RULE, path, line, message.into(), Vec::new())
}
