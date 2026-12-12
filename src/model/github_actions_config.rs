use std::collections::{BTreeMap, BTreeSet};

use toml::Value;

use crate::config::Table;
use crate::github_actions_rules::is_github_workflow;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct Gate<'a> {
    pub(crate) job: &'a str,
    pub(crate) step: Option<&'a str>,
}

pub(crate) type Gates<'a> = BTreeMap<&'a str, BTreeSet<Gate<'a>>>;

pub(crate) fn must_pass(values: &Table) -> Result<Gates<'_>, String> {
    let mut gates = BTreeMap::<_, BTreeSet<_>>::new();
    let Some(actions) = values.get("github_actions") else {
        return Ok(gates);
    };
    let actions = actions.as_table().ok_or("expected table: github_actions")?;
    let Some(entries) = actions.get("must_pass") else {
        return Ok(gates);
    };
    for (index, entry) in entries
        .as_array()
        .ok_or("expected array of tables: github_actions.must_pass")?
        .iter()
        .enumerate()
    {
        let (workflow, gate) = entry_gate(entry)
            .map_err(|error| format!("github_actions.must_pass[{}]: {error}", index + 1))?;
        if !gates.entry(workflow).or_default().insert(gate) {
            return Err(format!(
                "github_actions.must_pass[{}]: duplicate gate",
                index + 1
            ));
        }
    }
    Ok(gates)
}

fn entry_gate(entry: &Value) -> Result<(&str, Gate<'_>), &'static str> {
    let entry = entry.as_table().ok_or("expected a table")?;
    if entry
        .keys()
        .any(|key| !matches!(key.as_str(), "workflow" | "job" | "step"))
    {
        return Err("expected only workflow, job, and optional step fields");
    }
    let workflow = entry
        .get("workflow")
        .and_then(Value::as_str)
        .filter(|path| is_literal_workflow_path(path))
        .ok_or("workflow must be a literal .github/workflows/*.yml or *.yaml path")?;
    let job = entry
        .get("job")
        .and_then(Value::as_str)
        .filter(|id| is_id(id))
        .ok_or("job must be a GitHub Actions job ID")?;
    let step = entry.get("step").map(parse_step).transpose()?;
    Ok((workflow, Gate { job, step }))
}

fn parse_step(value: &Value) -> Result<&str, &'static str> {
    value
        .as_str()
        .filter(|id| is_id(id))
        .ok_or("step must be a GitHub Actions step ID")
}

fn is_literal_workflow_path(path: &str) -> bool {
    path.strip_prefix(".github/workflows/")
        .is_some_and(|filename| {
            !filename.contains(['/', '\\', '*', '?', '[', ']', '\r', '\n', '\0'])
                && is_github_workflow(path)
        })
}

fn is_id(id: &str) -> bool {
    let mut bytes = id.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}
