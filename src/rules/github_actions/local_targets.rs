use std::collections::BTreeMap;

use saphyr::MarkedYaml;

use super::{finding, is_github_workflow};
use crate::findings::Finding;

pub(crate) const RULE: &str = "github-actions-local-target-missing";

pub(super) fn analyze(
    caller: &str,
    workflow: &MarkedYaml<'_>,
    auxiliary: &BTreeMap<String, String>,
) -> Vec<Finding> {
    let Some(jobs) = workflow
        .data
        .as_mapping_get("jobs")
        .and_then(|jobs| jobs.data.as_mapping())
    else {
        return Vec::new();
    };
    jobs.values()
        .filter_map(local_job_target)
        .filter(|(target, _)| !auxiliary.contains_key(*target))
        .map(|(target, line)| {
            let mut finding = finding(
                RULE,
                caller,
                line,
                format!("Reusable workflow target `{target}` does not exist"),
            );
            finding.related_files.push(target.to_owned());
            finding
        })
        .collect()
}

fn local_job_target<'a>(job: &'a MarkedYaml<'_>) -> Option<(&'a str, usize)> {
    let (key, value) = job
        .data
        .as_mapping()?
        .iter()
        .find(|(key, _)| key.data.as_str() == Some("uses"))?;
    let value = value.data.as_str()?;
    let target = value
        .strip_prefix("./")
        .or_else(|| value.strip_prefix("$/"))?;
    let filename = target.strip_prefix(".github/workflows/")?;
    if filename.contains(['/', '\\', '@', '$', '\r', '\n']) || !is_github_workflow(target) {
        return None;
    }
    Some((target, key.span.start.line()))
}
