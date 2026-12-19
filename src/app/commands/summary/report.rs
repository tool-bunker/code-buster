use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::time::Instant;

use super::{AnalysisRun, preparation::Scan};
use crate::app::{CliError, CommandResult, Outcome};
use crate::discovery::deleted_workflows;
use crate::finding_controls;
use crate::findings::Finding;
use crate::github_actions_rules::{is_github_workflow, local_targets, verification};
use crate::model::analysis::PreparedPreview;
use crate::options::PreviewOptions;
use crate::report::{FindingReport, render, write_report};
use crate::repository_defaults::skill_directory;
use crate::rule_catalog::taxonomy_group;
use crate::sarif_ingestion;

pub(super) fn assemble(
    scan: Scan<'_>,
    mut findings: Vec<Finding>,
    stages: &mut BTreeMap<String, u128>,
) -> Result<AnalysisRun, String> {
    // Imports and policy are evaluated on every run, including findings cache hits.
    let started = Instant::now();
    let ingestion =
        sarif_ingestion::read(&scan.options.ingest_sarif, Path::new(&scan.selected.root));
    findings.extend(ingestion.findings);
    stages.insert("sarifIngestion".to_owned(), started.elapsed().as_millis());
    if let Some(base) = scan.selected.changed_base_revision.as_deref() {
        retain_review_scope(&mut findings, &scan.selected, base)?;
    }
    let started = Instant::now();
    let project = scan.project();
    let controlled = finding_controls::apply(
        findings,
        scan.options,
        &project.config,
        &project.sources,
        taxonomy_group,
    )?;
    stages.insert("controls".to_owned(), started.elapsed().as_millis());
    let mut prepared = scan.selected;
    prepared.diagnostics.extend(ingestion.diagnostics);
    Ok(AnalysisRun {
        prepared,
        findings: controlled.active,
        actionable_findings: controlled.actionable,
        actionable_count: controlled.actionable_count,
        advisory_summary: controlled.advisory_summary,
    })
}

pub(super) fn write(
    options: &PreviewOptions,
    run: AnalysisRun,
    command: &'static str,
) -> CommandResult {
    let outcome = report_outcome(&run, options)?;
    let detailed = if options.all_findings || options.include_advisory {
        run.findings
    } else if !options.finding_group.is_empty() {
        run.findings
            .into_iter()
            .filter(|finding| taxonomy_group(&finding.code) == options.finding_group)
            .collect()
    } else {
        run.actionable_findings
    };
    let output = render(
        options.format.clone(),
        &FindingReport {
            command,
            prepared: &run.prepared,
            findings: &detailed,
            taxonomy_group,
            actionable_count: run.actionable_count,
            advisory_summary: &run.advisory_summary,
            show_advisory_hint: command == "summary"
                && !options.include_advisory
                && !options.all_findings,
            verbose: options.verbose,
            profile: options.profile,
        },
    )?;
    write_report(options, |writer| writeln!(writer, "{output}"))?;
    Ok(outcome)
}

fn retain_review_scope(
    findings: &mut Vec<Finding>,
    prepared: &PreparedPreview,
    base: &str,
) -> Result<(), String> {
    let deleted = if findings
        .iter()
        .any(|finding| finding.code == local_targets::RULE)
    {
        deleted_workflows(Path::new(&prepared.root), base)?
    } else {
        Vec::new()
    };
    let deleted = deleted
        .split(|byte| *byte == 0)
        .filter_map(|path| std::str::from_utf8(path).ok())
        .filter(|path| !path.is_empty())
        .collect::<BTreeSet<_>>();
    findings.retain_mut(|finding| {
        if finding.code == local_targets::RULE
            && finding
                .related_files
                .iter()
                .any(|target| deleted.contains(target.as_str()))
        {
            return true;
        }
        in_review_scope(&finding.path, finding.line, finding.end_line, prepared)
            || (finding.code == "near-duplicate-function"
                && select_changed_match(finding, prepared))
    });
    Ok(())
}

// The cached group is project-wide. A changed-line review should point to
// a changed member even when the reference function is outside the diff.
fn select_changed_match(finding: &mut Finding, prepared: &PreparedPreview) -> bool {
    for related in &mut finding.related_files {
        let Some((path, start, end)) = function_location(related) else {
            continue;
        };
        if !in_review_scope(path, start, end, prepared) {
            continue;
        }
        let original = format!("{}:{}-{}", finding.path, finding.line, finding.end_line);
        finding.snippet = prepared
            .sources
            .get(path)
            .map(|source| {
                source
                    .lines()
                    .skip(start - 1)
                    .take((end - start + 1).min(3))
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        finding.path = path.to_owned();
        finding.line = start;
        finding.end_line = end;
        *related = original;
        return true;
    }
    false
}

fn function_location(location: &str) -> Option<(&str, usize, usize)> {
    let (path, range) = location.rsplit_once(':')?;
    let (start, end) = range.split_once('-')?;
    let (start, end) = (start.parse().ok()?, end.parse().ok()?);
    (start > 0 && start <= end).then_some((path, start, end))
}

fn in_review_scope(path: &str, start: usize, end: usize, prepared: &PreparedPreview) -> bool {
    if !prepared.changed_paths.contains(path) {
        return false;
    }
    if !prepared.config.changed_lines {
        return true;
    }
    prepared
        .changed_line_ranges
        .get(path)
        .is_some_and(|ranges| {
            ranges
                .iter()
                .any(|range| start <= range.end && end.max(start) >= range.start)
        })
}

fn report_outcome(run: &AnalysisRun, options: &PreviewOptions) -> CommandResult {
    if options.ci && !run.prepared.diagnostics.is_empty() {
        return Ok(Outcome::Findings);
    }
    if run.prepared.files.is_empty()
        && run.prepared.changed_base_revision.is_none()
        && !options.allow_empty
        && !has_metadata_inputs(run, options)
    {
        return Err(CliError::EmptySources);
    }
    Ok(Outcome::for_issues(options, run.actionable_count > 0))
}

fn has_metadata_inputs(run: &AnalysisRun, options: &PreviewOptions) -> bool {
    run.prepared
        .metadata_files
        .iter()
        .any(|file| match options.only.as_str() {
            "" => {
                skill_directory(Path::new(&file.relative)).is_some()
                    || is_github_workflow(&file.relative)
            }
            "invalid-agent-skill-metadata" => skill_directory(Path::new(&file.relative)).is_some(),
            local_targets::RULE | verification::RULE => is_github_workflow(&file.relative),
            _ => false,
        })
}

#[cfg(test)]
mod tests {
    use super::taxonomy_group;

    #[test]
    fn maps_design_and_security_taxonomies_to_stable_groups() {
        assert_eq!(
            taxonomy_group("single-method-delegating-class"),
            "maintainability"
        );
        assert_eq!(taxonomy_group("tab-indent"), "style");
        assert_eq!(taxonomy_group("ai-model-output-to-execution"), "security");
    }

    #[test]
    fn uses_canonical_groups_for_aggregated_and_project_rules() {
        assert_eq!(taxonomy_group("dart-broad-catch"), "reliability");
        assert_eq!(taxonomy_group("project-defined-rule"), "security");
    }
}
