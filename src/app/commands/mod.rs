use std::collections::BTreeMap;

use crate::findings::Finding;
use crate::model::analysis::PreparedPreview;
use crate::options::PreviewOptions;
use crate::report::{FindingReport, render, write_report};

pub(super) mod baseline;
pub(super) mod completions;
pub(super) mod complexity;
pub(super) mod config;
pub(super) mod dead;
pub(super) mod doctor;
pub(super) mod duplication;
pub(super) mod explain;
pub(super) mod fix;
pub(super) mod graph;
pub(super) mod hotspots;
pub(super) mod init;
pub(super) mod preview;
pub(super) mod quality;
pub(super) mod repository_view;
pub(super) mod rules;
pub(super) mod structure;
pub(super) mod summary;
pub(super) mod update;
pub(super) mod workflow;

fn require_sources(
    prepared: &PreparedPreview,
    options: &PreviewOptions,
) -> Result<(), super::CliError> {
    if prepared.files.is_empty() && !options.allow_empty {
        return Err(super::CliError::EmptySources);
    }
    Ok(())
}

fn print_quality_report(
    options: &PreviewOptions,
    prepared: &PreparedPreview,
    findings: &[Finding],
    taxonomy_group: fn(&str) -> &'static str,
    actionable_count: usize,
    advisory_summary: &BTreeMap<String, usize>,
) -> Result<(), String> {
    let output = render(
        options.format.clone(),
        &FindingReport {
            command: "quality",
            prepared,
            findings,
            taxonomy_group,
            actionable_count,
            advisory_summary,
            show_advisory_hint: false,
            verbose: options.verbose,
            profile: options.profile,
        },
    )?;
    write_report(options, |writer| writeln!(writer, "{output}"))
}
