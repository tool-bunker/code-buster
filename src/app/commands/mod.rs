use std::collections::BTreeMap;

use crate::findings::Finding;
use crate::model::analysis::PreparedPreview;
use crate::options::PreviewOptions;
use crate::report::{FindingReport, render, write_report};

pub(crate) mod baseline;
pub(crate) mod completions;
pub(crate) mod complexity;
pub(crate) mod config;
pub(crate) mod dead;
pub(crate) mod doctor;
pub(crate) mod duplication;
pub(crate) mod explain;
pub(crate) mod fix;
pub(crate) mod graph;
pub(crate) mod hotspots;
pub(crate) mod init;
pub(crate) mod preview;
pub(crate) mod quality;
pub(crate) mod repository_view;
pub(crate) mod rules;
pub(crate) mod structure;
pub(crate) mod summary;
pub(crate) mod update;
pub(crate) mod workflow;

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
