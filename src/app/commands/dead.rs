use std::path::Path;

use crate::analysis_cache::AnalysisCache;
use crate::app::{CommandResult, Outcome};
use crate::dead_analysis;
use crate::discovery::prepare;
use crate::export_analysis;
use crate::finding_controls;
use crate::options::PreviewOptions;
use crate::report::{FindingReport, render};
use crate::sarif_ingestion;

pub fn execute(options: &PreviewOptions) -> CommandResult {
    let mut prepared = prepare(options)?;
    super::require_sources(&prepared, options)?;
    let mut cache = AnalysisCache::new(options, Path::new(&prepared.root));
    let graph = cache.graph(&prepared);
    let mut findings = if let Some(findings) = cache.findings(&prepared, "command.dead") {
        findings
    } else {
        let mut findings = dead_analysis::analyze(&prepared, &graph);
        findings.extend(export_analysis::analyze(
            Path::new(&prepared.root),
            &prepared.sources,
        ));
        cache.store_findings(&prepared, "command.dead", &findings);
        findings
    };
    prepared.graph_cache_hit = cache.graph_hit;
    prepared.findings_cache_hit = cache.findings_hit;
    let ingestion = sarif_ingestion::read(&options.ingest_sarif, Path::new(&prepared.root));
    findings.extend(ingestion.findings);
    prepared.diagnostics.extend(ingestion.diagnostics);
    let controlled = finding_controls::apply(
        findings,
        options,
        &prepared.config,
        &prepared.sources,
        dead_group,
    )?;
    let (detailed, actionable_count, advisory_summary) =
        finding_controls::detailed(controlled, options, dead_group);
    let output = render(
        options.format.clone(),
        &FindingReport {
            command: "dead",
            prepared: &prepared,
            findings: &detailed,
            taxonomy_group: dead_group,
            actionable_count,
            advisory_summary: &advisory_summary,
            show_advisory_hint: false,
            verbose: options.verbose,
            profile: options.profile,
        },
    )?;
    super::write_report(options, |writer| writeln!(writer, "{output}"))?;
    Ok(Outcome::for_issues(options, actionable_count > 0))
}

fn dead_group(code: &str) -> &'static str {
    if code.starts_with("architecture-") {
        "architecture"
    } else if code.starts_with("mvvm-") {
        "maintainability"
    } else {
        "correctness"
    }
}
