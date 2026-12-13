use std::path::Path;

use super::print_quality_report;
use crate::analysis_cache::AnalysisCache;
use crate::app::{CommandResult, Outcome};
use crate::complexity;
use crate::discovery::prepare;
use crate::finding_controls;
use crate::function_sources;
use crate::options::PreviewOptions;
use crate::sarif_ingestion;

pub fn execute(options: &PreviewOptions) -> CommandResult {
    let mut prepared = prepare(options)?;
    super::require_sources(&prepared, options)?;
    let mut cache = AnalysisCache::new(options, Path::new(&prepared.root));
    let mut findings = if let Some(findings) = cache.findings(&prepared, "command.complexity") {
        findings
    } else {
        let functions = function_sources::extract(&prepared.sources);
        let findings = complexity::analyze(&functions, &prepared.sources, &prepared.config);
        cache.store_findings(&prepared, "command.complexity", &findings);
        findings
    };
    prepared.findings_cache_hit = cache.findings_hit;
    let ingestion = sarif_ingestion::read(&options.ingest_sarif, Path::new(&prepared.root));
    findings.extend(ingestion.findings);
    prepared.diagnostics.extend(ingestion.diagnostics);
    let controlled = finding_controls::apply(
        findings,
        options,
        &prepared.config,
        &prepared.sources,
        complexity_group,
    )?;
    let (detailed, actionable_count, advisory_summary) =
        finding_controls::detailed(controlled, options, complexity_group);
    print_quality_report(
        options,
        &prepared,
        &detailed,
        complexity_group,
        actionable_count,
        &advisory_summary,
    )?;
    Ok(Outcome::for_issues(options, actionable_count > 0))
}

fn complexity_group(code: &str) -> &'static str {
    if code == "complex-function" {
        "maintainability"
    } else {
        "correctness"
    }
}
