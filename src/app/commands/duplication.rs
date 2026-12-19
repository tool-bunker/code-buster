use std::path::Path;

use crate::advanced_duplication;
use crate::analysis_cache::AnalysisCache;
use crate::app::{CliError, CommandResult, Outcome};
use crate::dart_model_duplication;
use crate::discovery::prepare;
use crate::duplication;
use crate::finding_controls;
use crate::function_sources;
use crate::options::PreviewOptions;
use crate::report::{FindingReport, render};
use crate::sarif_ingestion;

pub fn execute(options: &PreviewOptions) -> CommandResult {
    execute_named(options, "duplication")
}

fn execute_named(options: &PreviewOptions, command: &'static str) -> CommandResult {
    let mut prepared = prepare(options)?;
    super::require_sources(&prepared, options)?;
    let mode = prepared.config.duplication_mode.as_str();
    if !matches!(mode, "exact" | "normalized" | "semantic") {
        return Err(CliError::Message(format!(
            "unsupported duplication mode: {mode}"
        )));
    }
    let mut cache = AnalysisCache::new(options, Path::new(&prepared.root));
    let family = format!("command.{command}");
    let mut findings = if let Some(findings) = cache.findings(&prepared, &family) {
        findings
    } else {
        let context =
            crate::source_analysis_context::SourceAnalysisContext::unmasked(&prepared.sources);
        let mut findings =
            duplication::exact_findings(&context, prepared.config.min_duplication_lines);
        if mode != "exact" {
            let functions = function_sources::extract_in_context(&context);
            findings.extend(advanced_duplication::near_duplicate_functions(
                &functions, &context,
            ));
            if mode == "semantic" {
                findings.extend(advanced_duplication::parallel_contract_implementations(
                    &functions,
                ));
            }
        }
        findings.extend(duplication::conditions::repeated_condition_findings(
            &context,
        ));
        if mode == "semantic" {
            findings.extend(dart_model_duplication::overlapping_models(
                &prepared.sources,
            ));
        }
        cache.store_findings(&prepared, &family, &findings);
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
        duplication_group,
    )?;
    let (detailed, actionable_count, advisory_summary) =
        finding_controls::detailed(controlled, options, duplication_group);
    let output = render(
        options.format.clone(),
        &FindingReport {
            command,
            prepared: &prepared,
            findings: &detailed,
            taxonomy_group: duplication_group,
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

fn duplication_group(code: &str) -> &'static str {
    if code == "near-duplicate-function" {
        "correctness"
    } else {
        "maintainability"
    }
}
