use std::collections::BTreeMap;
use std::path::Path;
use std::time::Instant;

use super::preparation::Scan;
use crate::analysis_cache::{AnalysisCache, FindingCacheInputs};
use crate::analysis_engine::{self, AnalysisOutput};
use crate::dependency_graph::DependencyGraph;
use crate::findings::Finding;
use crate::reporting::progress::AnalysisProgress;
use crate::source_analysis_context::SourceAnalysisContext;

pub(super) fn run(
    scan: &mut Scan<'_>,
    progress: &AnalysisProgress,
    stages: &mut BTreeMap<String, u128>,
) -> Result<Vec<Finding>, String> {
    let project = scan.project();
    let mut cache = AnalysisCache::new(scan.options, Path::new(&project.root)).with_finding_inputs(
        FindingCacheInputs::new(
            &scan.base_sources,
            &scan.selected.changed_paths,
            &scan.auxiliary,
        ),
    );
    let (graph, rust_sources) = if scan.plan.needs_graph() {
        progress.set_phase("Building dependency graph…");
        let started = Instant::now();
        let graph = cache.graph_with_sources(project);
        stages.insert("graph".to_owned(), started.elapsed().as_millis());
        graph
    } else {
        (DependencyGraph::default(), BTreeMap::new())
    };

    progress.set_phase(format!("Running rules… {} files", project.files.len()));
    let started = Instant::now();
    let command = scan.mode.cache_command();
    let family = match scan.plan.selected_rule() {
        Some(rule) => format!("command.{command}.only.{rule}"),
        None => format!("command.{command}"),
    };
    let findings = if let Some(findings) = cache.findings(project, &family) {
        findings
    } else {
        let output = run_rules(scan, &graph, rust_sources, &cache)?;
        cache.store_findings(project, &family, &output.findings);
        scan.selected.rule_family_durations_milliseconds = output.family_durations_milliseconds;
        scan.selected.analysis_profile = output.profile;
        output.findings
    };
    stages.insert("rules".to_owned(), started.elapsed().as_millis());
    scan.selected.metrics_cache_path = cache.metrics_path();
    scan.selected.graph_cache_hit = cache.graph_hit;
    scan.selected.findings_cache_hit = cache.findings_hit;
    Ok(findings)
}

fn run_rules(
    scan: &Scan<'_>,
    graph: &DependencyGraph,
    rust_sources: crate::dependency_graph::RustGraphSources,
    cache: &AnalysisCache<'_>,
) -> Result<AnalysisOutput, String> {
    let project = scan.project();
    let mut context = SourceAnalysisContext::with_graph_sources(
        &project.sources,
        &scan.base_sources,
        &scan.selected.changed_paths,
        scan.selected.changed_base_revision.is_some(),
        &scan.auxiliary,
        rust_sources,
    );
    if scan.plan.selected_rule().is_none() {
        context.file_cache = cache.file_cache(&project.config);
    }
    analysis_engine::analyze(
        project,
        &context,
        graph,
        &scan.plan,
        scan.options.verbose || scan.options.profile,
    )
}
