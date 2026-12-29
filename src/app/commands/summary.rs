mod execution;
mod metadata;
mod preparation;
mod report;
mod scope;

use std::collections::BTreeMap;
use std::time::Instant;

use crate::app::CommandResult;
use crate::findings::Finding;
use crate::model::analysis::PreparedPreview;
use crate::options::PreviewOptions;
use crate::reporting::progress::AnalysisProgress;

pub(crate) struct AnalysisRun {
    pub prepared: PreparedPreview,
    pub findings: Vec<Finding>,
    pub actionable_findings: Vec<Finding>,
    pub actionable_count: usize,
    pub advisory_summary: BTreeMap<String, usize>,
}

#[derive(Clone, Copy)]
enum Mode {
    Summary,
    Review,
    // Plans and actions use review scope but share the summary findings cache.
    ReviewWorkflow,
}

impl Mode {
    fn cache_command(self) -> &'static str {
        match self {
            Self::Summary | Self::ReviewWorkflow => "summary",
            Self::Review => "review",
        }
    }
}

pub fn execute(options: &PreviewOptions) -> CommandResult {
    report::write(options, analyze(options)?, "summary")
}

pub fn execute_review(options: &PreviewOptions) -> CommandResult {
    report::write(options, analyze_for(options, Mode::Review)?, "review")
}

pub(crate) fn analyze(options: &PreviewOptions) -> Result<AnalysisRun, String> {
    analyze_for(options, Mode::Summary)
}

pub(crate) fn analyze_review(options: &PreviewOptions) -> Result<AnalysisRun, String> {
    analyze_for(options, Mode::ReviewWorkflow)
}

fn analyze_for(options: &PreviewOptions, mode: Mode) -> Result<AnalysisRun, String> {
    let progress = AnalysisProgress::new(options);
    let started = Instant::now();
    let mut scan = preparation::prepare(options, mode, &progress)?;
    let mut stages = BTreeMap::new();
    stages.insert("preparation".to_owned(), started.elapsed().as_millis());

    let findings = execution::run(&mut scan, &progress, &mut stages)?;
    progress.set_phase("Preparing report…");
    let mut run = report::assemble(scan, findings, &mut stages)?;
    run.prepared.duration_milliseconds = started.elapsed().as_millis();
    run.prepared.stage_durations_milliseconds = stages;
    progress.finish();
    Ok(run)
}
