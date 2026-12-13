use std::collections::BTreeMap;
use std::path::Path;

use super::{Mode, metadata};
use crate::discovery;
use crate::engine::execution_plan::ExecutionPlan;
use crate::model::analysis::PreparedPreview;
use crate::options::PreviewOptions;
use crate::reporting::progress::AnalysisProgress;

pub(super) struct Scan<'a> {
    pub options: &'a PreviewOptions,
    pub mode: Mode,
    pub selected: PreparedPreview,
    full: Option<PreparedPreview>,
    pub plan: ExecutionPlan<'a>,
    pub base_sources: BTreeMap<String, String>,
    pub auxiliary: BTreeMap<String, String>,
}

impl Scan<'_> {
    // Changed-file reports still need the full project for cross-file rules and controls.
    pub fn project(&self) -> &PreparedPreview {
        self.full.as_ref().unwrap_or(&self.selected)
    }
}

pub(super) fn prepare<'a>(
    options: &'a PreviewOptions,
    mode: Mode,
    progress: &AnalysisProgress,
) -> Result<Scan<'a>, String> {
    let discovery::AnalysisScope { mut selected, full } = discovery::prepare_analysis(options)?;
    if full.is_some() {
        selected.config.changed_lines |= !matches!(mode, Mode::Summary);
    }
    let project = full.as_ref().unwrap_or(&selected);
    let plan = ExecutionPlan::new(
        options,
        &project.config,
        project.files.iter().map(|file| file.language.as_str()),
    );
    let base_sources = metadata::load_base_sources(
        Path::new(&selected.root),
        selected.changed_base_revision.as_deref(),
        &selected.changed_paths,
    );
    progress.set_phase("Loading project metadata…");
    let auxiliary = metadata::collect(options, &selected, project);
    Ok(Scan {
        options,
        mode,
        selected,
        full,
        plan,
        base_sources,
        auxiliary,
    })
}
