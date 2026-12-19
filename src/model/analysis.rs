//! Source inventory, diagnostics and timing data shared across analysis stages.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use super::config::Config;

pub(crate) fn is_tooling_source_path(source_path: &str) -> bool {
    std::path::Path::new(source_path)
        .components()
        .any(|component| {
            component.as_os_str().to_str().is_some_and(|segment| {
                matches!(segment, "devscripts" | "scripts" | "tools" | "tooling")
            })
        })
}

#[derive(Clone, Debug, Serialize)]
pub struct SourceFile {
    pub path: String,
    pub language: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct GeneratedProvenance {
    pub path: String,
    pub reason: String,
    pub source: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct ProcessingDiagnostic {
    pub code: &'static str,
    pub severity: &'static str,
    pub stage: &'static str,
    pub message: String,
    pub path: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChangedLineRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Debug)]
pub struct RulePackTiming {
    pub id: String,
    pub family: String,
    pub duration_microseconds: u128,
}

#[derive(Debug, Default)]
pub struct AnalysisProfile {
    pub rule_packs: Vec<RulePackTiming>,
    pub shared_durations_microseconds: BTreeMap<String, u128>,
    pub rule_durations_microseconds: BTreeMap<String, u128>,
}

#[derive(Debug)]
pub struct PreparedPreview {
    pub root: String,
    pub config: Config,
    pub files: Vec<SourceFile>,
    pub excluded_source_files: Vec<SourceFile>,
    pub sources: BTreeMap<String, String>,
    pub(crate) selected_test_files: BTreeSet<String>,
    pub(crate) inferred_test_files: BTreeSet<String>,
    pub coverage: BTreeMap<String, usize>,
    pub language_versions: BTreeMap<String, String>,
    pub generated_provenance: Vec<GeneratedProvenance>,
    pub changed_line_ranges: BTreeMap<String, Vec<ChangedLineRange>>,
    pub changed_paths: BTreeSet<String>,
    pub(crate) changed_base_revision: Option<String>,
    pub diagnostics: Vec<ProcessingDiagnostic>,
    pub(crate) metrics_cache_path: Option<std::path::PathBuf>,
    pub graph_cache_hit: bool,
    pub findings_cache_hit: bool,
    pub duration_milliseconds: u128,
    pub stage_durations_milliseconds: BTreeMap<String, u128>,
    pub rule_family_durations_milliseconds: BTreeMap<String, u128>,
    pub analysis_profile: AnalysisProfile,
    pub(crate) metadata_files: Vec<RepositoryMetadataFile>,
}

#[derive(Clone, Debug)]
pub struct RepositoryMetadataFile {
    pub relative: String,
    pub source: String,
}
