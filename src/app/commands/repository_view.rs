use std::path::Path;
use std::sync::LazyLock;

use crate::analysis_cache::AnalysisCache;
use crate::app::{CliError, CommandResult, Outcome};

use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};

use super::summary;
use crate::app::cli::RepositoryViewOptions;
use crate::config::{Config, absolute_root};
use crate::discovery::{SourceRole, TargetClassification, classify_target, prepare};
use crate::findings::Finding;
use crate::function_sources;
use crate::model::analysis::PreparedPreview;
use crate::options::ReportFormat;

#[derive(Serialize)]
struct RelatedReport<'a> {
    path: &'a str,
    depends_on: &'a [String],
    depended_on_by: &'a [String],
}

#[derive(Serialize)]
struct WhyReport<'a> {
    target: &'a str,
    reachable: bool,
    path: &'a [String],
}

#[derive(Serialize)]
struct PathReport<'a> {
    from: &'a str,
    to: &'a str,
    path: &'a [String],
}

fn print_excluded_inspection(
    options: &RepositoryViewOptions,
    path: &str,
    target: &TargetClassification,
) -> CommandResult {
    let TargetClassification {
        role,
        source: classification_source,
        matched,
    } = target;
    let classification = role.label();
    if matches!(options.common.format, ReportFormat::Json) {
        let mut report = json!({
            "path": path,
            "classification": classification,
            "classification_source": classification_source,
            "included": false,
            "reason": "excluded by the default production scope",
            "override": scope_override(classification),
        });
        if let Some(matched) = matched {
            report["matched"] = json!(matched);
        }
        let output = serde_json::to_string(&report)
            .map_err(|error| format!("failed to encode inspect report: {error}"))?;
        super::write_report(&options.common, |writer| writeln!(writer, "{output}"))
    } else {
        super::write_report(&options.common, |writer| {
            writeln!(writer, "path={path}")?;
            writeln!(writer, "classification={classification}")?;
            writeln!(writer, "classification_source={classification_source}")?;
            if let Some(pattern) = matched {
                writeln!(writer, "matched={pattern}")?;
            }
            writeln!(writer, "included=false")?;
            writeln!(writer, "reason=excluded by the default production scope")
        })
    }?;
    Ok(Outcome::Success)
}

fn scope_override(classification: &str) -> &'static str {
    match classification {
        "test" => "--include-tests",
        "example" => "--include-examples",
        "vendored" => "--include-vendored",
        _ => "--all",
    }
}

pub fn execute_inspect(options: &RepositoryViewOptions) -> CommandResult {
    let Some(target) = options.targets.first().filter(|target| !target.is_empty()) else {
        return Err(CliError::MissingTarget(
            "inspect requires a project-relative source path",
        ));
    };
    let normalized = normalize(target);
    let root = absolute_root(&options.common.root)?;
    let config = Config::load(root.clone(), &options.common)?;
    let classification = classify_target(&root, &normalized, &config)?;
    let included = !classification.role.excluded(&config);
    let target_path = root.join(normalized.replace('/', std::path::MAIN_SEPARATOR_STR));
    if target_path.is_file() && !included {
        return print_excluded_inspection(options, &normalized, &classification);
    }

    let run = summary::analyze(&options.common)?;
    let classification = if run.prepared.inferred_test_files.contains(&normalized) {
        TargetClassification {
            role: SourceRole::Test,
            source: "literal data imported only by tests",
            matched: None,
        }
    } else {
        classification
    };
    if classification.role.excluded(&config) {
        return print_excluded_inspection(options, &normalized, &classification);
    }
    let Some(source) = run.prepared.sources.get(&normalized) else {
        return Err(CliError::NotFound(format!(
            "target is not a discovered source file: {target}"
        )));
    };
    let mut findings = run
        .findings
        .iter()
        .filter(|finding| finding.path == normalized)
        .collect::<Vec<_>>();
    findings.sort_by_key(|finding| {
        !matches!(
            finding.code.as_str(),
            "tab-indent" | "trailing-whitespace" | "long-line"
        )
    });
    if matches!(options.common.format, ReportFormat::Json) {
        write_inspection_json(
            options,
            &run.prepared,
            &normalized,
            source,
            &classification,
            &findings,
        )?;
    } else {
        write_inspection_text(options, &classification, &findings)?;
    }
    Ok(Outcome::for_issues(&options.common, !findings.is_empty()))
}

fn write_inspection_json(
    options: &RepositoryViewOptions,
    prepared: &PreparedPreview,
    path: &str,
    source: &str,
    classification: &TargetClassification,
    findings: &[&Finding],
) -> Result<(), String> {
    let file = prepared
        .files
        .iter()
        .find(|file| file.path == path)
        .ok_or_else(|| format!("missing discovered file metadata for {path}"))?;
    let mut cache = AnalysisCache::new(&options.common, Path::new(&prepared.root));
    let graph = cache.graph(prepared);
    let mut imported_by = graph
        .nodes()
        .filter(|node| {
            graph
                .dependencies(node)
                .any(|dependency| dependency == path)
        })
        .collect::<Vec<_>>();
    imported_by.sort_unstable();
    let (imports, exports, functions) = if file.language == "dart" {
        dart_inspection(path, source)
    } else {
        (
            graph.dependencies(path).map(str::to_owned).collect(),
            Vec::new(),
            Vec::new(),
        )
    };
    let flags = findings
        .iter()
        .filter(|finding| finding.code == "feature-flag")
        .map(|finding| {
            finding
                .message
                .rsplit_once(": ")
                .map_or(finding.message.as_str(), |(_, value)| value)
        })
        .collect::<Vec<_>>();
    let finding_lines = findings
        .iter()
        .map(|finding| format!("{}:{} {}", finding.code, finding.line, finding.message))
        .collect::<Vec<_>>();
    let mut report = json!({
        "path": path,
        "classification": classification.role.label(),
        "classification_source": classification.source,
        "included": true,
        "language": file.language,
        "lines": source.split('\n').count(),
        "imports": imports,
        "imported_by": imported_by,
        "exports": exports,
        "flags": flags,
        "functions": functions,
        "findings": finding_lines,
    });
    if let Some(matched) = &classification.matched {
        report["matched"] = json!(matched);
    }
    let output = serde_json::to_string(&report)
        .map_err(|error| format!("failed to encode inspect report: {error}"))?;
    super::write_report(&options.common, |writer| writeln!(writer, "{output}"))
}

fn write_inspection_text(
    options: &RepositoryViewOptions,
    classification: &TargetClassification,
    findings: &[&Finding],
) -> Result<(), String> {
    super::write_report(&options.common, |writer| {
        writeln!(writer, "classification={}", classification.role.label())?;
        writeln!(writer, "classification_source={}", classification.source)?;
        if let Some(pattern) = &classification.matched {
            writeln!(writer, "matched={pattern}")?;
        }
        writeln!(writer, "included=true")?;
        writeln!(
            writer,
            "Code Buster inspect: 1 files, {} actionable findings",
            findings.len()
        )?;
        for finding in findings {
            write!(
                writer,
                "{} {} {}:{}",
                finding.severity.as_str(),
                finding.code,
                finding.path,
                finding.line
            )?;
            if finding.end_line > finding.line {
                write!(writer, "-{}", finding.end_line)?;
            }
            writeln!(writer, " {}", finding.message)?;
        }
        Ok(())
    })
}

fn dart_inspection(path: &str, source: &str) -> (Vec<String>, Vec<String>, Vec<Value>) {
    let imports = DART_DIRECTIVE
        .captures_iter(source)
        .filter_map(|captures| captures.get(1).map(|value| value.as_str().to_owned()))
        .collect();
    let exports = DART_PUBLIC_DECLARATION
        .captures_iter(source)
        .filter_map(|captures| captures.get(1).map(|value| value.as_str()))
        .filter(|name| !name.starts_with('_'))
        .map(str::to_owned)
        .collect();
    let functions = function_sources::extract(&std::collections::BTreeMap::from([(
        path.to_owned(),
        source.to_owned(),
    )]))
    .into_iter()
    .map(|function| json!({"name": function.name, "line": function.line}))
    .collect();
    (imports, exports, functions)
}

pub fn execute_related(options: &RepositoryViewOptions) -> CommandResult {
    let Some(target) = options.targets.first().filter(|target| !target.is_empty()) else {
        return Err(CliError::MissingTarget(
            "related requires a project-relative source path",
        ));
    };
    let normalized = normalize(target);
    let prepared = prepare(&options.common)?;
    let mut cache = AnalysisCache::new(&options.common, Path::new(&prepared.root));
    let graph = cache.graph(&prepared);
    if !graph.contains(&normalized) {
        return Err(CliError::NotFound(format!(
            "target is not a discovered source file: {target}"
        )));
    }

    let depends_on = graph
        .dependencies(&normalized)
        .map(str::to_owned)
        .collect::<Vec<_>>();
    let depended_on_by = graph
        .nodes()
        .filter(|node| {
            graph
                .dependencies(node)
                .any(|dependency| dependency == normalized)
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if matches!(options.common.format, ReportFormat::Json) {
        let output = serde_json::to_string(&RelatedReport {
            path: &normalized,
            depends_on: &depends_on,
            depended_on_by: &depended_on_by,
        })
        .map_err(|error| format!("failed to encode related report: {error}"))?;
        super::write_report(&options.common, |writer| writeln!(writer, "{output}"))?;
    } else {
        let mut related = depends_on
            .iter()
            .chain(&depended_on_by)
            .map(String::as_str)
            .collect::<Vec<_>>();
        related.sort_unstable();
        related.dedup();
        super::write_report(&options.common, |writer| {
            writeln!(writer, "Code Buster related: {normalized}")?;
            for path in related {
                writeln!(writer, "{path}")?;
            }
            Ok(())
        })?;
    }
    Ok(Outcome::Success)
}

pub fn execute_why(options: &RepositoryViewOptions) -> CommandResult {
    let Some(target) = options.targets.first().filter(|target| !target.is_empty()) else {
        return Err(CliError::MissingTarget(
            "why requires a project-relative source path",
        ));
    };
    let normalized = normalize(target);
    let prepared = prepare(&options.common)?;
    let mut cache = AnalysisCache::new(&options.common, Path::new(&prepared.root));
    let graph = cache.graph(&prepared);
    let mut selected = Vec::new();
    for root in graph.default_roots(&prepared.config.entry_points) {
        let candidate = graph.shortest_path(root, &normalized);
        if !candidate.is_empty() && (selected.is_empty() || candidate.len() < selected.len()) {
            selected = candidate;
        }
    }
    if selected.is_empty() {
        return Err(CliError::NotFound(format!(
            "no dependency path reaches: {target}"
        )));
    }

    if matches!(options.common.format, ReportFormat::Json) {
        let output = serde_json::to_string(&WhyReport {
            target: &normalized,
            reachable: true,
            path: &selected,
        })
        .map_err(|error| format!("failed to encode why report: {error}"))?;
        super::write_report(&options.common, |writer| writeln!(writer, "{output}"))?;
    } else {
        super::write_report(&options.common, |writer| {
            writeln!(writer, "{}", selected.join(" -> "))
        })?;
    }
    Ok(Outcome::Success)
}

pub fn execute_path(options: &RepositoryViewOptions) -> CommandResult {
    if options.targets.len() != 2 {
        return Err(CliError::MissingTarget(
            "path requires FROM and TO project-relative source paths",
        ));
    }
    let from = normalize(&options.targets[0]);
    let to = normalize(&options.targets[1]);
    let prepared = prepare(&options.common)?;
    let mut cache = AnalysisCache::new(&options.common, Path::new(&prepared.root));
    let graph = cache.graph(&prepared);
    let path = graph.shortest_path(&from, &to);
    if path.is_empty() {
        return Err(CliError::NotFound(format!(
            "no dependency path from {from} to {to}"
        )));
    }

    if matches!(options.common.format, ReportFormat::Json) {
        let output = serde_json::to_string(&PathReport {
            from: &from,
            to: &to,
            path: &path,
        })
        .map_err(|error| format!("failed to encode path report: {error}"))?;
        super::write_report(&options.common, |writer| writeln!(writer, "{output}"))?;
    } else {
        super::write_report(&options.common, |writer| {
            writeln!(writer, "{}", path.join(" -> "))
        })?;
    }
    Ok(Outcome::Success)
}

fn normalize(path: &str) -> String {
    path.replace('\\', "/")
}

static DART_DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*(?:import|export)\s+['"]([^'"]+)['"]"#)
        .expect("Dart directive regex must compile")
});
static DART_PUBLIC_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^(?:(?:abstract|base|final|interface|sealed)\s+)*(?:(?:class|enum|mixin|extension|typedef)\s+|(?:[A-Za-z]\w*(?:<[^>\r\n]+>)?\??|void)\s+)([A-Za-z]\w*)",
    )
    .expect("Dart public declaration regex must compile")
});
