use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::app::{CommandResult, Outcome};
use crate::architecture_graph;
use serde_json::json;

use crate::analysis_cache::AnalysisCache;
use crate::dependency_graph::{self, DependencyGraph};
use crate::discovery::prepare;
use crate::model::analysis::PreparedPreview;
use crate::options::{PreviewOptions, ReportFormat};

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct DisplayEdge {
    source: String,
    target: String,
}

pub fn execute(options: &PreviewOptions) -> CommandResult {
    let prepared = prepare(options)?;
    super::require_sources(&prepared, options)?;
    let mut cache = AnalysisCache::new(options, std::path::Path::new(&prepared.root));
    let graph = cache.graph(&prepared);
    match options.format {
        ReportFormat::Mermaid => {
            let output = if prepared.config.architecture_layers.is_empty() {
                dependency_mermaid(&graph)
            } else {
                architecture_mermaid(&graph, &prepared.config.architecture_layers)
            };
            super::write_report(options, |writer| write!(writer, "{output}"))?;
        }
        ReportFormat::Json => {
            let edges = display_edges(&prepared, &graph)
                .into_iter()
                .map(|edge| json!({"source": edge.source, "target": edge.target}))
                .collect::<Vec<_>>();
            let output = serde_json::to_string(&json!({
                "version": 1,
                "command": "graph",
                "root": prepared.root,
                "files": prepared.files.len(),
                "edges": edges,
            }))
            .map_err(|error| format!("failed to encode graph report: {error}"))?;
            super::write_report(options, |writer| writeln!(writer, "{output}"))?;
        }
        _ => {
            super::write_report(options, |writer| {
                writeln!(writer, "Code Buster graph: {} files", prepared.files.len())?;
                for edge in display_edges(&prepared, &graph) {
                    writeln!(writer, "{} -> {}", edge.source, edge.target)?;
                }
                Ok(())
            })?;
        }
    }
    Ok(Outcome::Success)
}

fn display_edges(prepared: &PreparedPreview, graph: &DependencyGraph) -> Vec<DisplayEdge> {
    let mut edges = Vec::new();
    for file in &prepared.files {
        let Some(source) = prepared.sources.get(&file.path) else {
            continue;
        };
        let path = &file.path;
        match file.language.as_str() {
            "dart" => append_labels(
                &mut edges,
                path,
                dependency_graph::dart_directive_uris(source),
            ),
            "cpp" => append_labels(
                &mut edges,
                path,
                dependency_graph::cpp_include_labels(source),
            ),
            "python" => append_labels(
                &mut edges,
                path,
                dependency_graph::python_import_labels(source),
            ),
            "nim" => append_labels(
                &mut edges,
                path,
                dependency_graph::nim_import_labels(source),
            ),
            "javascript" | "typescript" => append_labels(
                &mut edges,
                path,
                dependency_graph::javascript_specifiers(source),
            ),
            _ => append_labels(&mut edges, path, graph.dependencies(path)),
        }
    }
    edges.sort();
    edges
}

fn append_labels(
    edges: &mut Vec<DisplayEdge>,
    path: &str,
    targets: impl IntoIterator<Item = impl Into<String>>,
) {
    edges.extend(targets.into_iter().map(|target| DisplayEdge {
        source: path.to_owned(),
        target: target.into(),
    }));
}

fn dependency_mermaid(graph: &DependencyGraph) -> String {
    let mut output = String::from("flowchart LR\n");
    let mut identifiers = BTreeMap::new();
    for (index, node) in graph.nodes().enumerate() {
        identifiers.insert(node, index);
        let _ = writeln!(output, "  n{index}[\"{}\"]", node.replace('"', "&quot;"));
    }
    for (source, index) in &identifiers {
        for dependency in graph.dependencies(source) {
            if let Some(target) = identifiers.get(dependency) {
                let _ = writeln!(output, "  n{index} --> n{target}");
            }
        }
    }
    output
}

fn architecture_mermaid(graph: &DependencyGraph, layers: &[String]) -> String {
    let mut output = String::from("graph TD\n");
    for (source, targets) in architecture_graph::layer_edges(graph, layers) {
        for target in targets.keys() {
            let _ = writeln!(output, "  \"{source}\" --> \"{target}\"");
        }
    }
    output
}
