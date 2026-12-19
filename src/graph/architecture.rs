use std::collections::BTreeMap;

use crate::dependency_graph::DependencyGraph;

pub fn layer_for<'a>(source: &str, layers: &'a [String]) -> Option<&'a str> {
    let normalized = source.replace('\\', "/");
    let segments = normalized.split('/').collect::<Vec<_>>();
    for layer in layers {
        let pattern = layer.split('/').collect::<Vec<_>>();
        if pattern.len() == 1 && segments.contains(&pattern[0]) {
            return Some(layer);
        }
        if pattern.len() <= segments.len()
            && segments.windows(pattern.len()).any(|window| {
                window
                    .iter()
                    .zip(&pattern)
                    .all(|(segment, expected)| *expected == "*" || segment == expected)
            })
        {
            return Some(layer);
        }
    }
    None
}

// A layer edge may represent many imports. Pick a stable example by
// source path, then the earliest reference in that file, then target path.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct LayerEdge<'a> {
    pub source: &'a str,
    pub line: usize,
    pub target: &'a str,
}

pub(crate) type LayerEdges<'a> = BTreeMap<&'a str, BTreeMap<&'a str, LayerEdge<'a>>>;

pub(crate) fn layer_edges<'a>(graph: &'a DependencyGraph, layers: &'a [String]) -> LayerEdges<'a> {
    let mut edges = LayerEdges::new();
    for source in graph.nodes() {
        let Some(source_layer) = layer_for(source, layers) else {
            continue;
        };
        for target in graph.dependencies(source) {
            if let Some(target_layer) = layer_for(target, layers)
                && target_layer != source_layer
            {
                let edge = LayerEdge {
                    source,
                    line: graph.dependency_line(source, target),
                    target,
                };
                edges
                    .entry(source_layer)
                    .or_default()
                    .entry(target_layer)
                    .and_modify(|previous| *previous = (*previous).min(edge))
                    .or_insert(edge);
            }
        }
    }
    edges
}
