use std::collections::{BTreeMap, BTreeSet};

struct Frame<'a, I> {
    path: &'a str,
    targets: I,
    index: usize,
    low: usize,
    self_edge: bool,
}

// Tarjan's unresolved stack can outlive a DFS frame. Keep the two separate:
// a finished child can still belong to an ancestor's component.
#[derive(Default)]
struct Tarjan<'a> {
    // Missing means unseen, Some(index) means unresolved, None means assigned.
    indices: BTreeMap<&'a str, Option<usize>>,
    unresolved: Vec<&'a str>,
    components: Vec<BTreeSet<&'a str>>,
}

impl<'a> Tarjan<'a> {
    fn enter<I>(&mut self, path: &'a str, targets: I) -> Frame<'a, I> {
        let index = self.indices.len();
        self.indices.insert(path, Some(index));
        self.unresolved.push(path);
        Frame {
            path,
            targets,
            index,
            low: index,
            self_edge: false,
        }
    }

    fn finish(&mut self, root: &'a str, self_edge: bool) {
        // Most files are acyclic singletons. Avoid allocating a set for them.
        if !self_edge && self.unresolved.last() == Some(&root) {
            self.unresolved.pop();
            self.indices.insert(root, None);
            return;
        }
        let mut component = BTreeSet::new();
        while let Some(member) = self.unresolved.pop() {
            self.indices.insert(member, None);
            component.insert(member);
            if member == root {
                break;
            }
        }
        self.components.push(component);
    }

    fn traverse<I: Iterator<Item = &'a str>>(
        &mut self,
        root: &'a str,
        targets: &impl Fn(&'a str) -> I,
    ) {
        let mut frames = vec![self.enter(root, targets(root))];
        while let Some(frame) = frames.last_mut() {
            if let Some(target) = frame.targets.next() {
                frame.self_edge |= target == frame.path;
                match self.indices.get(target) {
                    None => frames.push(self.enter(target, targets(target))),
                    Some(Some(index)) => frame.low = frame.low.min(*index),
                    Some(None) => {}
                }
                continue;
            }
            if frame.low == frame.index {
                self.finish(frame.path, frame.self_edge);
            }
            let low = frame.low;
            frames.pop();
            if let Some(parent) = frames.last_mut() {
                parent.low = parent.low.min(low);
            }
        }
    }
}

// Components are returned in completion order. File diagnostics sort them
// by path, while Java package diagnostics retain that traversal order.
pub(crate) fn cyclic_components<'a, I: Iterator<Item = &'a str>>(
    roots: impl Iterator<Item = &'a str>,
    targets: impl Fn(&'a str) -> I,
) -> Vec<BTreeSet<&'a str>> {
    let mut tarjan = Tarjan::default();
    for node in roots {
        if !tarjan.indices.contains_key(node) {
            tarjan.traverse(node, &targets);
        }
    }
    tarjan.components
}

// Layer and Dart package rules report back edges, grouping cycles by
// their members rather than merging all cycles in a connected component.
pub(crate) fn visit_cycles<'a, I: Iterator<Item = &'a str>>(
    roots: impl Iterator<Item = &'a str>,
    targets: impl Fn(&'a str) -> I,
    mut emit: impl FnMut(&[&'a str]),
) {
    let mut visited = BTreeSet::new();
    let mut positions = BTreeMap::new();
    let mut emitted = BTreeSet::new();
    for root in roots {
        if !visited.insert(root) {
            continue;
        }
        let mut frames = vec![(root, targets(root))];
        positions.insert(root, 0);
        while let Some((node, remaining)) = frames.last_mut() {
            let Some(target) = remaining.next() else {
                positions.remove(*node);
                frames.pop();
                continue;
            };
            if let Some(&start) = positions.get(target) {
                let mut cycle = frames[start..]
                    .iter()
                    .map(|(name, _)| *name)
                    .collect::<Vec<_>>();
                let mut key = cycle.clone();
                key.sort_unstable();
                if emitted.insert(key) {
                    cycle.push(target);
                    emit(&cycle);
                }
            } else if visited.insert(target) {
                positions.insert(target, frames.len());
                frames.push((target, targets(target)));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::dead_analysis::cycle_findings;
    use super::*;
    use crate::architecture_graph::{LayerEdge, LayerEdges};
    use crate::dependency_graph::DependencyGraph;

    const DEPTH: usize = 12_000;

    #[test]
    fn deep_chain_and_ring_have_distinct_results() {
        let paths = (0..DEPTH).map(|i| format!("{i:05}.ts")).collect::<Vec<_>>();
        let mut edges = BTreeMap::new();
        let mut lines = BTreeMap::new();
        for pair in paths.windows(2) {
            edges.insert(pair[0].clone(), BTreeSet::from([pair[1].clone()]));
            lines.insert(pair[0].clone(), BTreeMap::from([(pair[1].clone(), 2)]));
        }
        let last = &paths[DEPTH - 1];
        edges.insert(last.clone(), BTreeSet::new());
        let chain = DependencyGraph::from_edges(edges.clone(), lines.clone(), BTreeMap::new());
        assert!(cycle_findings(&chain).is_empty());

        edges.insert(last.clone(), BTreeSet::from([paths[0].clone()]));
        lines.insert(last.clone(), BTreeMap::from([(paths[0].clone(), 3)]));
        let ring = DependencyGraph::from_edges(edges, lines, BTreeMap::new());
        let findings = cycle_findings(&ring);
        assert_eq!(findings.len(), 1);
        let trace = &findings[0].code_flow;
        assert_eq!(trace.len(), DEPTH);
        assert_eq!(trace[0].path, paths[0]);
        assert_eq!(trace[DEPTH - 1].path, *last);
        assert_eq!(trace[DEPTH - 1].line, 3);
    }

    #[test]
    fn component_keeps_siblings_and_omits_the_prefix_before_the_first_repeat() {
        // c finishes its DFS frame before b visits d. All four
        // still belong to the same component, while e is a separate sink.
        let mut edges = BTreeMap::new();
        let mut lines = BTreeMap::new();
        for (src, targets) in [
            ("a.js", vec!["b.js"]),
            ("b.js", vec!["c.js", "d.js"]),
            ("c.js", vec!["b.js"]),
            ("d.js", vec!["a.js", "b.js", "e.js"]),
            ("e.js", vec![]),
        ] {
            edges.insert(
                src.to_owned(),
                targets.iter().map(|&s| s.to_owned()).collect(),
            );
            lines.insert(
                src.to_owned(),
                targets.iter().map(|&s| (s.to_owned(), 1)).collect(),
            );
        }
        let graph = DependencyGraph::from_edges(edges, lines, BTreeMap::new());
        let findings = cycle_findings(&graph);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "b.js");
        assert_eq!(findings[0].related_files, ["a.js", "d.js"]);
        assert_eq!(
            findings[0].message,
            "circular dependency: b.js -> c.js -> b.js (4 modules in strongly connected component)"
        );
    }

    #[test]
    fn deep_layer_cycle_preserves_configured_start_and_closing_edge() {
        let layers = (0..DEPTH).map(|i| format!("layer{i}")).collect::<Vec<_>>();
        let mut edges = LayerEdges::new();
        for (source, target) in layers.iter().zip(layers.iter().cycle().skip(1)) {
            edges.entry(source).or_default().insert(
                target,
                LayerEdge {
                    source,
                    target,
                    line: 2,
                },
            );
        }
        let mut count = 0;
        visit_cycles(
            layers.iter().map(String::as_str),
            |layer| edges[layer].keys().copied(),
            |cycle| {
                assert_eq!(cycle.len(), DEPTH + 1);
                assert_eq!(cycle[0], layers[0]);
                assert_eq!(cycle[DEPTH - 1], layers[DEPTH - 1]);
                assert_eq!(cycle[DEPTH], layers[0]);
                count += 1;
            },
        );
        assert_eq!(count, 1);
    }
}
