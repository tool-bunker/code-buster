//! Graph-local IDs index one shared path table. Line evidence can mention
//! excluded files, so the path table also contains paths outside the node set.
use super::{DependencyGraph, DependencyLines};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Arc;

type PathId = usize;
type LineRows = Vec<(PathId, Vec<(PathId, usize)>)>;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct GraphCache {
    schema_version: u64,
    kind: String,
    paths: Vec<Arc<str>>,
    edges: Vec<(PathId, Vec<PathId>)>,
    cycle_edges: LineRows,
    dependency_lines: LineRows,
}

#[derive(Default)]
struct PathTable<'a> {
    ids: HashMap<&'a str, PathId>,
    paths: Vec<Arc<str>>,
}

impl<'a> PathTable<'a> {
    fn id(&mut self, path: &'a Arc<str>) -> PathId {
        *self.ids.entry(path).or_insert_with(|| {
            self.paths.push(path.clone());
            self.paths.len() - 1
        })
    }

    fn lines(&mut self, lines: &'a DependencyLines) -> LineRows {
        lines
            .iter()
            .map(|(source, targets)| {
                let source = self.id(source);
                let targets = targets
                    .iter()
                    .map(|(target, &line)| (self.id(target), line))
                    .collect();
                (source, targets)
            })
            .collect()
    }
}

impl DependencyGraph {
    pub(crate) fn cache_entry(&self, schema_version: u64) -> impl Serialize {
        // IDs follow the ordered graph traversal, never hash table iteration.
        let mut table = PathTable::default();
        let edges = self
            .edges
            .iter()
            .map(|(source, targets)| {
                let source = table.id(source);
                let targets = targets.iter().map(|target| table.id(target)).collect();
                (source, targets)
            })
            .collect();
        GraphCache {
            schema_version,
            kind: "graph".to_owned(),
            edges,
            cycle_edges: table.lines(&self.cycle_edges),
            dependency_lines: table.lines(&self.dependency_lines),
            paths: table.paths,
        }
    }

    pub(crate) fn decode_cache(bytes: &[u8], schema: u64) -> Option<Self> {
        let cached: GraphCache = serde_json::from_slice(bytes).ok()?;
        let paths = cached.paths;
        if cached.schema_version != schema
            || cached.kind != "graph"
            || paths.iter().collect::<HashSet<_>>().len() != paths.len()
        {
            return None;
        }
        let mut edges = BTreeMap::new();
        for (source, targets) in cached.edges {
            let mut imports = BTreeSet::new();
            for target in targets {
                if !imports.insert(paths.get(target)?.clone()) {
                    return None;
                }
            }
            if edges.insert(paths.get(source)?.clone(), imports).is_some() {
                return None;
            }
        }
        Some(Self {
            edges,
            cycle_edges: decode_lines(&paths, cached.cycle_edges)?,
            dependency_lines: decode_lines(&paths, cached.dependency_lines)?,
        })
    }
}

fn decode_lines(paths: &[Arc<str>], rows: LineRows) -> Option<DependencyLines> {
    let mut lines = DependencyLines::new();
    for (source, targets) in rows {
        let mut sites = BTreeMap::new();
        for (target, line) in targets {
            if line == 0 || sites.insert(paths.get(target)?.clone(), line).is_some() {
                return None;
            }
        }
        if lines.insert(paths.get(source)?.clone(), sites).is_some() {
            return None;
        }
    }
    Some(lines)
}
