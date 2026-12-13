mod dart;
mod go;
mod javascript;
mod lua;
mod masking;
mod mojo;
mod nim;
mod odin;
mod python;
mod rust;
mod wren;

#[cfg(test)]
mod tests;

use crate::model::analysis::PreparedPreview;
use crate::rust_rules::RustProductionSource;
pub(crate) use dart::dart_directive_uris;
use dart::dart_graph;
use go::go_graph;
use javascript::javascript_graph;
pub(crate) use javascript::javascript_specifiers;
use lua::lua_graph;
use mojo::mojo_graph;
use nim::nim_graph;
pub(crate) use nim::nim_import_labels;
use odin::odin_graph;
pub(crate) use python::mask_python_strings_and_comments;
use python::python_graph;
pub(crate) use python::python_import_labels;
pub(crate) use python::python_source_with_comment_markers;
use regex::Regex;
use rust::rust_graph;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::path::Path;
use std::sync::LazyLock;
use wren::wren_graph;

type LanguageSources<'a> = BTreeMap<String, &'a str>;

// Only populated while building a fresh graph. Cached graphs contain edges alone.
pub(crate) type RustGraphSources = BTreeMap<String, RustProductionSource>;

pub(crate) type ExcludedImports = BTreeMap<String, BTreeMap<String, usize>>;

// Only excluded targets need a source location. Keep the earliest resolved
// token even when a resolver examines different import forms in separate passes.
#[derive(Default)]
struct ImportSites<'a> {
    excluded: BTreeSet<&'a str>,
    offsets: BTreeMap<String, BTreeMap<String, usize>>,
}

impl ImportSites<'_> {
    fn record(&mut self, path: &str, target: &str, offset: usize) {
        if self.excluded.contains(target) {
            self.offsets
                .entry(path.to_owned())
                .or_default()
                .entry(target.to_owned())
                .and_modify(|first| *first = (*first).min(offset))
                .or_insert(offset);
        }
    }

    fn into_lines(mut self, sources: &BTreeMap<String, String>) -> ExcludedImports {
        for (path, targets) in &mut self.offsets {
            let newlines = sources[path]
                .match_indices('\n')
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            for offset in targets.values_mut() {
                *offset = 1 + newlines.partition_point(|newline| *newline < *offset);
            }
        }
        self.offsets
    }
}

#[derive(Debug, Default)]
pub struct DependencyGraph {
    edges: BTreeMap<String, BTreeSet<String>>,
    cycle_edges: BTreeMap<String, BTreeSet<String>>,
    excluded_imports: ExcludedImports,
}

impl DependencyGraph {
    pub(crate) fn build(prepared: &PreparedPreview) -> (Self, RustGraphSources) {
        let selected = prepared
            .files
            .iter()
            .map(|file| file.path.as_str())
            .collect::<BTreeSet<_>>();
        let mut rust_sources = RustGraphSources::new();
        let mut by_language: BTreeMap<&str, LanguageSources<'_>> = BTreeMap::new();
        for file in &prepared.files {
            if let Some(source) = prepared.sources.get(&file.path) {
                if file.language == "rust" {
                    rust_sources.insert(file.path.clone(), RustProductionSource::new(source));
                    continue;
                }
                by_language
                    .entry(file.language.as_str())
                    .or_default()
                    .insert(file.path.clone(), source);
            }
        }
        let mut sites = ImportSites::default();
        for file in &prepared.excluded_source_files {
            sites.excluded.insert(&file.path);
            if file.language == "rust" {
                rust_sources.entry(file.path.clone()).or_default();
                continue;
            }
            by_language
                .entry(file.language.as_str())
                .or_default()
                .entry(file.path.clone())
                .or_default();
        }

        let mut resolved = Self::default();
        let mut cpp = by_language.remove("cpp").unwrap_or_default();
        cpp.append(&mut by_language.remove("objective-c").unwrap_or_default());
        resolved.merge(cpp_graph(&cpp, &mut sites));
        resolved.merge(owner_graph(by_language.get("csharp"), &CSHARP_TYPE));
        resolved.merge(dart_graph(
            by_language.get("dart"),
            Path::new(&prepared.root),
            &mut sites,
        ));
        resolved.merge(rust_graph(&rust_sources, &mut sites));
        rust_sources.retain(|path, _| selected.contains(path.as_str()));
        resolved.merge(mojo_graph(by_language.get("mojo"), &mut sites));
        resolved.merge(odin_graph(by_language.get("odin"), &mut sites));
        resolved.merge(nim_graph(by_language.get("nim"), &mut sites));
        resolved.merge(python_graph(by_language.get("python"), &mut sites));

        let mut javascript = by_language.remove("javascript").unwrap_or_default();
        javascript.append(&mut by_language.remove("typescript").unwrap_or_default());
        let (javascript_edges, javascript_cycle_edges) = javascript_graph(&javascript, &mut sites);
        resolved.merge_with_cycle_edges(javascript_edges, javascript_cycle_edges);
        resolved.merge(go_graph(by_language.get("go"), &selected, &mut sites));
        resolved.merge(owner_graph(by_language.get("java"), &JAVA_TYPE));
        resolved.merge(wren_graph(by_language.get("wren"), &mut sites));
        let (lua_edges, lua_cycle_edges) = lua_graph(by_language.get("lua"), &mut sites);
        resolved.merge_with_cycle_edges(lua_edges, lua_cycle_edges);

        resolved
            .edges
            .retain(|source, _| selected.contains(source.as_str()));
        resolved.excluded_imports = sites.into_lines(&prepared.sources);
        resolved
            .cycle_edges
            .retain(|source, _| selected.contains(source.as_str()));
        for targets in resolved
            .edges
            .values_mut()
            .chain(resolved.cycle_edges.values_mut())
        {
            targets.retain(|target| selected.contains(target.as_str()));
        }
        (resolved, rust_sources)
    }

    pub(crate) fn from_edges(
        edges: BTreeMap<String, BTreeSet<String>>,
        cycle_edges: BTreeMap<String, BTreeSet<String>>,
        excluded_imports: ExcludedImports,
    ) -> Self {
        Self {
            edges,
            cycle_edges,
            excluded_imports,
        }
    }

    pub fn nodes(&self) -> impl Iterator<Item = &str> {
        self.edges.keys().map(String::as_str)
    }

    pub fn dependencies(&self, source: &str) -> impl Iterator<Item = &str> {
        self.edges
            .get(source)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    pub(crate) fn excluded_imports(&self) -> &ExcludedImports {
        &self.excluded_imports
    }

    pub fn cycle_dependencies(&self, source: &str) -> impl Iterator<Item = &str> {
        self.cycle_edges
            .get(source)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    pub fn contains(&self, node: &str) -> bool {
        self.edges.contains_key(node)
    }
    pub fn default_roots(&self, configured: &[String]) -> Vec<&str> {
        let configured = configured
            .iter()
            .filter_map(|path| {
                self.edges
                    .get_key_value(path)
                    .map(|(path, _)| path.as_str())
            })
            .collect::<BTreeSet<_>>();
        if !configured.is_empty() {
            return configured.into_iter().collect();
        }
        let mains = self
            .nodes()
            .filter(|node| {
                let base = node.rsplit('/').next().unwrap_or(node);
                base.rsplit_once('.').map_or(base, |(stem, _)| stem) == "main"
            })
            .collect::<Vec<_>>();
        if mains.is_empty() {
            self.nodes().next().into_iter().collect()
        } else {
            mains
        }
    }

    pub fn shortest_path(&self, start: &str, goal: &str) -> Vec<String> {
        let (Some((start, _)), Some((goal, _))) = (
            self.edges.get_key_value(start),
            self.edges.get_key_value(goal),
        ) else {
            return Vec::new();
        };
        let start = start.as_str();
        let goal = goal.as_str();
        let mut pending = VecDeque::from([start]);
        let mut predecessor = BTreeMap::<&str, Option<&str>>::from([(start, None)]);
        while let Some(node) = pending.pop_front() {
            if node == goal {
                let mut path = Vec::new();
                let mut current = Some(goal);
                while let Some(value) = current {
                    path.push(value.to_owned());
                    current = predecessor[value];
                }
                path.reverse();
                return path;
            }
            for dependency in self.dependencies(node) {
                if let Entry::Vacant(entry) = predecessor.entry(dependency) {
                    entry.insert(Some(node));
                    pending.push_back(dependency);
                }
            }
        }
        Vec::new()
    }

    fn merge(&mut self, other: BTreeMap<String, BTreeSet<String>>) {
        self.cycle_edges.extend(other.clone());
        self.edges.extend(other);
    }

    fn merge_with_cycle_edges(
        &mut self,
        edges: BTreeMap<String, BTreeSet<String>>,
        cycle_edges: BTreeMap<String, BTreeSet<String>>,
    ) {
        self.edges.extend(edges);
        self.cycle_edges.extend(cycle_edges);
    }
}

enum CppInclude<'a> {
    Local(regex::Match<'a>),
    System(&'a str),
}

pub(crate) fn cpp_include_labels(source: &str) -> impl Iterator<Item = &str> {
    cpp_includes(source).map(|include| match include {
        CppInclude::Local(path) => path.as_str(),
        CppInclude::System(path) => path,
    })
}

fn cpp_includes(source: &str) -> impl Iterator<Item = CppInclude<'_>> {
    CPP_INCLUDE.captures_iter(source).filter_map(|capture| {
        if let Some(local) = capture.get(1) {
            Some(CppInclude::Local(local))
        } else {
            capture
                .get(2)
                .map(|system| CppInclude::System(system.as_str()))
        }
    })
}

fn cpp_graph(
    sources: &LanguageSources<'_>,
    sites: &mut ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    const EXTENSIONS: &[&str] = &[
        ".h", ".hh", ".hpp", ".c", ".cc", ".cpp", ".cxx", ".m", ".mm",
    ];
    sources
        .iter()
        .map(|(path, source)| {
            let mut dependencies = BTreeSet::new();
            for directive in cpp_includes(source) {
                let CppInclude::Local(include) = directive else {
                    continue;
                };
                let offset = include.start();
                let include = include.as_str();
                let relative = normalize_join(dirname(path), include);
                let mut candidates = vec![relative.clone(), include.to_owned()];
                if extension(&relative).is_empty() {
                    candidates.extend(
                        EXTENSIONS
                            .iter()
                            .map(|suffix| format!("{relative}{suffix}")),
                    );
                }
                if extension(include).is_empty() {
                    candidates.extend(EXTENSIONS.iter().map(|suffix| format!("{include}{suffix}")));
                }
                if let Some(candidate) = candidates
                    .into_iter()
                    .find(|value| sources.contains_key(value))
                    && candidate != *path
                {
                    sites.record(path, &candidate, offset);
                    dependencies.insert(candidate);
                }
            }
            (path.clone(), dependencies)
        })
        .collect()
}

fn owner_graph(
    sources: Option<&LanguageSources<'_>>,
    declarations: &Regex,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let mut owners = BTreeMap::new();
    for (path, source) in sources {
        for declaration in declarations
            .captures_iter(source)
            .filter_map(|capture| capture.get(1))
        {
            owners.entry(declaration.as_str()).or_insert(path);
        }
    }
    sources
        .iter()
        .map(|(path, source)| {
            let dependencies = IDENTIFIER
                .find_iter(source)
                .filter_map(|token| owners.get(token.as_str()))
                .copied()
                .filter(|owner| *owner != path)
                .cloned()
                .collect();
            (path.clone(), dependencies)
        })
        .collect()
}

fn normalize_join(base: &str, child: &str) -> String {
    normalize(if base.is_empty() || base == "." {
        child.to_owned()
    } else {
        format!("{base}/{child}")
    })
}

fn normalize(path: String) -> String {
    let mut parts = Vec::new();
    for part in path.replace('\\', "/").split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part.to_owned()),
        }
    }
    if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}

fn dirname(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or(".", |(directory, _)| directory)
}

fn basename(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

fn stem(path: &str) -> &str {
    basename(path)
        .rsplit_once('.')
        .map_or(basename(path), |(stem, _)| stem)
}

fn extension(path: &str) -> &str {
    basename(path)
        .rsplit_once('.')
        .map_or("", |(_, extension)| extension)
}

static CPP_INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*#\s*(?:include|import)\s*(?:"([^"\r\n]+)"|<([^>\r\n]+)>)"#).unwrap()
});

static CSHARP_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:public|internal|private|protected)\s+)?(?:(?:static|sealed|abstract|partial)\s+)*(?:class|interface|struct|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
});

static JAVA_TYPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)").unwrap()
});

static IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]*\b").unwrap());
