mod cache;
mod csharp;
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
use dart::dart_graph;
pub(crate) use dart::{dart_directive_sites, dart_directive_uris};
use go::go_graph;
use javascript::javascript_graph;
pub(crate) use javascript::{
    javascript_binding_imports, javascript_namespace_imports, javascript_package_imports,
    javascript_re_export_offsets, javascript_specifiers, javascript_star_exports,
    local_script_target, mdx_imports, named_module_imports, named_script_imports,
    resolve_javascript_import,
};
use lua::lua_graph;
use mojo::mojo_graph;
use nim::nim_graph;
pub(crate) use nim::nim_import_labels;
use odin::odin_graph;
pub(crate) use python::mask_python_strings_and_comments;
use python::python_graph;
pub(crate) use python::python_source_with_markers;
pub(crate) use python::{python_import_labels, python_module_imports, python_module_resolver};
use regex::Regex;
use rust::rust_graph;
pub(crate) use rust::rust_import_lines;
use std::collections::{BTreeMap, BTreeSet, VecDeque, btree_map::Entry};
use std::path::Path;
use std::sync::{Arc, LazyLock};
use wren::wren_graph;

type LanguageSources<'a> = BTreeMap<String, &'a str>;

// Rust masks are only needed while building a fresh graph.
pub(crate) type RustGraphSources = BTreeMap<String, RustProductionSource>;

type Edges = BTreeMap<Arc<str>, BTreeSet<Arc<str>>>;
type DependencyLines = BTreeMap<Arc<str>, BTreeMap<Arc<str>, usize>>;
#[cfg(test)]
type OwnedLines = BTreeMap<String, BTreeMap<String, usize>>;

// Only the builder needs an index. The graph keeps the shared strings alive.
#[derive(Default)]
struct Paths(std::collections::HashSet<Arc<str>>);

impl Paths {
    fn intern(&mut self, path: &str) -> Arc<str> {
        if let Some(shared) = self.0.get(path) {
            return shared.clone();
        }
        let shared = Arc::<str>::from(path);
        self.0.insert(shared.clone());
        shared
    }
}

// A deferred reference can precede a load-time reference to the same file.
// Boundary checks use the first reference, cycles use the first load-time one.
#[derive(Default)]
struct ImportSites<'a> {
    paths: Paths,
    excluded: BTreeSet<&'a str>,
    layers: BTreeMap<&'a str, &'a str>,
    mvvm: bool,
    offsets: DependencyLines,
    cycle_offsets: DependencyLines,
}

impl<'a> ImportSites<'a> {
    fn new(selected: &BTreeSet<&'a str>, config: &'a crate::config::Config) -> Self {
        let layers = &config.architecture_layers;
        // The MVVM profile uses its own path patterns, independent of named layers.
        let mut sites = Self {
            mvvm: config.architecture_profile == "dart-mvvm",
            ..Self::default()
        };
        if layers.len() > 1 {
            for &path in selected {
                if let Some(layer) = crate::architecture_graph::layer_for(path, layers) {
                    sites.layers.insert(path, layer);
                }
            }
        }
        sites
    }

    fn record(&mut self, path: &str, target: &str, offset: usize) -> Arc<str> {
        self.record_import(path, target, offset, true)
    }

    fn record_import(&mut self, path: &str, target: &str, offset: usize, eager: bool) -> Arc<str> {
        let excluded = self.excluded.contains(target);
        let target = self.paths.intern(target);
        if eager && !excluded {
            record_first(
                &mut self.cycle_offsets,
                &mut self.paths,
                path,
                &target,
                offset,
            );
        }
        let crosses_layer = self.layers.get(path).is_some_and(|from| {
            self.layers
                .get(target.as_ref())
                .is_some_and(|to| from != to)
        });
        if self.mvvm || crosses_layer || excluded {
            record_first(&mut self.offsets, &mut self.paths, path, &target, offset);
        }
        target
    }

    fn into_lines(
        mut self,
        sources: &BTreeMap<String, String>,
    ) -> (DependencyLines, DependencyLines) {
        for (path, source) in sources {
            let sites = self.offsets.get_mut(path.as_str());
            let cycles = self.cycle_offsets.get_mut(path.as_str());
            if sites.is_none() && cycles.is_none() {
                continue;
            }
            let newlines = source
                .match_indices('\n')
                .map(|(index, _)| index)
                .collect::<Vec<_>>();
            for targets in sites.into_iter().chain(cycles) {
                for offset in targets.values_mut() {
                    *offset = 1 + newlines.partition_point(|newline| *newline < *offset);
                }
            }
        }
        (self.offsets, self.cycle_offsets)
    }
}

fn record_first(
    offsets: &mut DependencyLines,
    paths: &mut Paths,
    path: &str,
    target: &Arc<str>,
    offset: usize,
) {
    let targets = match offsets.get_mut(path) {
        Some(targets) => targets,
        None => offsets.entry(paths.intern(path)).or_default(),
    };
    if let Some(first) = targets.get_mut(target) {
        *first = (*first).min(offset);
    } else {
        targets.insert(target.clone(), offset);
    }
}

#[derive(Debug, Default)]
pub struct DependencyGraph {
    edges: Edges,
    cycle_edges: DependencyLines,
    dependency_lines: DependencyLines,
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
        let mut sites = ImportSites::new(&selected, &prepared.config);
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
        resolved.merge(owner_graph(
            by_language.get("csharp"),
            &CSHARP_TYPE,
            crate::csharp_rules::code_mask,
            &mut sites,
        ));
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
        resolved.merge(javascript_graph(&javascript, &mut sites));
        resolved.merge(go_graph(by_language.get("go"), &selected, &mut sites));
        resolved.merge(owner_graph(
            by_language.get("java"),
            &JAVA_TYPE,
            crate::trivial_wrappers::mask_comments_and_strings,
            &mut sites,
        ));
        resolved.merge(wren_graph(by_language.get("wren"), &mut sites));
        resolved.merge(lua_graph(by_language.get("lua"), &mut sites));

        resolved
            .edges
            .retain(|source, _| selected.contains(source.as_ref()));
        (resolved.dependency_lines, resolved.cycle_edges) = sites.into_lines(&prepared.sources);
        for targets in resolved.edges.values_mut() {
            targets.retain(|target| selected.contains(target.as_ref()));
        }
        (resolved, rust_sources)
    }

    #[cfg(test)]
    pub(crate) fn from_edges(
        edges: BTreeMap<String, BTreeSet<String>>,
        cycle_edges: OwnedLines,
        dependency_lines: OwnedLines,
    ) -> Self {
        let mut paths = Paths::default();
        let edges = edges
            .into_iter()
            .map(|(source, targets)| {
                (
                    paths.intern(&source),
                    targets
                        .into_iter()
                        .map(|target| paths.intern(&target))
                        .collect(),
                )
            })
            .collect();
        let mut lines = |map: OwnedLines| {
            map.into_iter()
                .map(|(source, targets)| {
                    (
                        paths.intern(&source),
                        targets
                            .into_iter()
                            .map(|(target, line)| (paths.intern(&target), line))
                            .collect(),
                    )
                })
                .collect()
        };
        Self {
            edges,
            cycle_edges: lines(cycle_edges),
            dependency_lines: lines(dependency_lines),
        }
    }

    pub fn nodes(&self) -> impl Iterator<Item = &str> {
        self.edges.keys().map(AsRef::as_ref)
    }

    pub fn dependencies(&self, source: &str) -> impl Iterator<Item = &str> {
        self.edges
            .get(source)
            .into_iter()
            .flatten()
            .map(AsRef::as_ref)
    }

    pub(crate) fn dependency_line(&self, source: &str, target: &str) -> usize {
        self.dependency_lines
            .get(source)
            .and_then(|targets| targets.get(target))
            .copied()
            .unwrap_or(1)
    }

    pub(crate) fn dependency_lines(&self) -> &DependencyLines {
        &self.dependency_lines
    }

    pub(crate) fn cycle_edges(&self) -> &DependencyLines {
        &self.cycle_edges
    }

    pub fn cycle_dependencies(&self, source: &str) -> impl Iterator<Item = &str> {
        self.cycle_edges
            .get(source)
            .into_iter()
            .flat_map(|targets| targets.keys())
            .map(AsRef::as_ref)
    }

    pub fn contains(&self, node: &str) -> bool {
        self.edges.contains_key(node)
    }
    pub fn default_roots(&self, configured: &[String]) -> Vec<&str> {
        let configured = configured
            .iter()
            .filter_map(|path| {
                self.edges
                    .get_key_value(path.as_str())
                    .map(|(path, _)| path.as_ref())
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
        let start = start.as_ref();
        let goal = goal.as_ref();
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

    fn merge(&mut self, other: Edges) {
        self.edges.extend(other);
    }
}

enum CppInclude<'a> {
    Local(regex::Match<'a>),
    System(&'a str),
}

pub(crate) fn cpp_local_include_labels(source: &str) -> impl Iterator<Item = &str> {
    cpp_includes(source).filter_map(|include| match include {
        CppInclude::Local(path) => Some(path.as_str()),
        CppInclude::System(_) => None,
    })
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

fn cpp_graph(sources: &LanguageSources<'_>, sites: &mut ImportSites<'_>) -> Edges {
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
                    dependencies.insert(sites.record(path, &candidate, offset));
                }
            }
            (sites.paths.intern(path), dependencies)
        })
        .collect()
}

fn owner_graph(
    sources: Option<&LanguageSources<'_>>,
    declarations: &Regex,
    mask: fn(&str) -> String,
    sites: &mut ImportSites<'_>,
) -> Edges {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let code = sources
        .iter()
        .map(|(path, source)| (path, mask(source)))
        .collect::<Vec<_>>();
    let mut owners = BTreeMap::new();
    let mut attributes = BTreeMap::new();
    for &(path, ref source) in &code {
        for declaration in declarations
            .captures_iter(source)
            .filter_map(|capture| capture.get(1))
        {
            owners.entry(declaration.as_str()).or_insert(path);
            if let Some(name) = csharp::attribute_name(path, declaration, source) {
                attributes.entry(name).or_insert(path);
            }
        }
    }
    code.iter()
        .map(|&(path, ref source)| {
            let references = csharp::References::collect(path, source);
            let dependencies = IDENTIFIER
                .find_iter(source)
                .filter_map(|token| {
                    if references.is_member(token.start()) {
                        return None;
                    }
                    let name = token.as_str();
                    let &owner = if references.is_attribute(token.start()) {
                        attributes.get(name).or_else(|| owners.get(name))
                    } else {
                        owners.get(name)
                    }?;
                    if owner == path {
                        return None;
                    }
                    Some(sites.record(path, owner, token.start()))
                })
                .collect();
            (sites.paths.intern(path), dependencies)
        })
        .collect()
}

pub(crate) fn normalize_join(base: &str, child: &str) -> String {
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
