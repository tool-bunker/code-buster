use super::{RustGraphSources, basename, dirname, normalize_join, stem};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn rust_graph(
    sources: &RustGraphSources,
    sites: &mut super::ImportSites<'_>,
) -> super::Edges {
    let mut by_stem: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut module_files = BTreeSet::new();
    let mut files = Vec::with_capacity(sources.len());
    for (path, source) in sources {
        let name = stem(path);
        let module = if name == "mod" {
            basename(dirname(path))
        } else {
            name
        };
        by_stem.entry(module).or_default().push(path);
        // A parent may sort after its children. Discover both possible layouts
        // before selecting the right one for each file.
        let modules = rust_module_candidates(&source.code).collect::<Vec<_>>();
        for module in &modules {
            for named_module in [false, true] {
                module_files.extend(
                    resolve_rust_module(path, module.as_str(), sources, named_module)
                        .into_iter()
                        .flatten(),
                );
            }
        }
        files.push((path, source, modules));
    }
    files
        .into_iter()
        .map(|(path, source, modules)| {
            let named_module = module_files.contains(path);
            let mut dependencies = BTreeSet::new();
            let mut add = |target: String, offset| {
                dependencies.insert(sites.record(path, &target, offset));
            };
            for module in modules {
                resolve_rust_module(path, module.as_str(), sources, named_module)
                    .into_iter()
                    .flatten()
                    .for_each(|target| add(target, module.start()));
            }
            // Local bare imports are already covered by their mod declarations.
            // A same-named nested module elsewhere cannot prove a local import.
            for module in rust_use_candidates(&source.code) {
                if let Some(target) = resolve_rust_use(path, module.as_str(), &by_stem) {
                    add(target, module.start());
                }
            }
            (sites.paths.intern(path), dependencies)
        })
        .collect()
}

fn rust_module_candidates(code: &str) -> impl Iterator<Item = regex::Match<'_>> {
    RUST_MODULE
        .captures_iter(code)
        .filter_map(|capture| capture.get(1))
}

fn rust_use_candidates(code: &str) -> impl Iterator<Item = regex::Match<'_>> {
    RUST_USE
        .captures_iter(code)
        .filter_map(|capture| capture.get(1))
}

// Only explicit imports support file-level coupling claims. The graph
// also retains module declarations for reachability and cycle analysis.
pub(crate) fn rust_import_lines(masked: &str) -> BTreeSet<usize> {
    let mut previous = 0;
    let mut line = 1;
    rust_use_candidates(masked)
        .map(|name| {
            line += masked[previous..name.start()]
                .bytes()
                .filter(|&b| b == b'\n')
                .count();
            previous = name.start();
            line
        })
        .collect()
}

fn resolve_rust_module(
    path: &str,
    module: &str,
    known: &RustGraphSources,
    named_module: bool,
) -> [Option<String>; 2] {
    let base = if named_module && stem(path) != "mod" {
        path.strip_suffix(".rs").unwrap_or_else(|| dirname(path))
    } else {
        dirname(path)
    };
    [
        normalize_join(base, &format!("{module}.rs")),
        normalize_join(base, &format!("{module}/mod.rs")),
    ]
    .map(|candidate| (candidate != path && known.contains_key(&candidate)).then_some(candidate))
}

fn resolve_rust_use(
    path: &str,
    module: &str,
    by_stem: &BTreeMap<&str, Vec<&str>>,
) -> Option<String> {
    let crate_root = rust_crate_root(path);
    let mut owners = by_stem
        .get(module)?
        .iter()
        .copied()
        .filter(|owner| *owner != path && rust_crate_root(owner) == crate_root);
    let owner = owners.next()?;
    owners.next().is_none().then(|| owner.to_owned())
}

fn rust_crate_root(path: &str) -> &str {
    if path.starts_with("src/") {
        return "";
    }
    path.split_once("/src/")
        .map_or_else(|| dirname(path), |(root, _)| root)
}

static RUST_MODULE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;").unwrap()
});

static RUST_USE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?use\s+(?:(?:crate|self|super)::)+([A-Za-z_][A-Za-z0-9_]*)",
    )
    .unwrap()
});
