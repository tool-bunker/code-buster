use super::dirname;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

fn go_module(source: &str) -> Option<&str> {
    GO_MODULE.captures(source)?.get(1).map(|m| m.as_str())
}

fn go_imports<'a>(source: &'a str, module: &str) -> impl Iterator<Item = (&'a str, usize)> {
    crate::go_rules::import_paths(source)
        .into_iter()
        .filter_map(move |(path, offset)| {
            let suffix = path.strip_prefix(module)?;
            let directory = if suffix.is_empty() {
                "."
            } else {
                suffix.strip_prefix('/')?
            };
            Some((directory, offset))
        })
}

pub(super) fn go_graph(
    sources: Option<&super::LanguageSources<'_>>,
    selected: &BTreeSet<&str>,
    sites: &mut super::ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let module = sources.get("go.mod").copied().and_then(go_module);
    let mut by_directory: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in sources
        .keys()
        .filter(|path| path.ends_with(".go") && !path.ends_with("_test.go"))
    {
        by_directory.entry(dirname(path)).or_default().push(path);
    }
    // A package import alone cannot establish use of an excluded helper
    // alongside production files. Keep excluded-only packages as evidence.
    for targets in by_directory.values_mut() {
        if targets.iter().any(|target| selected.contains(target)) {
            targets.retain(|target| selected.contains(target));
        }
    }
    sources
        .iter()
        .filter(|(path, _)| path.ends_with(".go"))
        .map(|(path, source)| {
            let mut dependencies = BTreeSet::new();
            if let Some(module) = module {
                for (directory, offset) in go_imports(source, module) {
                    if let Some(targets) = by_directory.get(directory) {
                        dependencies.extend(
                            targets
                                .iter()
                                .copied()
                                .filter(|target| *target != path)
                                .inspect(|target| sites.record(path, target, offset))
                                .map(str::to_owned),
                        );
                    }
                }
            }
            (path.clone(), dependencies)
        })
        .collect()
}

static GO_MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^\s*module\s+(\S+)").unwrap());
