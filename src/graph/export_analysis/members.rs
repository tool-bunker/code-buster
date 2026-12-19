use crate::dependency_graph::{javascript_namespace_imports, resolve_javascript_import};
use regex::Regex;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn references<'a>(
    sources: &'a BTreeMap<String, String>,
    masked: &'a BTreeMap<&str, String>,
) -> BTreeMap<String, BTreeSet<&'a str>> {
    let scripts = LazyCell::new(|| {
        masked
            .keys()
            .filter(|path| !path.ends_with(".rs"))
            .map(|&path| (path.to_owned(), sources[path].as_str()))
            .collect()
    });
    let mut references = BTreeMap::<String, BTreeSet<_>>::new();
    for (&path, code) in masked {
        if path.ends_with(".rs") || !code.contains('[') {
            continue;
        }
        let source = &sources[path];
        let bindings = namespace_bindings(source, code);
        if bindings.is_empty() {
            continue;
        }
        let directory = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
        for (binding, name) in literal_reads(source, code) {
            if let Some(Some(specifier)) = bindings.get(binding)
                && let Some(target) = resolve_javascript_import(&scripts, directory, specifier)
            {
                references
                    .entry(target.to_owned())
                    .or_default()
                    .insert(name);
            }
        }
    }
    references
}

fn namespace_bindings<'a>(source: &'a str, code: &'a str) -> BTreeMap<&'a str, Option<&'a str>> {
    let mut bindings = BTreeMap::new();
    for (name, specifier) in javascript_namespace_imports(source, code) {
        // Different scopes can reuse a local name. Do not guess its owner.
        bindings
            .entry(name)
            .and_modify(|previous| {
                if *previous != Some(specifier) {
                    *previous = None;
                }
            })
            .or_insert(Some(specifier));
    }
    bindings
}

fn literal_reads<'a>(source: &'a str, masked: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    static READ: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"([\w$]+)\s*(?:\?\.\s*)?\[\s*(?:"([\w$]+)"|'([\w$]+)')\s*\]"#).unwrap()
    });
    READ.captures_iter(source).filter_map(|capture| {
        let binding = capture.get(1)?;
        // A string, comment or another object's property cannot establish a use.
        if masked.get(binding.range()) != Some(binding.as_str())
            || masked[..binding.start()].trim_end().ends_with('.')
        {
            return None;
        }
        Some((
            binding.as_str(),
            capture.get(2).or_else(|| capture.get(3))?.as_str(),
        ))
    })
}
