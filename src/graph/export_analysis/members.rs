use super::{drizzle, imports};
use crate::dependency_graph::{
    javascript_namespace_imports, javascript_star_exports, resolve_javascript_import,
};
use regex::Regex;
use std::cell::LazyCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

#[derive(Clone, Copy)]
enum Read<'a> {
    Named(&'a str),
    Schema,
}

pub(super) fn references<'a>(
    sources: &'a BTreeMap<String, String>,
    masked: &'a BTreeMap<&str, String>,
    auxiliary: &'a BTreeMap<String, String>,
    tests: &'a BTreeMap<String, String>,
    privacy: &super::PackagePrivacy,
) -> BTreeMap<String, BTreeSet<&'a str>> {
    let scripts = LazyCell::new(|| {
        masked
            .keys()
            .filter(|path| !path.ends_with(".rs"))
            .map(|&path| (path.to_owned(), sources[path].as_str()))
            .collect()
    });

    let mut pending = Vec::new();
    let reads = namespace_reads(sources, masked).chain(
        imports::evidence(auxiliary, tests)
            .map(|(path, specifier, name)| (path, specifier, Read::Named(name))),
    );
    for (path, specifier, name) in reads {
        let target = if specifier.starts_with('.') {
            relative(&scripts, privacy, path, specifier)
        } else {
            imports::resolve(&privacy.configs, &scripts, path, specifier, privacy)
        };
        if let Some(target) = target {
            pending.push((target, name));
        }
    }
    if pending.is_empty() {
        return BTreeMap::new();
    }
    propagate(sources, masked, &scripts, pending, privacy)
}

fn relative<'s>(
    scripts: &'s BTreeMap<String, &str>,
    privacy: &super::PackagePrivacy,
    path: &str,
    specifier: &str,
) -> Option<&'s str> {
    let directory = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
    resolve_javascript_import(scripts, directory, specifier).or_else(|| {
        let source = privacy.emitted_relative(path, specifier)?;
        scripts.get_key_value(source).map(|(key, _)| key.as_str())
    })
}

fn namespace_reads<'a>(
    sources: &'a BTreeMap<String, String>,
    masked: &'a BTreeMap<&str, String>,
) -> impl Iterator<Item = (&'a str, &'a str, Read<'a>)> {
    masked
        .iter()
        .filter(|(path, code)| {
            !path.ends_with(".rs") && (code.contains('[') || code.contains("drizzle"))
        })
        .flat_map(|(&path, code)| {
            let source = &sources[path];
            let bindings = namespace_bindings(source, code);
            let input = if bindings.is_empty() {
                ""
            } else {
                source.as_str()
            };
            let literals = literal_reads(input, code).map(|(key, name)| (key, Read::Named(name)));
            let schemas = drizzle::schemas(source, code)
                .into_iter()
                .map(|key| (key, Read::Schema));
            literals.chain(schemas).filter_map(move |(binding, read)| {
                Some((path, bindings.get(binding).copied().flatten()?, read))
            })
        })
}

fn propagate<'a, 's>(
    sources: &BTreeMap<String, String>,
    masked: &'a BTreeMap<&str, String>,
    scripts: &'s BTreeMap<String, &str>,
    mut pending: Vec<(&'s str, Read<'a>)>,
    privacy: &super::PackagePrivacy,
) -> BTreeMap<String, BTreeSet<&'a str>> {
    let mut references = BTreeMap::<String, BTreeSet<_>>::new();
    // Propagate each (module, member) once, including through cyclic facades.
    let mut forwards = BTreeMap::new();
    let mut schemas = BTreeSet::new();
    while let Some((path, read)) = pending.pop() {
        let names = references.entry(path.to_owned()).or_default();
        match read {
            Read::Named(name) if names.insert(name) => {}
            Read::Schema if schemas.insert(path) => {
                names.extend(drizzle::registered(&sources[path], &masked[path]))
            }
            _ => continue,
        }
        let targets = forwards.entry(path).or_insert_with(|| {
            javascript_star_exports(&sources[path], &masked[path])
                .filter_map(|specifier| relative(scripts, privacy, path, specifier))
                .collect::<Vec<_>>()
        });
        pending.extend(targets.iter().map(|&target| (target, read)));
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
    if !bindings.is_empty() {
        // Accept a complete, immutable binding only. A call or property
        // access on a namespace can return an entirely different object.
        static ALIAS: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?m)\bconst\s+([\w$]+)\s*=\s*([\w$]+)[ \t]*(?:;|\r?$)").unwrap()
        });
        for alias in ALIAS.captures_iter(code) {
            let matched = alias.get(0).unwrap();
            if !matched.as_str().ends_with(';')
                && code[matched.end()..]
                    .trim_start()
                    .starts_with(['.', '?', '(', '['])
            {
                continue;
            }
            let name = alias.get(1).unwrap().as_str();
            let original = alias.get(2).unwrap().as_str();
            let target = bindings.get(original).copied().flatten();
            bindings
                .entry(name)
                .and_modify(|previous| *previous = None)
                .or_insert(target);
        }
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
