use super::{dirname, normalize_join};
use crate::languages::dart::comments::directive_source;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

pub(super) fn dart_graph(
    sources: Option<&super::LanguageSources<'_>>,
    root: &Path,
    sites: &mut super::ImportSites<'_>,
) -> super::Edges {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let packages = dart_packages(root, sources.keys());
    sources
        .iter()
        .map(|(path, source)| {
            let code = directive_source(source);
            let dependencies = dart_directives(&code)
                .filter_map(|(uri, offset)| {
                    if uri.starts_with("dart:") {
                        return None;
                    }
                    let candidate = if let Some(package_uri) = uri.strip_prefix("package:") {
                        let (package, relative) = package_uri.split_once('/')?;
                        normalize_join(packages.get(package)?, relative)
                    } else {
                        normalize_join(dirname(path), uri)
                    };
                    sources
                        .contains_key(&candidate)
                        .then_some(candidate)
                        .map(|target| sites.record(path, &target, offset))
                })
                .filter(|target| target.as_ref() != path)
                .collect();
            (sites.paths.intern(path), dependencies)
        })
        .collect()
}

pub(crate) fn dart_directive_uris(source: &str) -> Vec<&str> {
    dart_directives(&directive_source(source))
        .map(|(uri, start)| &source[start..start + uri.len()])
        .collect()
}

pub(crate) fn dart_directive_sites(source: &str) -> Vec<(&str, usize)> {
    dart_directives(&directive_source(source))
        .map(|(uri, start)| (&source[start..start + uri.len()], start))
        .collect()
}

fn dart_directives(source: &str) -> impl Iterator<Item = (&str, usize)> {
    DART_DIRECTIVE.find_iter(source).flat_map(|directive| {
        DART_URI
            .captures_iter(directive.as_str())
            .filter_map(move |capture| {
                capture
                    .get(1)
                    .map(|uri| (uri.as_str(), directive.start() + uri.start()))
            })
    })
}

fn dart_packages<'a>(
    root: &Path,
    paths: impl Iterator<Item = &'a String>,
) -> BTreeMap<String, String> {
    let mut roots = BTreeSet::new();
    for path in paths {
        let segments = path.split('/').collect::<Vec<_>>();
        if let Some(index) = segments
            .iter()
            .position(|segment| *segment == "lib" || *segment == "bin")
        {
            roots.insert(segments[..index].join("/"));
        }
    }
    let mut packages = BTreeMap::new();
    for package_root in roots {
        let pubspec = root.join(&package_root).join("pubspec.yaml");
        let Ok(source) = fs::read_to_string(pubspec) else {
            continue;
        };
        if let Some(capture) = PUBSPEC_NAME.captures(&source) {
            packages.insert(
                capture.get(1).unwrap().as_str().to_owned(),
                normalize_join(&package_root, "lib"),
            );
        }
    }
    packages
}

static DART_DIRECTIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?ms)^\s*(?:import|export|part)\s+.*?;").unwrap());

static DART_URI: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["']([^"']+)["']"#).unwrap());

static PUBSPEC_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^name:\s*([^\s#]+)").unwrap());
