use super::{finding, is_script_path, is_source, posix_directory};
use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

fn peer_styles(peers: &[String]) -> Vec<(String, Vec<String>)> {
    let mut styles = Vec::<(String, Vec<String>)>::new();
    for peer in peers {
        let style = file_style(file_stem(peer));
        if let Some((_, paths)) = styles.iter_mut().find(|(name, _)| *name == style) {
            paths.push(peer.clone());
        } else {
            styles.push((style.to_owned(), vec![peer.clone()]));
        }
    }
    styles.sort_by_key(|entry| std::cmp::Reverse(entry.1.len()));
    styles
}

fn naming_peers(
    context: &SourceAnalysisContext<'_>,
) -> BTreeMap<(String, &'static str), Vec<String>> {
    let imported_python = imported_python_peers(context);
    let mut by_directory_and_role = BTreeMap::<(String, &'static str), Vec<String>>::new();
    for path in context.sources().keys().filter(|path| is_source(path)) {
        let role = peer_naming_role(context, path, &imported_python);
        // A proven source-derived test name is not an independent style vote.
        if matches!(role, "component-test" | "named-module-test") {
            continue;
        }
        by_directory_and_role
            .entry((posix_directory(path).to_owned(), role))
            .or_default()
            .push(path.clone());
    }
    by_directory_and_role
}

pub(super) fn inconsistent_peer_file_naming(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let role_names = [
        "index",
        "main",
        "benchmark",
        "mod",
        "rules",
        "types",
        "package-info",
        "module-info",
    ];
    let mut findings = Vec::new();
    for peers in naming_peers(context).values() {
        if peers.len() < 6 {
            continue;
        }
        let styles = peer_styles(peers);
        if styles[0].1.len() < 5 {
            continue;
        }
        for (style, paths) in styles.iter().skip(1) {
            if !is_naming_outlier(style, paths, &styles[0].0, &role_names) {
                continue;
            }
            if exported_symbol_matches_filename(context, &paths[0]) {
                continue;
            }
            findings.push(finding(
                "inconsistent-peer-file-naming",
                &paths[0],
                1,
                format!(
                    "file name is the lone `{style}` outlier among `{}` peers",
                    styles[0].0
                ),
                "high",
                styles[0].1.iter().take(3).cloned().collect(),
            ));
        }
    }
    findings
}

fn is_naming_outlier(
    style: &str,
    paths: &[String],
    dominant_style: &str,
    role_names: &[&str],
) -> bool {
    if paths.len() != 1 || role_names.contains(&file_stem(&paths[0])) {
        return false;
    }
    if style == "lowercase" && matches!(dominant_style, "camelCase" | "snake_case" | "kebab-case") {
        return false;
    }
    let stem = file_stem(&paths[0]);
    if dominant_style == "PascalCase"
        && stem.starts_with(|character: char| character.is_ascii_uppercase())
        && stem.contains('_')
    {
        return false;
    }
    dominant_style != "lowercase" || !matches!(style, "snake_case" | "kebab-case")
}

fn exported_symbol_matches_filename(context: &SourceAnalysisContext<'_>, path: &str) -> bool {
    let stem = file_stem(path);
    context.masked_lines(path).iter().any(|line| {
        EXPORTED_SCRIPT_DECLARATION
            .captures(line)
            .and_then(|captures| captures.name("name"))
            .is_some_and(|name| name.as_str() == stem)
    })
}

fn imported_python_peers(context: &SourceAnalysisContext<'_>) -> BTreeSet<String> {
    let mut imported = BTreeSet::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| path.ends_with(".py"))
    {
        let modules = context
            .masked_lines(path)
            .iter()
            .filter(|line| line.contains("import"))
            .filter_map(|line| {
                PYTHON_FROM_IMPORT
                    .captures(line)
                    .and_then(|captures| captures.name("name"))
                    .or_else(|| {
                        PYTHON_DIRECT_IMPORT
                            .captures(line)
                            .and_then(|captures| captures.name("names"))
                    })
            });
        for name in modules
            .flat_map(|names| names.as_str().split(','))
            .filter_map(|entry| entry.split_whitespace().next())
        {
            add_python_import_peer(context, &mut imported, path, name);
        }
    }
    imported
}

fn add_python_import_peer(
    context: &SourceAnalysisContext<'_>,
    imported: &mut BTreeSet<String>,
    path: &str,
    name: &str,
) {
    if !name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return;
    }
    let directory = posix_directory(path);
    let candidate = if directory.is_empty() {
        format!("{name}.py")
    } else {
        format!("{directory}/{name}.py")
    };
    if candidate != path && context.sources().contains_key(&candidate) {
        imported.insert(candidate);
    }
}

fn peer_naming_role(
    context: &SourceAnalysisContext<'_>,
    path: &str,
    imported_python: &BTreeSet<String>,
) -> &'static str {
    if imported_python.contains(path) {
        return "python-importable-module";
    }
    if is_localized_java_resource(path) {
        return "localized-resource";
    }
    if let Some(role) = native_file_role(path) {
        return role;
    }
    if let Some(role) = matching_test_source_naming_role(context, path) {
        return role;
    }
    let stem = file_stem(path);
    let jsx_component = matches!(path.rsplit_once('.'), Some((_, "tsx" | "jsx")))
        && !matches!(stem.rsplit_once('.'), Some((_, "test" | "spec")))
        && stem.chars().next().is_some_and(char::is_uppercase);
    if jsx_component {
        "component"
    } else if exported_symbol_matches_filename(context, path) {
        "named-module"
    } else {
        "module"
    }
}

fn matching_test_source_naming_role(
    context: &SourceAnalysisContext<'_>,
    path: &str,
) -> Option<&'static str> {
    let stem = file_stem(path);
    let test_base = stem
        .strip_suffix(".test")
        .or_else(|| stem.strip_suffix(".spec"))?;
    if !is_script_path(path) {
        return None;
    }
    let component_base = test_base.strip_suffix(".component");
    let base = component_base.unwrap_or(test_base);
    let source = context.sources().get(path)?;
    for source_name in crate::function_sources::javascript_relative_imports(source) {
        let Some(counterpart) =
            crate::function_sources::relative_javascript_module(path, source_name)
        else {
            continue;
        };
        if !context.sources().contains_key(&counterpart) {
            continue;
        }
        let Some(role) =
            imported_test_source_role(context, &counterpart, base, component_base.is_some())
        else {
            continue;
        };
        return Some(role);
    }
    None
}

fn imported_test_source_role(
    context: &SourceAnalysisContext<'_>,
    counterpart: &str,
    base: &str,
    component_test: bool,
) -> Option<&'static str> {
    let counterpart_stem = file_stem(counterpart);
    let component = counterpart.ends_with(".svelte")
        || (matches!(counterpart.rsplit_once('.'), Some((_, "tsx" | "jsx")))
            && counterpart_stem.starts_with(char::is_uppercase));
    match (counterpart_stem == base, component, component_test) {
        (true, true, _) => Some("component-test"),
        (false, true, true) if file_style(base) == file_style(counterpart_stem) => {
            // Component integration tests can name a feature rather than the
            // containing component; retain its naming family, not helper-module peers.
            Some("component-test")
        }
        (true, false, false)
            if is_script_path(counterpart)
                && exported_symbol_matches_filename(context, counterpart) =>
        {
            Some("named-module-test")
        }
        _ => None,
    }
}

fn native_file_role(path: &str) -> Option<&'static str> {
    let extension = path.rsplit_once('.')?.1.to_ascii_lowercase();
    if matches!(extension.as_str(), "h" | "hh" | "hpp" | "hxx" | "ipp") {
        Some("native-header")
    } else if matches!(extension.as_str(), "c" | "cc" | "cpp" | "cxx" | "m" | "mm") {
        Some("native-source")
    } else {
        None
    }
}

fn is_localized_java_resource(path: &str) -> bool {
    if !path.ends_with(".java") {
        return false;
    }
    let stem = file_stem(path);
    let Some((base, locale)) = stem.split_once('_') else {
        return false;
    };
    if !base.starts_with(|character: char| character.is_ascii_uppercase()) {
        return false;
    }
    let mut parts = locale.split('_');
    let Some(language) = parts.next() else {
        return false;
    };
    (2..=3).contains(&language.len())
        && language
            .chars()
            .all(|character| character.is_ascii_lowercase())
        && parts.all(|part| {
            (part.len() == 2 && part.chars().all(|character| character.is_ascii_uppercase()))
                || (part.len() == 3 && part.chars().all(|character| character.is_ascii_digit()))
        })
}

pub(super) fn file_stem(path: &str) -> &str {
    let basename = path.rsplit('/').next().unwrap_or(path);
    basename.rsplit_once('.').map_or(basename, |(stem, _)| stem)
}

fn file_style(name: &str) -> &'static str {
    if name.contains('_') {
        "snake_case"
    } else if name.contains('-') {
        "kebab-case"
    } else if name.starts_with(|character: char| character.is_ascii_uppercase()) {
        "PascalCase"
    } else if name.chars().any(|character| character.is_ascii_uppercase()) {
        "camelCase"
    } else {
        "lowercase"
    }
}

static EXPORTED_SCRIPT_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*export\s+(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:class|const|enum|function|interface|let|namespace|type|var)\s+(?P<name>[A-Za-z_$]\w*)\b",
    )
    .expect("exported script declaration regex must compile")
});

static PYTHON_FROM_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*from\s+\.?(?P<name>[A-Za-z_]\w*)\s+import\b").unwrap());

static PYTHON_DIRECT_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*import\s+(?P<names>[^#;]+)").unwrap());
