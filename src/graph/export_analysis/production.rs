use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::{finding, node};
use crate::findings::Finding;

// Local import name -> manifest key and declaration line.
pub(super) type Declarations = BTreeMap<String, (String, usize)>;

#[derive(Default)]
pub(super) struct Evidence<'a>(BTreeMap<(&'a str, &'a str, usize), BTreeSet<&'a str>>);

impl<'a> Evidence<'a> {
    pub(super) fn record(
        &mut self,
        manifest: &'a str,
        declarations: &'a Declarations,
        local: &str,
        path: &'a str,
    ) {
        if let Some((name, line)) = declarations.get(local) {
            self.0
                .entry((manifest, name, *line))
                .or_default()
                .insert(path);
        }
    }

    pub(super) fn findings(self) -> Vec<Finding> {
        self.0
            .into_iter()
            .filter_map(|((manifest, name, line), paths)| {
                let message = format!(
                    "Production code imports `{name}`, declared only as a development dependency"
                );
                let mut result = finding(
                    "dev-dependency-in-production",
                    manifest,
                    line,
                    &message,
                    "low",
                )?;
                result
                    .related_files
                    .extend(paths.into_iter().map(str::to_owned));
                Some(result)
            })
            .collect()
    }
}

fn relative<'a>(path: &'a str, manifest: &str) -> &'a str {
    manifest
        .rsplit_once('/')
        .and_then(|(root, _)| path.strip_prefix(root))
        .map_or(path, |tail| tail.trim_start_matches('/'))
}

pub(super) fn dart_path(path: &str, manifest: &str) -> bool {
    let file = relative(path, manifest);
    file.starts_with("lib/") || file.starts_with("bin/")
}

pub(super) fn rust_imports(
    path: &str,
    manifest: &str,
    source: &str,
    masked: &str,
    mut record: impl FnMut(&str, usize),
) {
    if !relative(path, manifest).starts_with("src/") {
        return;
    }
    static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?(?:use\s+(?:::)?|extern\s+crate\s+)([A-Za-z_]\w*)\b",
        )
        .unwrap()
    });
    let tests = crate::languages::rust::test_scopes::test_lines(source, masked);
    let production;
    let code = if tests.is_empty() {
        masked
    } else {
        production = crate::rust_rules::blank_test_lines(masked, &tests);
        &production
    };
    for import in IMPORT.captures_iter(code) {
        if let Some(name) = import.get(1) {
            record(name.as_str(), name.start());
        }
    }
}

pub(super) fn application_path(path: &str, manifest: &str) -> bool {
    let path = relative(path, manifest);
    let file = path.rsplit('/').next().unwrap_or(path);
    !file.contains(".config.")
        && !file.contains(".stories.")
        && !crate::function_sources::ambient_declaration_module(file)
        && match path.split_once('/') {
            Some((dir, _)) => matches!(dir, "src" | "app" | "lib" | "bin" | "server" | "pages"),
            None => matches!(
                file.split('.').next(),
                Some("main" | "app" | "index" | "server" | "cli")
            ),
        }
}

pub(super) fn node_declarations(package: &Value, text: &str) -> Declarations {
    let Some(dev) = package["devDependencies"].as_object() else {
        return Declarations::new();
    };
    let mut declarations = Declarations::new();
    for name in dev.keys() {
        if name.starts_with("@types/")
            || ["dependencies", "peerDependencies", "optionalDependencies"]
                .iter()
                .any(|section| package[section].get(name).is_some())
        {
            continue;
        }
        if let Some(line) = node::dependency_line(text, name) {
            declarations.insert(name.clone(), (name.clone(), line));
        }
    }
    declarations
}
