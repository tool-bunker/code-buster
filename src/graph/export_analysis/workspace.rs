mod emit;

use super::node::{package_name, package_path};
use super::{NodePackagePrivacy, PackagePrivacy};
use crate::findings::Finding;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Default)]
pub(super) struct Workspace {
    names: BTreeMap<String, Option<String>>,
    dependencies: BTreeMap<String, BTreeSet<String>>,
    packages: BTreeMap<String, Exports>,
    outputs: emit::Outputs,
}

struct Exports {
    name: String,
    // Preserve blocked and ambiguous keys so broader patterns cannot claim them.
    targets: BTreeMap<String, Option<String>>,
}

impl Workspace {
    pub(super) fn record(&mut self, root: &str, package: &NodePackagePrivacy) {
        for deps in [&package.dependencies, &package.dev_dependencies] {
            for (name, value) in deps.as_object().into_iter().flatten() {
                if matches!(
                    value.as_str(),
                    Some("workspace:*" | "workspace:^" | "workspace:~")
                ) {
                    self.dependencies
                        .entry(root.to_owned())
                        .or_default()
                        .insert(name.clone());
                }
            }
        }
        let Some(name) = package.name.as_str().filter(|name| !name.is_empty()) else {
            return;
        };
        // Nested workspaces can repeat a package name. Never guess which one won.
        self.names
            .entry(name.to_owned())
            .and_modify(|owner| *owner = None)
            .or_insert_with(|| Some(root.to_owned()));
        if !package.exports.is_null() {
            self.packages
                .insert(root.to_owned(), Exports::new(name, &package.exports));
        }
    }
}

fn literal_path(value: &str) -> bool {
    value.strip_prefix("./").is_some_and(|path| {
        !path.contains(['*', '\\', '?', '#', '%'])
            && path
                .split('/')
                .all(|part| !matches!(part, "" | "." | ".." | "node_modules"))
    })
}

// Import and require reads share the same index. Do not select one branch
// based on the host running CB or on which files happened to be scanned.
fn runtime_target(value: &Value) -> Option<&str> {
    if let Some(path) = value.as_str() {
        return Some(path);
    }
    let conditions = value.as_object()?;
    if conditions.keys().any(|key| key.starts_with('.')) {
        return None;
    }
    let mut branches = conditions.iter().filter(|(key, value)| {
        !(key.as_str() == "types"
            && value
                .as_str()
                .is_some_and(crate::function_sources::ambient_declaration_module))
    });
    let target = runtime_target(branches.next()?.1)?;
    branches
        .all(|(_, branch)| runtime_target(branch) == Some(target))
        .then_some(target)
}

fn capture<'a>(pattern: &str, value: &'a str) -> Option<&'a str> {
    let (prefix, suffix) = pattern.split_once('*')?;
    let matched = value.strip_prefix(prefix)?.strip_suffix(suffix)?;
    (!matched.is_empty() && !suffix.contains('*')).then_some(matched)
}

impl Exports {
    fn new(name: &str, exports: &Value) -> Self {
        let mut targets = BTreeMap::new();
        if let Some(map) = exports
            .as_object()
            .filter(|map| map.keys().any(|key| key.starts_with('.')))
        {
            if map.keys().all(|key| key.starts_with('.')) {
                for (key, value) in map {
                    targets.insert(key.clone(), runtime_target(value).map(str::to_owned));
                }
            }
        } else {
            targets.insert(".".to_owned(), runtime_target(exports).map(str::to_owned));
        }
        Self {
            name: name.to_owned(),
            targets,
        }
    }

    fn resolve(&self, key: &str) -> Option<String> {
        if key != "." && !literal_path(key) {
            return None;
        }
        let path = if let Some(target) = self.targets.get(key) {
            target.clone()?
        } else {
            let (_, target, matched) = self
                .targets
                .iter()
                .filter_map(|(pattern, target)| Some((pattern, target, capture(pattern, key)?)))
                .max_by_key(|(pattern, _, _)| (pattern.find('*'), pattern.len()))?;
            target.as_ref()?.replacen('*', matched, 1)
        };
        literal_path(&path).then_some(path)
    }

    fn specifier(&self, file: &str) -> Option<String> {
        self.targets.iter().find_map(|(key, target)| {
            let target = target.as_ref()?;
            let subpath = if key.contains('*') {
                key.replacen('*', capture(target, file)?, 1)
            } else {
                if target != file {
                    return None;
                }
                key.clone()
            };
            // A narrower pattern or an explicit null may hide this file.
            (self.resolve(&subpath)? == file).then(|| format!("{}{}", self.name, &subpath[1..]))
        })
    }
}

impl PackagePrivacy {
    pub(super) fn index_outputs(
        &mut self,
        manifests: &BTreeMap<String, String>,
        sources: &BTreeMap<String, String>,
    ) {
        if self.javascript.is_empty() {
            return;
        }
        self.configs = super::imports::aliases(manifests);
        self.workspace.outputs = emit::Outputs::collect(self, manifests, sources);
    }

    pub(super) fn workspace_target(&self, path: &str, specifier: &str) -> Option<String> {
        let name = package_name(specifier);
        let root = self.workspace.names.get(name)?.as_ref()?;
        let (consumer, _) = self.node_owner(path)?;
        if !self.workspace.dependencies.get(consumer)?.contains(name) {
            return None;
        }
        let exports = self.workspace.packages.get(root)?;
        let target = exports.resolve(&format!(".{}", &specifier[name.len()..]))?;
        let path = package_path(root, &target);
        (self.node_owner(&path)?.0 == *root).then(|| {
            self.workspace
                .outputs
                .source(&path)
                .map(str::to_owned)
                .unwrap_or(path)
        })
    }

    // TypeScript can spell relative imports using the emitted extension.
    // Project from the importing file's output, staying inside its package.
    pub(super) fn emitted_relative(&self, path: &str, specifier: &str) -> Option<&str> {
        if !specifier.starts_with("./") && !specifier.starts_with("../") {
            return None;
        }
        let output = self.workspace.outputs.target(path)?;
        let (root, _) = self.node_owner(path)?;
        let file = package_path(root, output);
        let (directory, _) = file.rsplit_once('/')?;
        let target = crate::dependency_graph::normalize_join(directory, specifier);
        let source = self.workspace.outputs.source(&target)?;
        (self.node_owner(source)?.0 == *root).then_some(source)
    }

    fn exposed_as(&self, path: &str) -> Option<(&str, String, bool)> {
        let (root, _) = self.node_owner(path)?;
        let exports = self.workspace.packages.get(root)?;
        if self.workspace.names.get(&exports.name)?.as_ref()? != root {
            return None;
        }
        let relative = path.strip_prefix(root)?.trim_start_matches('/');
        if let Some(name) = exports.specifier(&format!("./{relative}")) {
            return Some((root, name, false));
        }
        let output = self.workspace.outputs.target(path)?;
        Some((root, exports.specifier(output)?, true))
    }

    pub(super) fn explain_entry(&self, finding: &mut Finding) {
        if let Some((root, specifier, compiled)) = self.exposed_as(&finding.path) {
            finding
                .related_files
                .push(package_path(root, "package.json"));
            if compiled {
                finding
                    .related_files
                    .push(package_path(root, "tsconfig.json"));
            }
            finding.suggestion = format!(
                "This module is exposed as `{specifier}`. Check package consumers before removing or privatizing this export."
            );
        }
    }
}
