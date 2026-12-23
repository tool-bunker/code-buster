use super::{PackagePrivacy, literal_path, package_path};
use crate::dead_analysis::compile_path_glob;
use crate::function_sources::ambient_declaration_module;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Default)]
pub(super) struct Outputs {
    sources: BTreeMap<String, String>,
    targets: BTreeMap<String, String>,
}

impl Outputs {
    pub(super) fn collect(
        privacy: &PackagePrivacy,
        manifests: &BTreeMap<String, String>,
        sources: &BTreeMap<String, String>,
    ) -> Self {
        let mut outputs = Self::default();
        for (root, config) in &privacy.configs {
            if !privacy.workspace.packages.contains_key(root)
                || !manifests.contains_key(&package_path(root, "tsconfig.json"))
            {
                continue;
            }
            if let Some(layout) = Layout::parse(config) {
                outputs.record(root, &layout, privacy, sources);
            }
        }
        outputs
    }

    fn record(
        &mut self,
        root: &str,
        layout: &Layout,
        privacy: &PackagePrivacy,
        sources: &BTreeMap<String, String>,
    ) {
        let prefix = package_path(root, &layout.input);
        let mut candidates = BTreeMap::new();
        for (path, _) in sources
            .range(prefix.clone()..)
            .take_while(|(path, _)| path.starts_with(&prefix))
        {
            let relative = path[root.len()..].trim_start_matches('/');
            let Some(output) = layout.output(relative) else {
                continue;
            };
            let target = package_path(root, &output);
            if sources.contains_key(&target) || !owned_pair(privacy, root, path, &target) {
                continue;
            }
            // A .ts and a .tsx can emit the same file. Never choose by scan order.
            candidates
                .entry(output)
                .and_modify(|source| *source = None)
                .or_insert(Some(path));
        }
        for (output, source) in candidates {
            if let Some(path) = source {
                self.sources
                    .insert(package_path(root, &output), path.clone());
                self.targets.insert(path.clone(), output);
            }
        }
    }

    pub(super) fn source(&self, path: &str) -> Option<&str> {
        self.sources.get(path).map(String::as_str)
    }

    pub(super) fn target(&self, path: &str) -> Option<&str> {
        self.targets.get(path).map(String::as_str)
    }
}

fn owned_pair(privacy: &PackagePrivacy, root: &str, path: &str, target: &str) -> bool {
    [path, target].iter().all(|file| {
        privacy
            .node_owner(file)
            .is_some_and(|(owner, _)| owner == root)
    })
}

struct Layout {
    input: String,
    output: String,
    preserve_jsx: bool,
    include: Option<Vec<Regex>>,
    exclude: Vec<Regex>,
}

impl Layout {
    fn parse(config: &Value) -> Option<Self> {
        let options = &config["compilerOptions"];
        if !mirrored_emit(config, options) {
            return None;
        }
        Some(Self {
            input: directory(options["rootDir"].as_str()?)?,
            output: directory(options["outDir"].as_str()?)?,
            preserve_jsx: options["jsx"] == "preserve",
            include: if config.get("include").is_some() {
                Some(patterns(&config["include"])?)
            } else {
                None
            },
            exclude: patterns(&config["exclude"])?,
        })
    }

    fn output(&self, path: &str) -> Option<String> {
        if ambient_declaration_module(path) || !self.includes(path) {
            return None;
        }
        let (stem, extension) = path.strip_prefix(&self.input)?.rsplit_once('.')?;
        let suffix = match extension {
            "tsx" if self.preserve_jsx => "jsx",
            "ts" | "tsx" => "js",
            "mts" => "mjs",
            "cts" => "cjs",
            _ => return None,
        };
        Some(format!("./{}{stem}.{suffix}", self.output))
    }

    fn includes(&self, path: &str) -> bool {
        !path.starts_with(&self.output)
            && !self.exclude.iter().any(|regex| regex.is_match(path))
            && self
                .include
                .as_ref()
                .is_none_or(|patterns| patterns.iter().any(|regex| regex.is_match(path)))
    }
}

fn mirrored_emit(config: &Value, options: &Value) -> bool {
    config.get("extends").is_none()
        && config.get("files").is_none()
        && options.get("outFile").is_none()
        && ["noEmit", "emitDeclarationOnly", "allowJs"]
            .iter()
            .all(|key| options.get(key).is_none_or(|value| value == false))
}

fn directory(path: &str) -> Option<String> {
    let path = path.trim_end_matches('/');
    if path == "." {
        return Some(String::new());
    }
    let path = path.strip_prefix("./").unwrap_or(path);
    literal_path(&format!("./{path}")).then(|| format!("{path}/"))
}

fn patterns(value: &Value) -> Option<Vec<Regex>> {
    if value.is_null() {
        return Some(Vec::new());
    }
    value
        .as_array()?
        .iter()
        .map(|pattern| {
            let pattern = pattern.as_str()?;
            let pattern = pattern
                .strip_prefix("./")
                .unwrap_or(pattern)
                .trim_end_matches('/');
            if pattern.starts_with("../") {
                return None;
            }
            let leaf = pattern.rsplit('/').next()?;
            if leaf.contains(['*', '?', '.']) {
                compile_path_glob(pattern)
            } else {
                compile_path_glob(&format!("{pattern}/**"))
            }
        })
        .collect()
}
