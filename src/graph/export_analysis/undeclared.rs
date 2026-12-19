use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::Value;

use super::{finding, manifest_root};
use crate::findings::Finding;

#[derive(Default)]
pub(super) struct Evidence<'a> {
    imports: BTreeMap<(&'a str, String), BTreeMap<&'a str, usize>>,
}

impl<'a> Evidence<'a> {
    pub(super) fn record(&mut self, manifest: &'a str, name: &str, path: &'a str, offset: usize) {
        self.imports
            .entry((manifest, name.to_owned()))
            .or_default()
            .entry(path)
            .or_insert(offset);
    }

    pub(super) fn findings(self, sources: &BTreeMap<String, String>) -> Vec<Finding> {
        self.imports
            .into_iter()
            .filter_map(|((manifest, name), mut files)| {
                let (path, offset) = files.pop_first()?;
                let line = sources
                    .get(path)?
                    .get(..offset)?
                    .bytes()
                    .filter(|&b| b == b'\n')
                    .count()
                    + 1;
                let message =
                    format!("Production code imports `{name}` without declaring it in {manifest}");
                let mut result = finding("undeclared-dependency", path, line, &message, "low")?;
                result.related_files.push(manifest.to_owned());
                result
                    .related_files
                    .extend(files.into_keys().map(str::to_owned));
                Some(result)
            })
            .collect()
    }
}

pub(super) fn dart(lock: &str, manifest: &saphyr::MarkedYaml<'_>) -> BTreeSet<String> {
    let Some(document) = crate::model::yaml::load_one(lock) else {
        return BTreeSet::new();
    };
    let Some(packages) = document
        .data
        .as_mapping_get("packages")
        .and_then(|v| v.data.as_mapping())
    else {
        return BTreeSet::new();
    };
    let own = manifest
        .data
        .as_mapping_get("name")
        .and_then(|v| v.data.as_str());
    let declared = ["dependencies", "dev_dependencies", "dependency_overrides"]
        .map(|section| manifest.data.as_mapping_get(section));
    packages
        .iter()
        .filter_map(|(key, value)| {
            let kind = value.data.as_mapping_get("dependency")?.data.as_str()?;
            let name = key.data.as_str()?;
            (kind == "transitive"
                && own != Some(name)
                && !declared
                    .iter()
                    .flatten()
                    .any(|deps| deps.data.as_mapping_get(name).is_some()))
            .then(|| name.to_owned())
        })
        .collect()
}

#[derive(Deserialize)]
struct Lock {
    #[serde(rename = "lockfileVersion")]
    version: u32,
    packages: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
struct Entry {
    version: Option<String>,
    #[serde(default)]
    link: bool,
    #[serde(default, rename = "peerDependencies")]
    peers: BTreeMap<String, Value>,
}

#[derive(Default)]
pub(super) struct Npm {
    locks: BTreeMap<String, Lock>,
    aliases: BTreeMap<String, Vec<String>>,
}

impl Npm {
    pub(super) fn new(inputs: &BTreeMap<String, String>) -> Self {
        let mut index = Self::default();
        for (path, source) in inputs {
            if let Some(root) = manifest_root(path, "package-lock.json") {
                if let Ok(lock) = serde_json::from_str::<Lock>(source)
                    && matches!(lock.version, 2 | 3)
                {
                    index.locks.insert(root, lock);
                }
            } else if let Some(root) = manifest_root(path, "tsconfig.json")
                .or_else(|| manifest_root(path, "jsconfig.json"))
            {
                index
                    .aliases
                    .entry(root)
                    .or_default()
                    .extend(aliases(source));
            }
        }
        index
    }

    pub(super) fn missing(
        &self,
        manifest: &str,
        package: &Value,
        path: &str,
        specifier: &str,
        name: &str,
    ) -> bool {
        if self.locks.is_empty()
            || name.starts_with('.')
            || name.is_empty()
            || package["name"].as_str() == Some(name)
            || builtin(name)
            || [
                "dependencies",
                "devDependencies",
                "optionalDependencies",
                "peerDependencies",
            ]
            .iter()
            .any(|key| package[key].get(name).is_some())
        {
            return false;
        }
        let Some(root) = manifest.strip_suffix("package.json") else {
            return false;
        };
        self.installation(root.trim_end_matches('/'), name)
            .is_some()
            && !ancestors(path).any(|dir| {
                self.aliases.get(dir).is_some_and(|aliases| {
                    aliases.iter().any(|alias| matches_alias(alias, specifier))
                })
            })
    }

    pub(super) fn peers(&self, root: &str, name: &str) -> impl Iterator<Item = &str> {
        self.installation(root, name)
            .into_iter()
            .flat_map(|entry| entry.peers.keys().map(String::as_str))
    }

    fn installation(&self, root: &str, name: &str) -> Option<&Entry> {
        let (lock, member) = self.lock(root)?;
        let key = format!("node_modules/{name}");
        // Resolve first. A nearer link or incomplete entry shadows a hoisted version.
        std::iter::once(member)
            .chain(ancestors(member))
            .filter(|dir| !dir.is_empty())
            .find_map(|dir| lock.packages.get(&format!("{dir}/{key}")))
            .or_else(|| lock.packages.get(&key))
            .filter(|entry| !entry.link && entry.version.is_some())
    }

    fn lock<'a>(&self, root: &'a str) -> Option<(&Lock, &'a str)> {
        if let Some(lock) = self.locks.get(root) {
            return Some((lock, ""));
        }
        // An ancestor lock only owns a nested package when it lists the member.
        let (dir, lock) = ancestors(root).find_map(|dir| Some((dir, self.locks.get(dir)?)))?;
        let member = root.strip_prefix(dir)?.trim_start_matches('/');
        lock.packages.contains_key(member).then_some((lock, member))
    }
}

fn ancestors(path: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(path), |path| path.rsplit_once('/').map(|(dir, _)| dir))
        .skip(1)
        .chain(std::iter::once(""))
}

fn aliases(source: &str) -> Vec<String> {
    let code = crate::repository_policy_rules::strip_jsonc_comments(source);
    let Ok(config) = serde_json::from_str::<Value>(&code) else {
        return vec!["*".to_owned()];
    };
    config["compilerOptions"]["paths"]
        .as_object()
        .map(|paths| paths.keys().cloned().collect())
        .unwrap_or_default()
}

fn matches_alias(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        Some((head, tail)) => name.starts_with(head) && name.ends_with(tail),
        None => name == pattern,
    }
}

fn builtin(name: &str) -> bool {
    name.starts_with("node:")
        || matches!(
            name,
            "assert"
                | "async_hooks"
                | "buffer"
                | "child_process"
                | "cluster"
                | "console"
                | "constants"
                | "crypto"
                | "dgram"
                | "diagnostics_channel"
                | "dns"
                | "domain"
                | "events"
                | "fs"
                | "http"
                | "http2"
                | "https"
                | "module"
                | "net"
                | "os"
                | "path"
                | "perf_hooks"
                | "process"
                | "punycode"
                | "querystring"
                | "readline"
                | "repl"
                | "stream"
                | "string_decoder"
                | "sys"
                | "timers"
                | "tls"
                | "trace_events"
                | "tty"
                | "url"
                | "util"
                | "v8"
                | "vm"
                | "wasi"
                | "worker_threads"
                | "zlib"
        )
}
