// Materialize the local settings before cache lookup. Both alias resolution
// and output mapping then use the same snapshot as the finding cache key.
use serde_json::{Map, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub(super) fn inherit(root: &Path, manifests: &mut BTreeMap<String, String>) {
    let mut parents = BTreeMap::new();
    for (name, source) in manifests {
        if !matches!(
            name.rsplit('/').next(),
            Some("tsconfig.json" | "jsconfig.json")
        ) || !source.contains("extends")
        {
            continue;
        }
        let Some(config) = parse(source) else {
            continue;
        };
        let Some(directory) = Path::new(name).parent() else {
            continue;
        };
        let mut chain = Chain {
            root,
            directory,
            parents: &mut parents,
            remaining: 32,
            options: Map::new(),
            files: Map::new(),
        };
        if chain.apply(directory, &config).is_some() {
            chain
                .files
                .insert("compilerOptions".into(), Value::Object(chain.options));
            *source = Value::Object(chain.files).to_string();
        }
    }
}

fn parse(source: &str) -> Option<Value> {
    let json = crate::repository_policy_rules::strip_jsonc_comments(source);
    if let Ok(value) = serde_json::from_str(&json) {
        return Some(value);
    }
    // JSONC allows trailing commas. Inspect only unquoted punctuation.
    let mask = crate::function_sources::mask_javascript_strings_and_comments(&json);
    let mut bytes = json.as_bytes().to_vec();
    for (index, _) in mask.match_indices(',') {
        if json[index + 1..].trim_start().starts_with(['}', ']']) {
            bytes[index] = b' ';
        }
    }
    serde_json::from_slice(&bytes).ok()
}

struct Chain<'a> {
    root: &'a Path,
    directory: &'a Path,
    parents: &'a mut BTreeMap<PathBuf, Value>,
    remaining: usize,
    options: Map<String, Value>,
    files: Map<String, Value>,
}

impl Chain<'_> {
    // Limit total visits, including repeated branches in cyclic or diamond graphs.
    fn apply(&mut self, directory: &Path, config: &Value) -> Option<()> {
        self.remaining = self.remaining.checked_sub(1)?;
        let object = config.as_object()?;
        if let Some(extends) = object.get("extends") {
            let bases = extends
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_else(|| std::slice::from_ref(extends));
            for base in bases {
                self.apply_parent(directory, base.as_str()?)?;
            }
        }
        if let Some(options) = object.get("compilerOptions") {
            for (key, value) in options.as_object()? {
                let setting = self.setting(directory, key, value.clone())?;
                self.options.insert(key.clone(), setting);
            }
        }
        for key in ["files", "include", "exclude"] {
            if let Some(value) = object.get(key) {
                let mut entries = value.as_array()?.clone();
                self.rebase_list(directory, &mut entries)?;
                self.files.insert(key.into(), Value::Array(entries));
            }
        }
        Some(())
    }

    fn apply_parent(&mut self, directory: &Path, name: &str) -> Option<()> {
        if !name.starts_with("./") && !name.starts_with("../") {
            return None;
        }
        let name = if name.ends_with(".json") {
            name.to_owned()
        } else {
            format!("{name}.json")
        };
        let path = local_path(directory, &name)?;
        if !self.parents.contains_key(&path) {
            let file = self.root.join(&path).canonicalize().ok()?;
            if !file.starts_with(self.root.canonicalize().ok()?) || !file.is_file() {
                return None;
            }
            self.parents
                .insert(path.clone(), parse(&fs::read_to_string(file).ok()?)?);
        }
        let base = self.parents.get(&path)?.clone();
        self.apply(path.parent()?, &base)
    }

    fn setting(&self, directory: &Path, key: &str, mut value: Value) -> Option<Value> {
        match key {
            "rootDir" | "outDir" => value = self.rebase(directory, value.as_str()?)?,
            "paths" => {
                for paths in value.as_object_mut()?.values_mut() {
                    self.rebase_list(directory, paths.as_array_mut()?)?;
                }
            }
            _ => {}
        }
        Some(value)
    }

    fn rebase_list(&self, directory: &Path, entries: &mut [Value]) -> Option<()> {
        for entry in entries {
            *entry = self.rebase(directory, entry.as_str()?)?;
        }
        Some(())
    }

    fn rebase(&self, directory: &Path, raw: &str) -> Option<Value> {
        let target = if let Some(suffix) = raw.strip_prefix("${configDir}/") {
            local_path(self.directory, suffix)?
        } else {
            local_path(directory, raw)?
        };
        let common = self
            .directory
            .ancestors()
            .find(|ancestor| target.starts_with(ancestor))?;
        let mut relative = PathBuf::new();
        for _ in self.directory.strip_prefix(common).ok()?.components() {
            relative.push("..");
        }
        relative.push(target.strip_prefix(common).ok()?);
        let text = relative.to_str()?.replace('\\', "/");
        Some(Value::String(if text.is_empty() {
            ".".into()
        } else {
            text
        }))
    }
}

fn local_path(directory: &Path, raw: &str) -> Option<PathBuf> {
    let mut path = directory.to_owned();
    for component in Path::new(raw).components() {
        match component {
            Component::Normal(name) => path.push(name),
            Component::CurDir => {}
            Component::ParentDir if path.pop() => {}
            _ => return None,
        }
    }
    Some(path)
}
