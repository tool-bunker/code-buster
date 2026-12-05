use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use super::super::{mask_html_comments, mask_html_raw_text};
use super::{
    MarkupTagScanner, SCRIPT_BINDING, SCRIPT_CLOSE, attributes, contains_identifier,
    expression_end, mask_javascript_strings_and_comments, native_void,
};
use crate::repository_policy_rules::strip_jsonc_comments;

/// Configuration is indexed once; import lookup never evaluates project code.
pub(in super::super) struct ComponentResolver {
    packages: BTreeMap<String, Package>,
    typescript: BTreeMap<String, Option<Vec<Mapping>>>,
    libraries: BTreeMap<String, Option<String>>,
}

struct Package {
    imports: Vec<Mapping>,
    kit: bool,
}

struct Mapping {
    key: String,
    target: Option<String>,
}

impl ComponentResolver {
    pub(in super::super) fn new(auxiliary: &BTreeMap<String, String>) -> Self {
        let mut packages = BTreeMap::new();
        let mut typescript = BTreeMap::new();
        let mut configs = BTreeMap::<String, Vec<&str>>::new();
        for (path, source) in auxiliary {
            let (directory, filename) = split_path(path);
            match filename {
                "package.json" => {
                    packages.insert(directory.to_owned(), package(directory, source));
                }
                "tsconfig.json" => {
                    typescript.insert(directory.to_owned(), typescript_paths(directory, source));
                }
                "svelte.config.js" | "svelte.config.mjs" | "svelte.config.cjs"
                | "svelte.config.ts" => {
                    configs
                        .entry(directory.to_owned())
                        .or_default()
                        .push(source);
                }
                _ => {}
            }
        }
        let libraries = configs
            .into_iter()
            .map(|(directory, sources)| {
                let library = (sources.len() == 1)
                    .then(|| library_directory(&directory, sources[0]))
                    .flatten();
                (directory, library)
            })
            .collect();
        Self {
            packages,
            typescript,
            libraries,
        }
    }

    pub(in super::super) fn resolve(&self, path: &str, specifier: &str) -> Option<String> {
        if !plain_path(specifier) {
            return None;
        }
        let (directory, _) = split_path(path);
        if specifier.starts_with("./") || specifier.starts_with("../") {
            return normalize(directory, specifier).filter(|target| target.ends_with(".svelte"));
        }
        let owner = ancestors(directory).find_map(|directory| {
            self.packages
                .get(directory)
                .map(|package| (directory, package))
        });
        let boundary = owner.map_or("", |(directory, _)| directory);
        if specifier.starts_with('#') {
            return owner
                .and_then(|(_, package)| lookup(&package.imports, specifier).flatten())
                .filter(|target| {
                    !target
                        .split('/')
                        .any(|part| part.eq_ignore_ascii_case("node_modules"))
                });
        }
        let paths = ancestors(directory)
            .take_while(|directory| within(directory, boundary))
            .find_map(|directory| self.typescript.get(directory));
        // A malformed nearest tsconfig cannot safely inherit ancestor aliases.
        if paths.is_some_and(Option::is_none) {
            return None;
        }
        let explicit = paths
            .and_then(|paths| paths.as_ref())
            .and_then(|paths| lookup(paths, specifier));
        let framework = owner.filter(|(_, package)| package.kit).and_then(|_| {
            ancestors(directory)
                .take_while(|directory| within(directory, boundary))
                .find_map(|directory| self.libraries.get(directory))
        });
        if framework.is_some_and(Option::is_none) {
            return None;
        }
        if !specifier.starts_with("$lib/") {
            return explicit.flatten();
        }
        let library = framework
            .and_then(|library| library.as_ref())
            .and_then(|library| normalize(library, &specifier[5..]))
            .filter(|target| target.ends_with(".svelte"));
        match explicit {
            Some(explicit) => {
                // Conflicting TS and framework aliases do not prove a provider identity.
                if library
                    .as_ref()
                    .is_some_and(|library| Some(library) != explicit.as_ref())
                {
                    None
                } else {
                    explicit
                }
            }
            None => library,
        }
    }
}

fn package(directory: &str, source: &str) -> Package {
    let document = json_document(source, false);
    let imports = document
        .as_ref()
        .and_then(|document| document.get("imports"))
        .and_then(Value::as_object)
        .map(|imports| {
            imports
                .iter()
                .filter(|(key, _)| key.len() > 1 && key.starts_with('#') && !key.starts_with("#/"))
                .map(|(key, value)| Mapping {
                    key: key.clone(),
                    target: value.as_str().and_then(|target| {
                        (target.starts_with("./")
                            && !target[2..]
                                .split('/')
                                .any(|part| matches!(part, "." | ".." | "node_modules")))
                        .then(|| normalize(directory, target))
                        .flatten()
                    }),
                })
                .collect()
        })
        .unwrap_or_default();
    let kit = document.as_ref().is_some_and(|document| {
        ["dependencies", "devDependencies"].iter().any(|key| {
            document
                .get(key)
                .and_then(|dependencies| dependencies.get("@sveltejs/kit"))
                .and_then(Value::as_str)
                .is_some_and(|version| !version.trim().is_empty())
        })
    });
    Package { imports, kit }
}

fn typescript_paths(directory: &str, source: &str) -> Option<Vec<Mapping>> {
    let document = json_document(source, true)?;
    // Unknown inheritance can change resolution even when paths/baseUrl are local
    // (for example through moduleSuffixes). Only Kit's generated parent is known.
    if !inherited_paths_are_known(&document) {
        return None;
    }
    let Some(options) = document.get("compilerOptions") else {
        return Some(Vec::new());
    };
    let options = options.as_object()?;
    let Some(paths) = options.get("paths") else {
        return Some(Vec::new());
    };
    let paths = paths.as_object()?;
    if options.contains_key("moduleSuffixes") || options.contains_key("rootDirs") {
        return None;
    }
    let base = match options.get("baseUrl") {
        Some(value) => normalize(directory, value.as_str()?)?,
        None if document.get("extends").is_none() => directory.to_owned(),
        None => return None,
    };
    Some(
        paths
            .iter()
            .map(|(key, targets)| Mapping {
                key: key.clone(),
                target: targets
                    .as_array()
                    .filter(|targets| targets.len() == 1)
                    .and_then(|targets| targets[0].as_str())
                    .and_then(|target| normalize(&base, target)),
            })
            .collect(),
    )
}

fn inherited_paths_are_known(document: &Value) -> bool {
    document
        .get("extends")
        .is_none_or(|value| value.as_str() == Some("./.svelte-kit/tsconfig.json"))
}

fn json_document(source: &str, jsonc: bool) -> Option<Value> {
    let mut source = if jsonc {
        Cow::Owned(strip_jsonc_comments(source))
    } else {
        Cow::Borrowed(source)
    };
    if jsonc {
        let active = mask_javascript_strings_and_comments(&source);
        let mut bytes = source.into_owned().into_bytes();
        for (index, byte) in active.bytes().enumerate() {
            if byte == b','
                && bytes[index + 1..]
                    .iter()
                    .copied()
                    .find(|byte| !byte.is_ascii_whitespace())
                    .is_some_and(|byte| matches!(byte, b'}' | b']'))
            {
                bytes[index] = b' ';
            }
        }
        source = Cow::Owned(String::from_utf8(bytes).ok()?);
    }
    // Serde's Value otherwise silently accepts duplicate object keys.
    unique_json_keys(&source)?;
    serde_json::from_str(&source).ok()
}

fn unique_json_keys(source: &str) -> Option<()> {
    let active = mask_javascript_strings_and_comments(source);
    for (open, byte) in active.bytes().enumerate() {
        if byte == b'{' {
            let end = expression_end(source, open)?;
            properties(&source[open..end])?;
        }
    }
    Some(())
}

fn library_directory(directory: &str, source: &str) -> Option<String> {
    let source = strip_jsonc_comments(source);
    let source = source.as_str();
    let active = mask_javascript_strings_and_comments(source);
    let exports = DEFAULT_EXPORT.find_iter(&active).collect::<Vec<_>>();
    if exports.len() != 1 {
        return None;
    }
    let export = exports[0];
    let prefix = &active[..export.start()];
    let mut stack = Vec::new();
    for byte in prefix.bytes() {
        match byte {
            b'{' | b'[' | b'(' => stack.push(byte),
            b'}' | b']' | b')' => {
                if stack.pop()?
                    != match byte {
                        b'}' => b'{',
                        b']' => b'[',
                        _ => b'(',
                    }
                {
                    return None;
                }
            }
            _ => {}
        }
    }
    if !stack.is_empty()
        || export.as_str().starts_with("module")
            && !prefix.trim().is_empty()
            && !prefix.trim_end().ends_with([';', '}'])
    {
        return None;
    }
    let expression = source[export.end()..].trim();
    let object = if expression.starts_with('{') {
        let end = expression_end(expression, 0)?;
        if !statement_end(&expression[end..]) {
            return None;
        }
        &expression[..end]
    } else {
        let name = expression.trim_end_matches(';').trim();
        if !identifier(name) {
            return None;
        }
        let declarations = CONFIG_BINDING
            .captures_iter(&active[..export.start()])
            .filter(|capture| {
                capture
                    .get(1)
                    .is_some_and(|binding| binding.as_str() == name)
            })
            .collect::<Vec<_>>();
        if declarations.len() != 1 {
            return None;
        }
        let declaration = declarations[0].get(0)?;
        let remaining = &source[declaration.end()..export.start()];
        let start = remaining.len() - remaining.trim_start().len();
        if !remaining[start..].starts_with('{') {
            return None;
        }
        let end = expression_end(remaining, start)?;
        if !statement_end(&strip_jsonc_comments(&remaining[end..])) {
            return None;
        }
        &remaining[start..end]
    };
    let config = properties(object)?;
    let library = if let Some(kit) = config.get("kit") {
        let kit = properties(kit)?;
        // An unevaluated Kit alias object may override $lib.
        if kit.contains_key("alias") {
            return None;
        }
        if let Some(files) = kit.get("files") {
            let files = properties(files)?;
            match files.get("lib") {
                Some(library) => literal(library)?,
                None => "src/lib",
            }
        } else {
            "src/lib"
        }
    } else {
        "src/lib"
    };
    normalize(directory, library)
}

// Only literal property keys are accepted at the configuration levels that can
// change resolution. Values of unrelated options (adapter calls, version
// callbacks, etc.) need not be evaluated.
fn properties(source: &str) -> Option<BTreeMap<&str, &str>> {
    let source = source.trim();
    if !source.starts_with('{') || expression_end(source, 0)? != source.len() {
        return None;
    }
    let body = &source[1..source.len() - 1];
    let active = mask_javascript_strings_and_comments(body);
    let mut stack = Vec::new();
    let mut start = 0;
    let mut ranges = Vec::new();
    for (index, byte) in active.bytes().enumerate() {
        match byte {
            b'{' | b'[' | b'(' => stack.push(byte),
            b'}' | b']' | b')' => {
                if stack.pop()?
                    != match byte {
                        b'}' => b'{',
                        b']' => b'[',
                        _ => b'(',
                    }
                {
                    return None;
                }
            }
            b',' if stack.is_empty() => {
                ranges.push(start..index);
                start = index + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() {
        return None;
    }
    ranges.push(start..body.len());
    let mut properties = BTreeMap::new();
    for (index, range) in ranges.iter().enumerate() {
        let raw = &body[range.clone()];
        let property = raw.trim();
        // A single trailing comma is valid; a hole between properties is not.
        if property.is_empty() && index == ranges.len() - 1 {
            continue;
        }
        let leading = raw.len() - raw.trim_start().len();
        let colon =
            active[range.start + leading..range.start + leading + property.len()].find(':')?;
        let key = property[..colon].trim();
        let key = if identifier(key) { key } else { literal(key)? };
        let value = property[colon + 1..].trim();
        if value.is_empty() || properties.insert(key, value).is_some() {
            return None;
        }
    }
    Some(properties)
}

fn statement_end(source: &str) -> bool {
    matches!(source.trim(), "" | ";")
}

fn identifier(value: &str) -> bool {
    let mut bytes = value.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

fn literal(source: &str) -> Option<&str> {
    let source = source.trim();
    let quote = *source.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"')
        || source.len() < 2
        || source.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &source[1..source.len() - 1];
    (!value
        .bytes()
        .any(|byte| byte == quote || matches!(byte, b'\\' | b'\r' | b'\n')))
    .then_some(value)
}

fn lookup(mappings: &[Mapping], specifier: &str) -> Option<Option<String>> {
    let mapping = mappings
        .iter()
        .filter(|mapping| mapping_matches(&mapping.key, specifier))
        .max_by_key(|mapping| {
            let (prefix, suffix) = mapping.key.split_once('*').unwrap_or((&mapping.key, ""));
            (!mapping.key.contains('*'), prefix.len(), suffix.len())
        })?;
    let Some(target) = mapping.target.as_ref() else {
        return Some(None);
    };
    let resolved = if let Some((prefix, suffix)) = mapping.key.split_once('*') {
        if suffix.contains('*') {
            return Some(None);
        }
        target.replace(
            '*',
            &specifier[prefix.len()..specifier.len() - suffix.len()],
        )
    } else {
        if target.contains('*') {
            return Some(None);
        }
        target.clone()
    };
    Some(
        (resolved.ends_with(".svelte")
            && plain_path(&resolved)
            && !resolved
                .split('/')
                .any(|part| matches!(part, "." | ".." | "")))
        .then_some(resolved),
    )
}

fn mapping_matches(key: &str, specifier: &str) -> bool {
    match key.split_once('*') {
        Some((prefix, suffix)) => {
            specifier.len() >= prefix.len() + suffix.len()
                && specifier.starts_with(prefix)
                && specifier.ends_with(suffix)
        }
        None => key == specifier,
    }
}

fn plain_path(path: &str) -> bool {
    !path
        .bytes()
        .any(|byte| byte.is_ascii_control() || matches!(byte, b'\\' | b'?' | b'%' | b':'))
}

fn normalize(directory: &str, path: &str) -> Option<String> {
    if path.is_empty() || path.starts_with('/') || !plain_path(path) {
        return None;
    }
    let mut parts = directory
        .split('/')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    for part in path.split('/') {
        match part {
            "." => {}
            ".." => {
                parts.pop()?;
            }
            "" => return None,
            part => parts.push(part),
        }
    }
    Some(parts.join("/"))
}

fn split_path(path: &str) -> (&str, &str) {
    path.rsplit_once('/').unwrap_or(("", path))
}

fn ancestors(directory: &str) -> impl Iterator<Item = &str> {
    std::iter::successors(Some(directory), |directory| {
        if directory.is_empty() {
            None
        } else {
            Some(split_path(directory).0)
        }
    })
}

fn within(directory: &str, boundary: &str) -> bool {
    boundary.is_empty()
        || directory == boundary
        || directory
            .strip_prefix(boundary)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

pub(super) fn default_imports(source: &str) -> Vec<(&str, &str)> {
    collect_default_imports(source, true)
}

pub(super) fn all_default_imports(source: &str) -> Vec<(&str, &str)> {
    collect_default_imports(source, false)
}

fn collect_default_imports(source: &str, require_stable: bool) -> Vec<(&str, &str)> {
    let mut imports = Vec::new();
    let mut counts = BTreeMap::<&str, usize>::new();
    let mut scripts = Vec::new();
    let markup = mask_html_raw_text(&mask_html_comments(source));
    let mut ancestors = Vec::new();
    for tag in MarkupTagScanner::svelte(&markup) {
        if tag.closing {
            if let Some(index) = ancestors.iter().rposition(|name| *name == tag.name) {
                ancestors.truncate(index);
            }
            continue;
        }
        if tag.name == "script" && ancestors.is_empty() {
            let Some(close) = SCRIPT_CLOSE.find(&source[tag.end..]) else {
                continue;
            };
            let script = &source[tag.end..tag.end + close.start()];
            let active = mask_javascript_strings_and_comments(script);
            let instance = !attributes(tag.raw).any(|attr| {
                attr.name == "module" || attr.name == "context" && attr.value == "module"
            });
            for import in DEFAULT_IMPORT.captures_iter(script) {
                let (Some(keyword), Some(name), Some(specifier)) = (
                    import.get(1),
                    import.get(2),
                    import.get(3).or_else(|| import.get(4)),
                ) else {
                    continue;
                };
                let name = name.as_str();
                if &active[keyword.range()] != "import" || !name.starts_with(char::is_uppercase) {
                    continue;
                }
                if require_stable {
                    *counts.entry(name).or_default() += 1;
                }
                if !require_stable || instance {
                    imports.push((name, specifier.as_str()));
                }
            }
            if require_stable {
                scripts.push(active);
            }
        }
        if !tag.self_closing && !native_void(tag.name) {
            ancestors.push(tag.name);
        }
    }
    if require_stable {
        imports.retain(|(name, _)| {
            counts.get(name) == Some(&1)
                && scripts
                    .iter()
                    .all(|active| !script_shadows_import(active, name))
        });
    }
    imports
}

fn script_shadows_import(active: &str, name: &str) -> bool {
    SCRIPT_BINDING.captures_iter(active).any(|capture| {
        capture
            .get(1)
            .is_some_and(|binding| contains_identifier(binding.as_str(), name))
    }) || SCRIPT_WRITE.captures_iter(active).any(|capture| {
        capture
            .get(1)
            .or_else(|| capture.get(2))
            .is_some_and(|binding| {
                binding.as_str() == name && !active[..binding.start()].trim_end().ends_with('.')
            })
    }) || DESTRUCTURING_WRITE
        .captures_iter(active)
        .any(|capture| contains_identifier(&capture[1], name))
}

static DEFAULT_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\b(import)\s+([A-Za-z_$][\w$]*)\s+from\s*(?:"([^"\\\r\n]+)"|'([^'\\\r\n]+)')"#,
    )
    .unwrap()
});
static DEFAULT_EXPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bexport\s+default\s+|\bmodule\s*\.\s*exports\s*=\s*").unwrap());
static CONFIG_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bconst\s+([A-Za-z_$][\w$]*)\s*(?::\s*[A-Za-z_$][\w$]*\s*)?=").unwrap()
});
static SCRIPT_WRITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_$][\w$]*)\s*(?:\+\+|--|(?:\*\*|>>>|>>|<<|&&|\|\||\?\?|[+\-*/%&|^])?=(?:[^=>]|$))|(?:\+\+|--)\s*([A-Za-z_$][\w$]*)").unwrap()
});
static DESTRUCTURING_WRITE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\[[^;\n=]*\]|\{[^;\n=]*\})\s*=(?:[^=>]|$)").unwrap());
