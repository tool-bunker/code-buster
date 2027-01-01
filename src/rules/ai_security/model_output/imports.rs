use std::collections::BTreeMap;

use super::super::AI_CONTEXT;
use super::{EXECUTION_SINK, Finding, LazyLock, Regex, execution_source};
use crate::dependency_graph::{
    javascript_binding_imports, local_script_target, python_module_imports, python_module_resolver,
};
use crate::trivial_wrappers::source_language;

mod caller;
mod provider;

type Scripts<'a> = BTreeMap<String, &'a str>;

pub(in crate::rules::ai_security) fn extend(
    sources: &BTreeMap<String, String>,
    findings: &mut Vec<Finding>,
) {
    let exports = providers(sources);
    if exports.is_empty() {
        return;
    }
    let (python, scripts) = modules(sources);
    let resolve = python_module_resolver(&python);
    let callers = python
        .iter()
        .chain(&scripts)
        .filter(|(_, source)| source.contains("import") && EXECUTION_SINK.is_match(source));
    for (path, source) in callers {
        let code = execution_source(path, source);
        let links = if python.contains_key(path) {
            python_links(path, &code, &resolve)
        } else {
            script_links(path, source, &code, &scripts)
        };
        for (target, list) in links {
            let Some(functions) = exports.get(target.as_str()) else {
                continue;
            };
            for (name, local) in bindings(list) {
                if let Some(origin) = functions.get(name) {
                    caller::check(path, source, &code, local, origin, findings);
                }
            }
        }
    }
}

fn modules(sources: &BTreeMap<String, String>) -> (Scripts<'_>, Scripts<'_>) {
    let mut python = Scripts::new();
    let mut scripts = Scripts::new();
    for (path, source) in sources {
        let files = match source_language(path) {
            Some("python") => &mut python,
            Some("javascript" | "typescript") => &mut scripts,
            _ => continue,
        };
        files.insert(path.clone(), source);
    }
    (python, scripts)
}

fn providers(
    sources: &BTreeMap<String, String>,
) -> BTreeMap<&str, BTreeMap<String, provider::Origin>> {
    let mut exports = BTreeMap::new();
    for (path, source) in sources {
        if source.contains("return")
            && AI_CONTEXT.is_match(source)
            && matches!(
                source_language(path),
                Some("python" | "javascript" | "typescript")
            )
        {
            let code = execution_source(path, source);
            let functions = provider::functions(path, &code);
            if !functions.is_empty() {
                exports.insert(path.as_str(), functions);
            }
        }
    }
    exports
}

fn python_links<'a>(
    path: &str,
    code: &'a str,
    resolve: &impl Fn(&str, &str) -> Option<String>,
) -> Vec<(String, &'a str)> {
    python_module_imports(code)
        .filter_map(|span| {
            let parts = FROM.captures(&code[span])?;
            Some((resolve(path, &parts[1])?, parts.get(2)?.as_str()))
        })
        .collect()
}

fn script_links<'a>(
    path: &str,
    source: &'a str,
    code: &str,
    scripts: &Scripts<'_>,
) -> Vec<(String, &'a str)> {
    javascript_binding_imports(source, code)
        .filter_map(|span| {
            let parts = IMPORT.captures(source.get(span)?)?;
            Some((
                local_script_target(scripts, path, &parts[2])?,
                parts.get(1)?.as_str(),
            ))
        })
        .collect()
}

fn bindings(list: &str) -> impl Iterator<Item = (&str, &str)> {
    list.split(',').filter_map(|entry| {
        let mut words = entry.split_whitespace();
        let name = words.next()?;
        match words.next() {
            None => Some((name, name)),
            Some("as") => {
                let local = words.next()?;
                words.next().is_none().then_some((name, local))
            }
            _ => None,
        }
    })
}

static FROM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^from\s+([\w.]+)\s+import\s+\(?([\w,\s]+)\)?\s*$").unwrap());
static IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^import\s*\{([\w,\s]+)\}\s*from\s*['"]([^'"]+)['"]$"#).unwrap());
