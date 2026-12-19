use super::{BuildContext, Sources, package_path};
use crate::dependency_graph::{
    javascript_binding_imports, javascript_namespace_imports, javascript_package_imports,
    resolve_javascript_import,
};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn settings(
    ctx: &BuildContext<'_>,
    root: &str,
    package: &Value,
    sources: &Sources<'_>,
) -> BTreeSet<String> {
    let mut files = BTreeSet::new();
    if !super::declared(package, "alchemy") || !deployment_command(package) {
        return files;
    }
    for file in ["alchemy.run.ts", "alchemy.run.js"] {
        let path = package_path(root, file);
        let (Some(source), Some(code)) = (sources.get(&path), ctx.masked.get(path.as_str())) else {
            continue;
        };
        let Some(options) = stack_settings(source, code) else {
            continue;
        };
        files.insert(path);
        files.extend(exclusive_settings(root, sources, source, code, options));
    }
    files
}

fn exclusive_settings(
    root: &str,
    sources: &Sources<'_>,
    source: &str,
    code: &str,
    options: &str,
) -> Vec<String> {
    let Some(imports) = javascript_package_imports(source, code, |_, _| {}) else {
        return Vec::new();
    };
    let targets = imports
        .into_iter()
        .filter_map(|spec| resolve_javascript_import(sources, root, spec))
        .collect::<Vec<_>>();
    javascript_binding_imports(source, code)
        .filter_map(|span| settings_import(&source[span], code, options))
        .filter_map(|spec| resolve_javascript_import(sources, root, spec))
        .filter(|target| targets.iter().filter(|other| *other == target).count() == 1)
        .map(str::to_owned)
        .collect()
}

fn deployment_command(package: &Value) -> bool {
    let Some(command) = package["scripts"]["deploy"].as_str() else {
        return false;
    };
    let mut words = command.split_whitespace();
    words.next() == Some("alchemy")
        && words.next() == Some("deploy")
        && !words.any(|word| word.starts_with("--entry") || word.starts_with("--config"))
}

fn stack_settings<'a>(source: &str, code: &'a str) -> Option<&'a str> {
    static STACK: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\bexport\s+default\s+(\w+)\.Stack\s*\(\s*,\s*\{").unwrap());
    static SECRETS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bsecrets\s*:\s*\[").unwrap());
    let stack = STACK.captures(code)?;
    if !javascript_namespace_imports(source, code)
        .any(|(name, spec)| name == &stack[1] && spec == "alchemy")
    {
        return None;
    }
    let start = stack.get(0)?.end() - 1;
    let end = matching_delimiter(code, start, b'{', b'}')?;
    let open = start + SECRETS.find(&code[start..end])?.end() - 1;
    Some(&code[open + 1..matching_delimiter(code, open, b'[', b']')?])
}

// Only a single named binding used exclusively in the deployment options qualifies.
fn settings_import<'a>(statement: &'a str, code: &str, options: &str) -> Option<&'a str> {
    static BINDING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^import\s*\{\s*(\w+)\s*\}\s*from\s*['"]([^'"]+)['"]$"#).unwrap()
    });
    let binding = BINDING.captures(statement)?;
    let name = &binding[1];
    if code.matches(name).count() != 2 || !options.split(',').any(|item| item.trim() == name) {
        return None;
    }
    Some(binding.get(2)?.as_str())
}
