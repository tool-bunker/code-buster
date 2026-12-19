use super::{BuildContext, Sources, client, package_path};
use crate::dead_analysis::reachable_from;
use crate::dependency_graph::{
    javascript_binding_imports, javascript_package_imports, resolve_javascript_import,
};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::LazyLock;

// Only follow a serve branch when the build alternative is a selected empty module.
pub(super) fn development(
    ctx: &BuildContext<'_>,
    root: &str,
    package: &Value,
    sources: &Sources<'_>,
) -> BTreeSet<String> {
    let mut entries = BTreeSet::new();
    if !super::declared(package, "vite") {
        return entries;
    }
    let Some((source, code)) = ctx.config(root, "vite") else {
        return entries;
    };
    let Some((start, end)) = alias_block(code) else {
        return entries;
    };
    if !path_import(source, code) {
        return entries;
    }
    let browser = ctx.browser_graph(root, sources, false);
    for (alias, helper) in selectors(&source[start..end], &code[start..end]) {
        if let Some(target) = serve_target(ctx, root, sources, source, code, helper)
            && browser.iter().any(|file| imports_alias(ctx, file, alias))
        {
            entries.insert(target);
        }
    }
    let mut files = reachable_from(ctx.graph, &entries);
    let prefix = package_path(root, "src/");
    files.retain(|file| {
        file.strip_prefix(&prefix).is_some_and(client::browser_path) && sources.contains_key(file)
    });
    files
}

fn path_import(source: &str, code: &str) -> bool {
    static PATH: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"^import\s+(?:\*\s+as\s+)?path\s+from\s+['"](?:node:)?path['"]$"#).unwrap()
    });
    javascript_binding_imports(source, code).any(|span| PATH.is_match(&source[span]))
}

fn imports_alias(ctx: &BuildContext<'_>, path: &str, alias: &str) -> bool {
    let Some(mask) = ctx.masked.get(path) else {
        return false;
    };
    let Some(source) = ctx.prepared.sources.get(path) else {
        return false;
    };
    if !source.contains(alias) {
        return false;
    }
    let mut found = false;
    javascript_package_imports(source, mask, |spec, _| found |= spec == alias);
    found
}

fn alias_block(code: &str) -> Option<(usize, usize)> {
    static EXPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\bexport\s+default\s+defineConfig\s*\(\s*\(\s*\{\s*command\b").unwrap()
    });
    static RESOLVE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bresolve\s*:\s*\{").unwrap());
    static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\balias\s*:\s*\{").unwrap());
    let open = RESOLVE.find_at(code, EXPORT.find(code)?.end())?.end() - 1;
    let close = matching_delimiter(code, open, b'{', b'}')?;
    let start = open + ALIAS.find(&code[open..close])?.end() - 1;
    Some((start, matching_delimiter(code, start, b'{', b'}')?))
}

fn selectors<'a>(source: &'a str, code: &'a str) -> impl Iterator<Item = (&'a str, &'a str)> {
    static SELECTOR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"['"]([^'"\s]+)['"]\s*:\s*([\w$]+)\s*\(\s*command\s*(?:,\s*process\.env(?:\s+as\s+[^()]+)?)?\s*\)\s*(?:,|$)"#).unwrap()
    });
    SELECTOR.captures_iter(source).filter_map(|m| {
        let helper = m.get(2)?;
        (code.get(helper.range())? == helper.as_str())
            .then_some((m.get(1)?.as_str(), helper.as_str()))
    })
}

fn serve_target(
    ctx: &BuildContext<'_>,
    root: &str,
    sources: &Sources<'_>,
    source: &str,
    code: &str,
    helper: &str,
) -> Option<String> {
    static SELECT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\bconst\s+([\w$]+)\s*=\s*\(\s*command\b[^()]*\)\s*=>\s*",
            r#"command\s*===\s*['"]serve['"]\s*"#,
            r#"(?:\|\|\s*\w+\.VITE_\w+\s*===\s*['"](?:1|true)['"]\s*)?"#,
            r#"\?\s*path\.resolve\(\s*__dirname\s*,\s*['"](\./[^'"]+)['"]\s*\)\s*"#,
            r#":\s*path\.resolve\(\s*__dirname\s*,\s*['"](\./[^'"]+)['"]\s*\)"#,
        ))
        .unwrap()
    });
    static EMPTY: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*export\s*\{\s*\}\s*;?\s*$").unwrap());
    let branch = SELECT.captures_iter(source).find(|m| {
        m.get(1)
            .is_some_and(|name| name.as_str() == helper && code.get(name.range()) == Some(helper))
    })?;
    let off = resolve_javascript_import(sources, root, &branch[3])?;
    if !EMPTY.is_match(ctx.masked.get(off)?) {
        return None;
    }
    resolve_javascript_import(sources, root, &branch[2]).map(str::to_owned)
}
