use super::{dirname, normalize_join};
use crate::languages::functions::mask_javascript_strings_and_comments_with_interpolations;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn javascript_graph(
    sources: &super::LanguageSources<'_>,
    sites: &mut super::ImportSites<'_>,
) -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let mut edges = BTreeMap::new();
    let mut cycle_edges = BTreeMap::new();
    for (path, source) in sources {
        let directory = dirname(path);
        let mut dependencies = BTreeSet::new();
        let mut eager_dependencies = BTreeSet::new();
        for (specifier, eager, offset) in javascript_module_specifiers(source) {
            let Some(target) = resolve_javascript_import(sources, directory, specifier) else {
                continue;
            };
            if target == path.as_str() {
                continue;
            }
            sites.record(path, target, offset);
            if eager {
                eager_dependencies.insert(target.to_owned());
            }
            dependencies.insert(target.to_owned());
        }
        edges.insert(path.clone(), dependencies);
        cycle_edges.insert(path.clone(), eager_dependencies);
    }
    (edges, cycle_edges)
}

fn resolve_javascript_import<'a>(
    sources: &'a super::LanguageSources<'_>,
    directory: &str,
    specifier: &str,
) -> Option<&'a str> {
    if !specifier.starts_with('.') {
        return None;
    }

    let mut candidate = normalize_join(directory, specifier);
    if let Some((path, _)) = sources.get_key_value(candidate.as_str()) {
        return Some(path);
    }
    // Keep exact, extension and index lookups in that order, reusing one path buffer.
    for infix in ["", "/index"] {
        candidate.push_str(infix);
        let prefix_len = candidate.len();
        for suffix in JS_EXTENSIONS {
            candidate.push_str(suffix);
            if let Some((path, _)) = sources.get_key_value(candidate.as_str()) {
                return Some(path);
            }
            candidate.truncate(prefix_len);
        }
    }
    None
}

pub(crate) fn javascript_specifiers(source: &str) -> Vec<String> {
    javascript_module_specifiers(source)
        .map(|(specifier, _, _)| specifier.to_owned())
        .collect()
}

fn javascript_module_specifiers(source: &str) -> impl Iterator<Item = (&str, bool, usize)> {
    let mut masked = None;
    JS_MODULE_KEYWORD
        .find_iter(source)
        .filter_map(move |keyword| {
            let code = masked.get_or_insert_with(|| {
                mask_javascript_strings_and_comments_with_interpolations(source)
            });
            if code.get(keyword.range()) != Some(keyword.as_str()) {
                return None;
            }
            let capture = JS_SPECIFIER.captures(&source[keyword.start()..])?;
            let matched = capture.get(0)?.as_str();
            let mut words = matched.split_whitespace();
            if matches!(words.next(), Some("import" | "export")) && words.next() == Some("type") {
                return None;
            }
            let specifier = capture.get(1).or_else(|| capture.get(2)).or_else(|| {
                capture
                    .get(3)
                    .filter(|specifier| !specifier.as_str().contains("${"))
            })?;
            let eager = !matched
                .strip_prefix("import")
                .is_some_and(|tail| tail.trim_start().starts_with('('));
            Some((
                specifier.as_str(),
                eager,
                keyword.start() + specifier.start(),
            ))
        })
}

const JS_EXTENSIONS: &[&str] = &[".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"];

static JS_MODULE_KEYWORD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:import|export|require)\b").unwrap());

static JS_SPECIFIER: LazyLock<Regex> = LazyLock::new(|| {
    let identifier = r"[A-Za-z_$][A-Za-z0-9_$]*";
    let bindings = format!(r#"(?:\{{[^{{}};'`"]*\}}|\*\s+as\s+{identifier})"#);
    let import_clause =
        format!(r"(?:type\s+)?(?:{identifier}(?:\s*,\s*{bindings})?|{bindings})\s+from\s+");
    let export_clause =
        format!(r#"(?:type\s+)?(?:\{{[^{{}};'`"]*\}}|\*(?:\s+as\s+{identifier})?)\s+from\s+"#);
    let pattern = format!(
        r#"\A(?:import\s*(?:\(\s*|(?:{import_clause})?)|export\s+{export_clause}|require\s*\()\s*(?:"([^"\r\n]+)"|'([^'\r\n]+)'|`([^`]+)`)"#
    );
    // Invariant: every grammar fragment is a fixed source literal, never runtime input.
    Regex::new(&pattern).expect("fixed JavaScript module grammar must be a valid regex")
});
