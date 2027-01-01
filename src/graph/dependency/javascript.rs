use super::{dirname, normalize_join};
use crate::languages::functions::mask_javascript_strings_and_comments_with_interpolations;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn javascript_graph(
    sources: &super::LanguageSources<'_>,
    sites: &mut super::ImportSites<'_>,
) -> super::Edges {
    let mut edges = BTreeMap::new();
    for (path, source) in sources {
        let directory = dirname(path);
        let mut dependencies = BTreeSet::new();
        for (specifier, eager, offset) in javascript_module_specifiers(source) {
            let Some(target) = resolve_javascript_import(sources, directory, specifier) else {
                continue;
            };
            if target == path.as_str() {
                continue;
            }
            dependencies.insert(sites.record_import(path, target, offset, eager));
        }
        edges.insert(sites.paths.intern(path), dependencies);
    }
    edges
}

pub(crate) fn local_script_target(
    scripts: &super::LanguageSources<'_>,
    path: &str,
    spec: &str,
) -> Option<String> {
    // The graph normalizes surplus parent components at the root.
    // An import outside the scan cannot establish a local binding.
    if !(spec.starts_with("./") || spec.starts_with("../")) || spec.contains('\\') {
        return None;
    }
    let depth = path.matches('/').count();
    spec.split('/').try_fold(depth, |n, part| match part {
        "" | "." => Some(n),
        ".." => n.checked_sub(1),
        _ => Some(n + 1),
    })?;
    let dir = path.rsplit_once('/').map_or(".", |(dir, _)| dir);
    resolve_javascript_import(scripts, dir, spec).map(str::to_owned)
}

pub(crate) fn resolve_javascript_import<'a>(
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

// Keep side-effect imports and dynamic loads separate from static bindings.
pub(crate) fn javascript_binding_imports<'a>(
    source: &'a str,
    masked: &'a str,
) -> impl Iterator<Item = std::ops::Range<usize>> + 'a {
    JS_MODULE_KEYWORD.find_iter(masked).filter_map(|keyword| {
        if keyword.as_str() != "import" {
            return None;
        }
        let start = keyword.start();
        let (specifier, _, eager, offset) = parse_specifier(&source[start..])?;
        let clause = &masked[keyword.end()..start + offset];
        (eager && clause.split_whitespace().next_back() == Some("from"))
            .then_some(start..start + offset + specifier.len() + 1)
    })
}

// Only immutable module bindings identify a target for literal member reads.
// A promise from an unawaited import is not the module namespace.
pub(crate) fn javascript_namespace_imports<'a>(
    source: &'a str,
    masked: &'a str,
) -> impl Iterator<Item = (&'a str, &'a str)> {
    static BINDING: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"\b(?:(import)\s*\*\s*as\s+([\w$]+)\s+from\b|",
            r"const\s+([\w$]+)\s*=\s*(?:await\s+(import)|",
            r"(require))\s*\()"
        ))
        .unwrap()
    });
    BINDING.captures_iter(masked).filter_map(|binding| {
        let keyword = binding
            .get(1)
            .or_else(|| binding.get(4))
            .or_else(|| binding.get(5))?;
        let name = binding.get(2).or_else(|| binding.get(3))?;
        let tail = &source[keyword.start()..];
        let (specifier, _, _, offset) = parse_specifier(tail)?;
        if binding.get(3).is_some() {
            let rest = tail[offset + specifier.len() + 1..]
                .trim_start()
                .strip_prefix(')')?;
            let rest = rest.trim_start_matches([' ', '\t']);
            if !rest.is_empty() && !rest.starts_with([';', '\n', '\r']) {
                return None;
            }
        }
        Some((name.as_str(), specifier))
    })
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
            let (specifier, type_only, eager, offset) =
                parse_specifier(&source[keyword.start()..])?;
            (!type_only).then_some((specifier, eager, keyword.start() + offset))
        })
}

// Only named bindings identify an export. Local names, aliases and template
// text in unrelated components must not hide an unused declaration.
pub(crate) fn named_script_imports(source: &str, names: &mut BTreeSet<String>) {
    static DESTRUCTURE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:const|let|var)\s*\{([^{}]*)\}\s*=\s*await\s*$").unwrap()
    });
    let masked = mask_javascript_strings_and_comments_with_interpolations(source);
    for keyword in JS_MODULE_KEYWORD.find_iter(&masked) {
        if !matches!(keyword.as_str(), "import" | "export") {
            continue;
        }
        let Some((_, _, _, end)) = parse_specifier(&source[keyword.start()..]) else {
            continue;
        };
        let clause = &masked[keyword.start()..keyword.start() + end];
        let bindings = if clause.contains('(') {
            // Destructuring an awaited literal import also names its exports.
            DESTRUCTURE
                .captures(&masked[..keyword.start()])
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
        } else {
            clause
                .split_once('{')
                .and_then(|(_, tail)| tail.split_once('}'))
                .map(|(bindings, _)| bindings)
        };
        if let Some(bindings) = bindings {
            names.extend(
                bindings
                    .split(',')
                    .filter_map(imported_name)
                    .map(str::to_owned),
            );
        }
    }
}

// MDX permits ESM imports before the first Markdown block. Stop at prose,
// comments or fences so documentation examples never act as consumers.
pub(crate) fn mdx_imports(mut source: &str) -> Vec<(&str, &str)> {
    let mut imports = Vec::new();
    if let Some((first, rest)) = source.split_once('\n')
        && first.trim_end() == "---"
    {
        source = rest;
        while let Some((line, rest)) = source.split_once('\n') {
            source = rest;
            if line.trim_end() == "---" {
                break;
            }
        }
    }
    while !source.is_empty() {
        let line = source.split_once('\n').map_or(source, |(line, _)| line);
        if line.trim().is_empty() {
            source = &source[line.len()..];
            source = source.strip_prefix('\n').unwrap_or_default();
            continue;
        }
        if !source.starts_with("import ") {
            break;
        }
        let Some((target, _, true, offset)) = parse_specifier(source) else {
            break;
        };
        collect_named_import(&source[..offset], target, &mut imports);
        source = source[offset + target.len() + 1..].trim_start_matches([';', ' ', '\t']);
    }
    imports
}

// Keep the specifier with each name so an import cannot mark a same-named
// declaration in another module as used. Mask prose before inspecting imports.
pub(crate) fn named_module_imports(source: &str) -> Vec<(&str, &str)> {
    let mut imports = Vec::new();
    if !source.contains("import") || !source.contains('{') {
        return imports;
    }
    let masked = mask_javascript_strings_and_comments_with_interpolations(source);
    for keyword in JS_MODULE_KEYWORD.find_iter(&masked) {
        if keyword.as_str() != "import" {
            continue;
        }
        let tail = &source[keyword.start()..];
        if let Some((target, _, true, offset)) = parse_specifier(tail) {
            collect_named_import(&tail[..offset], target, &mut imports);
        }
    }
    imports
}

fn collect_named_import<'a>(
    clause: &'a str,
    target: &'a str,
    imports: &mut Vec<(&'a str, &'a str)>,
) {
    if let Some((_, tail)) = clause.split_once('{')
        && let Some((bindings, _)) = tail.split_once('}')
    {
        // Commas inside comments must not introduce phantom bindings.
        let masked;
        let code = if bindings.contains('/') {
            masked = mask_javascript_strings_and_comments_with_interpolations(bindings);
            &masked[..]
        } else {
            bindings
        };
        imports.extend(code.split(',').filter_map(imported_name).map(|name| {
            let start = name.as_ptr() as usize - code.as_ptr() as usize;
            (target, &bindings[start..start + name.len()])
        }));
    }
}

fn imported_name(binding: &str) -> Option<&str> {
    let mut words = binding.split(':').next()?.split_whitespace();
    let name = words.next()?;
    match (name, words.next()) {
        ("type", Some(next)) if next != "as" => Some(next),
        _ => Some(name),
    }
}

pub(crate) fn javascript_re_export_offsets(source: &str, masked: &str) -> Vec<usize> {
    JS_MODULE_KEYWORD
        .find_iter(masked)
        .filter(|keyword| keyword.as_str() == "export")
        .filter(|keyword| parse_specifier(&source[keyword.start()..]).is_some())
        .map(|keyword| keyword.start())
        .collect()
}

// A namespace re-export (export * as tools) does not forward individual names.
pub(crate) fn javascript_star_exports<'a>(
    source: &'a str,
    masked: &'a str,
) -> impl Iterator<Item = &'a str> {
    JS_MODULE_KEYWORD.find_iter(masked).filter_map(|keyword| {
        if keyword.as_str() != "export" {
            return None;
        }
        let tail = &source[keyword.start()..];
        let (specifier, _, _, offset) = parse_specifier(tail)?;
        tail[..offset - 1]
            .split_whitespace()
            .eq(["export", "*", "from"])
            .then_some(specifier)
    })
}

fn parse_specifier(source: &str) -> Option<(&str, bool, bool, usize)> {
    let capture = JS_SPECIFIER.captures(source)?;
    let matched = capture.get(0)?.as_str();
    let mut words = matched.split_whitespace();
    let type_only =
        matches!(words.next(), Some("import" | "export")) && words.next() == Some("type");
    let specifier = capture
        .get(1)
        .or_else(|| capture.get(2))
        .or_else(|| capture.get(3).filter(|s| !s.as_str().contains("${")))?;
    let eager = !matched
        .strip_prefix("import")
        .is_some_and(|tail| tail.trim_start().starts_with('('));
    Some((specifier.as_str(), type_only, eager, specifier.start()))
}

fn type_query(prefix: &str, clause: &str) -> bool {
    if !clause.starts_with("import") || !clause.contains('(') {
        return false;
    }
    let statement = prefix.rsplit([';', '\n']).next().unwrap_or("").trim();
    statement.starts_with("type ")
        || statement.starts_with("export type ")
        || statement.ends_with(':')
        || statement.ends_with("typeof")
}

fn inline_types_only(clause: &str) -> bool {
    let Some((prefix, bindings)) = clause.split_once('{') else {
        return false;
    };
    let Some((bindings, _)) = bindings.split_once('}') else {
        return false;
    };
    matches!(prefix.trim(), "import" | "export")
        && bindings
            .split(',')
            .map(str::trim)
            .filter(|binding| !binding.is_empty())
            .all(|binding| binding.split_whitespace().next() == Some("type"))
}

// Type references count toward usage. A computed load prevents proving
// absence, but other literal runtime imports still provide positive evidence.
pub(crate) fn javascript_package_imports<'a>(
    source: &'a str,
    masked: &str,
    mut runtime: impl FnMut(&'a str, usize),
) -> Option<Vec<&'a str>> {
    let mut imports = Vec::new();
    let mut complete = true;
    for keyword in JS_MODULE_KEYWORD.find_iter(masked) {
        let tail = &source[keyword.start()..];
        let Some((specifier, type_only, _, offset)) = parse_specifier(tail) else {
            complete &= keyword.as_str() == "export";
            continue;
        };
        if tail[offset + specifier.len() + 1..]
            .trim_start()
            .starts_with('+')
        {
            complete = false;
            continue;
        }
        imports.push(specifier);
        if !type_only
            && !inline_types_only(&tail[..offset])
            && !type_query(&masked[..keyword.start()], &tail[..offset])
        {
            runtime(specifier, keyword.start() + offset);
        }
    }
    complete.then_some(imports)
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
