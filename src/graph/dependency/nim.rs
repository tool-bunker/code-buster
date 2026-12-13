use super::masking::without_hash_comment;
use super::{dirname, normalize_join};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn nim_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    sources
        .iter()
        .map(|(path, source)| {
            let candidates = nim_import_candidates(source);
            let dependencies = candidates
                .filter_map(|(module, offset)| {
                    let target = resolve_nim_module(path, &module, sources)?;
                    sites.record(path, &target, offset);
                    Some(target)
                })
                .collect::<BTreeSet<_>>();
            (path.clone(), dependencies)
        })
        .collect()
}

pub(crate) fn nim_import_labels(source: &str) -> Vec<String> {
    nim_imports(source)
        .into_iter()
        .map(|(module, _)| module)
        .collect()
}

fn nim_imports(source: &str) -> Vec<(String, usize)> {
    let code = crate::languages::nim::mask_comments_and_literals(source);
    let mut offset = 0;
    let mut imports = Vec::new();
    for (raw, masked) in source.split_inclusive('\n').zip(code.split_inclusive('\n')) {
        if !masked.trim().is_empty() {
            imports.extend(
                nim_modules(without_hash_comment(raw).trim())
                    .into_iter()
                    .map(|module| (module, offset)),
            );
        }
        offset += raw.len();
    }
    imports
}

fn nim_import_candidates(source: &str) -> impl Iterator<Item = (String, usize)> {
    nim_imports(source)
        .into_iter()
        .map(|(module, offset)| {
            let module = if module.starts_with('.')
                || module.contains('/')
                || module.ends_with(".nim")
                || module.ends_with(".nims")
            {
                module
            } else {
                module.replace('.', "/")
            };
            (module, offset)
        })
        .filter(|(module, _)| !module.starts_with("std/") && !module.starts_with("pkg/"))
}

fn resolve_nim_module(
    path: &str,
    module: &str,
    known: &super::LanguageSources<'_>,
) -> Option<String> {
    let relative = normalize_join(dirname(path), module);
    [
        relative.clone(),
        format!("{relative}.nim"),
        format!("{relative}.nims"),
        module.to_owned(),
        format!("{module}.nim"),
        format!("{module}.nims"),
    ]
    .into_iter()
    .find(|candidate| candidate.as_str() != path && known.contains_key(candidate))
}

pub(super) fn nim_modules(line: &str) -> Vec<String> {
    let Some((keyword, body)) = line.split_once(char::is_whitespace) else {
        return Vec::new();
    };
    let body = match keyword {
        "import" | "include" => body.trim(),
        "from" => {
            let Some((module, _)) = body.split_once(" import ") else {
                return Vec::new();
            };
            module.trim()
        }
        _ => return Vec::new(),
    };
    let mut modules = Vec::new();
    for entry in crate::trivial_wrappers::split_top_level(body) {
        let entry = entry.trim();
        if let Some((prefix, items)) = entry.split_once('[') {
            if let Some(items) = items.strip_suffix(']') {
                modules.extend(
                    items
                        .split(',')
                        .filter_map(nim_module_name)
                        .map(|name| format!("{}{name}", prefix.trim())),
                );
            }
        } else if let Some(name) = nim_module_name(entry) {
            modules.push(name.to_owned());
        }
    }
    modules
}

fn nim_module_name(binding: &str) -> Option<&str> {
    let name = binding
        .split(" as ")
        .next()?
        .trim()
        .trim_matches(['\'', '"']);
    (!name.is_empty()).then_some(name)
}
