use super::{dirname, normalize_join};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn wren_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    sources
        .iter()
        .map(|(path, source)| {
            let dependencies = WREN_IMPORT
                .captures_iter(source)
                .filter_map(|capture| {
                    let matched = capture.get(1)?;
                    let module = matched.as_str();
                    let base = normalize_join(dirname(path), module);
                    [
                        base.clone(),
                        format!("{base}.wren"),
                        module.to_owned(),
                        format!("{module}.wren"),
                    ]
                    .into_iter()
                    .find(|candidate| sources.contains_key(candidate) && candidate != path)
                    .inspect(|target| sites.record(path, target, matched.start()))
                })
                .collect();
            (path.clone(), dependencies)
        })
        .collect()
}

static WREN_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?m)^\s*import\s+["']([^"']+)["']"#).unwrap());
