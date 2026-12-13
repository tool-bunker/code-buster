use super::masking::code_positions;
use super::{dirname, normalize_join};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn odin_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let mut by_directory: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in sources.keys() {
        by_directory.entry(dirname(path)).or_default().push(path);
    }
    sources
        .iter()
        .map(|(path, source)| {
            let positions = code_positions(source);
            let dependencies = ODIN_IMPORT
                .captures_iter(source)
                .filter_map(|capture| {
                    let offset = capture.get(0)?.start();
                    if !positions.get(offset).copied().unwrap_or(false) {
                        return None;
                    }
                    let imported = capture.get(1)?.as_str();
                    (!imported.contains(':')).then_some((imported, offset))
                })
                .flat_map(|(imported, offset)| {
                    by_directory
                        .get(normalize_join(dirname(path), imported).as_str())
                        .into_iter()
                        .flatten()
                        .map(move |target| (*target, offset))
                })
                .filter(|(target, _)| *target != path)
                .map(|(target, offset)| {
                    sites.record(path, target, offset);
                    target.to_owned()
                })
                .collect();
            (path.clone(), dependencies)
        })
        .collect()
}

static ODIN_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^[ \t]*import[ \t]+(?:[A-Za-z_][A-Za-z0-9_]*|_|\.)?[ \t]*"([^"]+)""#).unwrap()
});
