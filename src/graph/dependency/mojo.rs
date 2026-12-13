use super::stem;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn mojo_graph(
    sources: Option<&super::LanguageSources<'_>>,
    sites: &mut super::ImportSites<'_>,
) -> BTreeMap<String, BTreeSet<String>> {
    let Some(sources) = sources else {
        return BTreeMap::new();
    };
    let mut owners: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for path in sources.keys() {
        owners.entry(stem(path)).or_default().push(path);
    }
    sources
        .iter()
        .map(|(path, source)| {
            let dependencies = MOJO_IMPORT
                .captures_iter(source)
                .filter_map(|capture| capture.get(1).or_else(|| capture.get(2)))
                .filter_map(|module| {
                    let candidates = owners.get(module.as_str().rsplit('.').next()?)?;
                    let [target] = candidates.as_slice() else {
                        return None;
                    };
                    if *target == path {
                        return None;
                    }
                    sites.record(path, target, module.start());
                    Some((*target).to_owned())
                })
                .collect();
            (path.clone(), dependencies)
        })
        .collect()
}

static MOJO_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*(?:import\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)|from\s+([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)\s+import\s+)").unwrap()
});
