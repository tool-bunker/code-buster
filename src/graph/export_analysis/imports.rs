use super::{manifest_root, path_is_below};
use crate::dependency_graph::resolve_javascript_import;
use std::collections::BTreeMap;

pub(super) fn evidence<'a>(
    auxiliary: &'a BTreeMap<String, String>,
    tests: &'a BTreeMap<String, String>,
) -> impl Iterator<Item = (&'a str, &'a str, &'a str)> {
    let components = auxiliary.iter().flat_map(|(path, source)| {
        let ext = path.rsplit_once('.').map_or("", |(_, ext)| ext);
        let bindings = if ext.eq_ignore_ascii_case("mdx") {
            crate::dependency_graph::mdx_imports(source)
        } else if ext.eq_ignore_ascii_case("astro") {
            astro_imports(source)
        } else {
            Vec::new()
        };
        bindings
            .into_iter()
            .map(move |(specifier, name)| (path.as_str(), specifier, name))
    });
    let test_imports = tests
        .iter()
        .filter(|(path, _)| {
            matches!(
                super::source_language(path),
                Some("javascript" | "typescript")
            )
        })
        .flat_map(|(path, source)| {
            crate::dependency_graph::named_module_imports(source)
                .into_iter()
                .map(move |(specifier, name)| (path.as_str(), specifier, name))
        });
    components.chain(test_imports)
}

fn astro_imports(source: &str) -> Vec<(&str, &str)> {
    let mut bindings = Vec::new();
    let mut markup = source;
    if let Some((first, rest)) = source.split_once('\n')
        && first.trim_end() == "---"
    {
        let mut lines = rest.split_inclusive('\n');
        let mut offset = 0;
        for line in &mut lines {
            if line.trim_end() == "---" {
                bindings.extend(crate::dependency_graph::named_module_imports(
                    &rest[..offset],
                ));
                break;
            }
            offset += line.len();
        }
        markup = &rest[offset..];
    }
    for script in crate::html_rules::component_scripts(markup) {
        bindings.extend(crate::dependency_graph::named_module_imports(script));
    }
    bindings
}

pub(super) fn aliases(inputs: &BTreeMap<String, String>) -> BTreeMap<String, serde_json::Value> {
    let mut configs = BTreeMap::new();
    for (path, source) in inputs {
        if let Some(root) =
            manifest_root(path, "tsconfig.json").or_else(|| manifest_root(path, "jsconfig.json"))
        {
            let json = crate::repository_policy_rules::strip_jsonc_comments(source);
            configs.insert(root, serde_json::from_str(&json).unwrap_or_default());
        }
    }
    configs
}

// A matching paths entry takes precedence even if its targets are ambiguous.
pub(super) fn resolve<'a>(
    configs: &BTreeMap<String, serde_json::Value>,
    scripts: &'a BTreeMap<String, &str>,
    path: &str,
    specifier: &str,
    privacy: &super::PackagePrivacy,
) -> Option<&'a str> {
    let Some((root, options, pattern, targets)) = configs
        .iter()
        .filter(|(root, _)| path_is_below(root, path))
        .max_by_key(|(root, _)| root.len())
        .and_then(|(root, config)| {
            let options = &config["compilerOptions"];
            let (pattern, targets) = matching_alias(&options["paths"], specifier)?;
            Some((root, options, pattern, targets))
        })
    else {
        let target = privacy.workspace_target(path, specifier)?;
        return scripts.get_key_value(&target).map(|(key, _)| key.as_str());
    };
    if !matches!(options["baseUrl"].as_str(), None | Some("." | "./")) {
        return None;
    }
    let target = single_target(targets)?;
    let relative = if pattern == specifier {
        format!("./{target}")
    } else {
        let (base, suffix) = target.split_once('*')?;
        format!("./{base}{}{suffix}", &specifier[pattern.len() - 1..])
    };
    resolve_javascript_import(scripts, root, &relative)
}

fn matching_alias<'a>(
    paths: &'a serde_json::Value,
    specifier: &str,
) -> Option<(&'a String, &'a serde_json::Value)> {
    let paths = paths.as_object()?;
    paths.get_key_value(specifier).or_else(|| {
        paths
            .iter()
            .filter(|(pattern, _)| {
                pattern
                    .strip_suffix('*')
                    .is_some_and(|prefix| specifier.starts_with(prefix))
            })
            .max_by_key(|(pattern, _)| pattern.len())
    })
}

fn single_target(targets: &serde_json::Value) -> Option<&str> {
    let [target] = targets.as_array()?.as_slice() else {
        return None;
    };
    let path = target.as_str()?;
    (!path.starts_with('/') && !path.contains(':')).then(|| path.strip_prefix("./").unwrap_or(path))
}
