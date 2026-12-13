use super::TypeScriptStylePolicy;
use crate::repository_policy_rules::strip_jsonc_comments;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use serde_json::Value;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) struct StylePolicy {
    directory: String,
    deno: bool,
    explicit_any_off: Option<bool>,
    non_null_assertion_off: Option<bool>,
    console_off: Option<bool>,
}

pub(super) fn package_script_entrypoints(context: &SourceAnalysisContext<'_>) -> BTreeSet<String> {
    let mut entrypoints = BTreeSet::new();
    for (manifest_path, source) in context.auxiliary_files() {
        add_package_script_entrypoints(&mut entrypoints, manifest_path, source);
    }
    entrypoints
}

fn add_package_script_entrypoints(
    entrypoints: &mut BTreeSet<String>,
    manifest_path: &str,
    source: &str,
) {
    if manifest_path.starts_with("@base/")
        || manifest_path.rsplit('/').next() != Some("package.json")
    {
        return;
    }
    let Ok(document) = serde_json::from_str::<Value>(source) else {
        return;
    };
    let Some(scripts) = document.get("scripts").and_then(Value::as_object) else {
        return;
    };
    let directory = manifest_path
        .rsplit_once('/')
        .map_or("", |(directory, _)| directory);
    for command in scripts.values().filter_map(Value::as_str) {
        entrypoints.extend(
            command
                .split_whitespace()
                .filter_map(|token| script_entrypoint(token, directory)),
        );
    }
}

fn script_entrypoint(token: &str, directory: &str) -> Option<String> {
    let trimmed = token.trim_matches(|character: char| {
        matches!(
            character,
            '\'' | '"' | '`' | '(' | ')' | ',' | ';' | '&' | '|'
        )
    });
    let candidate = trimmed.strip_prefix("./").unwrap_or(trimmed);
    if candidate.starts_with('-') {
        return None;
    }
    if candidate
        .chars()
        .any(|character| matches!(character, '*' | '{' | '}' | '='))
    {
        return None;
    }
    if candidate.split('/').any(|segment| segment == "..") {
        return None;
    }
    if !is_javascript(candidate) {
        return None;
    }
    Some(if directory.is_empty() {
        candidate.to_owned()
    } else {
        format!("{directory}/{candidate}")
    })
}
pub(super) fn style_policies(context: &SourceAnalysisContext<'_>) -> Vec<StylePolicy> {
    let mut policies = context
        .auxiliary_files()
        .iter()
        .filter(|(path, _)| {
            !path.starts_with("@base/")
                && matches!(
                    path.rsplit('/').next(),
                    Some("biome.json" | "biome.jsonc" | "deno.json" | "deno.jsonc")
                )
        })
        .filter_map(|(path, source)| {
            let document = serde_json::from_str::<Value>(&strip_jsonc_comments(source)).ok()?;
            let deno = matches!(path.rsplit('/').next(), Some("deno.json" | "deno.jsonc"));
            Some(StylePolicy {
                directory: path
                    .rsplit_once('/')
                    .map_or_else(String::new, |(directory, _)| directory.to_owned()),
                deno,
                explicit_any_off: if deno {
                    deno_rule_off(&document, "no-explicit-any")
                } else {
                    biome_rule_off(&document, "suspicious", "noExplicitAny")
                },
                non_null_assertion_off: if deno {
                    deno_rule_off(&document, "no-non-null-assertion")
                } else {
                    biome_rule_off(&document, "style", "noNonNullAssertion")
                },
                console_off: if deno {
                    deno_rule_off(&document, "no-console")
                } else {
                    None
                },
            })
        })
        .collect::<Vec<_>>();
    policies
        .sort_unstable_by_key(|policy| std::cmp::Reverse((policy.directory.len(), policy.deno)));
    policies
}

fn deno_rule_off(document: &Value, rule: &str) -> Option<bool> {
    let rules = document.get("lint")?.get("rules")?;
    if rules
        .get("exclude")
        .and_then(Value::as_array)
        .is_some_and(|excluded| excluded.iter().any(|value| value.as_str() == Some(rule)))
    {
        return Some(true);
    }
    rules
        .get("include")
        .and_then(Value::as_array)
        .filter(|included| included.iter().any(|value| value.as_str() == Some(rule)))
        .map(|_| false)
}

fn biome_rule_off(document: &Value, group: &str, rule: &str) -> Option<bool> {
    let value = document
        .get("linter")?
        .get("rules")?
        .get(group)?
        .get(rule)?;
    if let Some(level) = value.as_str() {
        return Some(level.eq_ignore_ascii_case("off"));
    }
    if let Some(enabled) = value.as_bool() {
        return Some(!enabled);
    }
    value
        .get("level")
        .and_then(Value::as_str)
        .map(|level| level.eq_ignore_ascii_case("off"))
}

pub(super) fn style_policy_for_path(path: &str, policies: &[StylePolicy]) -> TypeScriptStylePolicy {
    let matching = || {
        policies.iter().filter(|policy| {
            policy.directory.is_empty()
                || path
                    .strip_prefix(&policy.directory)
                    .is_some_and(|tail| tail.starts_with('/') && tail.len() > 1)
        })
    };
    TypeScriptStylePolicy {
        suppress_explicit_any: matching()
            .find_map(|policy| policy.explicit_any_off)
            .unwrap_or(false),
        suppress_non_null_assertion: matching()
            .find_map(|policy| policy.non_null_assertion_off)
            .unwrap_or(false),
        suppress_console: matching()
            .find_map(|policy| policy.console_off)
            .unwrap_or(false),
    }
}

pub(super) fn is_javascript(path: &str) -> bool {
    [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|extension| path.ends_with(extension))
}

pub(super) fn is_typescript(path: &str) -> bool {
    [".ts", ".tsx", ".mts", ".cts"]
        .iter()
        .any(|extension| path.ends_with(extension))
}

pub(super) fn is_tooling_source(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    normalized == "gulpfile.js" || TOOLING_PATH.is_match(&normalized)
}

pub(super) fn is_node_command_line(source: &str) -> bool {
    source
        .split('\n')
        .next()
        .is_some_and(|line| NODE_SHEBANG.is_match(line.trim()))
}

static TOOLING_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^|/)(?:extra|scripts|tasks|bin|sandbox|playgrounds?|benchmarks?|benchmarking|dev)/",
    )
    .unwrap()
});

static NODE_SHEBANG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^#!\s*(?:/usr/bin/env(?:\s+-S)?\s+|/(?:usr/)?bin/)(?:node|nodejs)(?:\s|$)")
        .unwrap()
});
