use std::fmt::Write as _;

use crate::config::{Config, PatternRule};
use crate::rule_catalog;

pub(crate) fn cache_material(config: &Config, kind: &str) -> String {
    let mut material = String::new();
    for line in [
        "code-buster-cache-v5".to_owned(),
        rule_version_signature(),
        kind.to_owned(),
        config.language.clone(),
        config.languages.join(","),
        dart_list(config.frameworks.iter()),
        dart_list(config.includes.iter()),
        dart_list(config.excludes.iter()),
        config.changed_base.clone().unwrap_or_default(),
        config.changed_lines.to_string(),
        dart_list(config.entry_points.iter()),
        dart_list(config.ignore_patterns.iter()),
        dart_list(config.classification_production.iter()),
        dart_list(config.classification_test.iter()),
        dart_list(config.classification_generated.iter()),
        config.min_duplication_lines.to_string(),
        config.duplication_mode.clone(),
        config.complexity_threshold.to_string(),
        config.cognitive_threshold.to_string(),
        config.max_file_lines.to_string(),
        config.max_function_lines.to_string(),
        config.function_limit_configured.to_string(),
        config.csharp_dead_code.to_string(),
        config.quality_profile.clone(),
        dart_list(config.quality_gates.iter()),
        dart_list(config.rule_groups.iter()),
        dart_list(
            config
                .group_modes
                .iter()
                .map(|(key, value)| format!("{key}={value}")),
        ),
        dart_list(
            config
                .rule_modes
                .iter()
                .map(|(key, value)| format!("{key}={value}")),
        ),
        dart_map(&config.severity_override_order),
        dart_list(config.disabled_rules.iter()),
        dart_pattern_rules(&config.pattern_rules),
        dart_list(config.structure_source_roots.iter()),
        config.structure_max_top_level_files.to_string(),
        dart_list(config.structure_allowed_top_level.iter()),
        dart_list(config.structure_required_directories.iter()),
        dart_list(config.architecture_layers.iter()),
        dart_list(config.architecture_allowed_dependencies.iter()),
        config.architecture_profile.clone(),
        dart_list(config.mvvm_views.iter()),
        dart_list(config.mvvm_view_models.iter()),
        dart_list(config.mvvm_models.iter()),
        dart_list(config.mvvm_repositories.iter()),
        config.mvvm_strict_view_model_boundary.to_string(),
        dart_list(config.architecture_denied_dependencies.iter()),
    ] {
        material.push_str(&line);
        material.push('\n');
    }
    let path = config.root.join("code-buster.toml");
    if let Ok(source) = std::fs::read_to_string(path) {
        material.push_str(&source);
        material.push('\n');
    }
    material
}

fn dart_list<I, T>(items: I) -> String
where
    I: IntoIterator<Item = T>,
    T: AsRef<str>,
{
    format!(
        "[{}]",
        items
            .into_iter()
            .map(|item| item.as_ref().to_owned())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn dart_map(values: &[(String, String)]) -> String {
    format!(
        "{{{}}}",
        values
            .iter()
            .map(|(key, value)| format!("{key}: RuleSeverity.{value}"))
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn rule_version_signature() -> String {
    let mut signature = String::new();
    for (index, metadata) in rule_catalog::RULE_METADATA.iter().enumerate() {
        if index > 0 {
            signature.push(',');
        }
        signature.push_str(metadata.id);
        // `String`'s `fmt::Write` implementation is infallible.
        let _ = write!(signature, "@{}", metadata.version);
    }
    signature
}

fn dart_pattern_rules(rules: &[PatternRule]) -> String {
    let mut value = String::from("[");
    for (index, rule) in rules.iter().enumerate() {
        if index > 0 {
            value.push_str(", ");
        }
        // `String`'s `fmt::Write` implementation is infallible.
        let _ = write!(
            value,
            "{{id: {}, severity: {}, pattern: {}, patternNot: {}, message: {}, suggestion: {}, fix: {}, category: {}}}",
            rule.id,
            rule.severity.as_str(),
            rule.pattern,
            rule.pattern_not,
            rule.message,
            rule.suggestion,
            rule.fix,
            rule.category,
        );
    }
    value.push(']');
    value
}
