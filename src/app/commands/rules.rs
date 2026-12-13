use serde::Serialize;

use crate::app::{CommandResult, Outcome};
use crate::config::{Config, absolute_root};
use crate::finding_controls;
use crate::languages::registry::{Language, select};
use crate::options::{PreviewOptions, ReportFormat};
use crate::rule_catalog::{RULE_DESCRIPTORS, RULE_METADATA, RuleDescriptor, RuleMetadata};

#[derive(Serialize)]
struct RulesReport<'a> {
    #[serde(rename = "schemaVersion")]
    schema_version: u8,
    command: &'static str,
    rules: &'a [RenderedRule],
}

#[derive(Serialize)]
struct RenderedRule {
    id: &'static str,
    language: &'static str,
    group: &'static str,
    mode: &'static str,
    title: &'static str,
    #[serde(rename = "inactiveReason", skip_serializing_if = "Option::is_none")]
    inactive_reason: Option<&'static str>,
}

pub fn execute(options: &PreviewOptions) -> CommandResult {
    let root = absolute_root(&options.root)?;
    let config = Config::load_from_root(root)?;
    let languages = select(&config.language, &config.languages)?;
    let rules = select_catalog_rules(&config, &languages, options.inactive_rules);

    match &options.format {
        ReportFormat::Json => print_json(options, &rules),
        _ => super::write_report(options, |writer| print_text(writer, &rules)),
    }?;
    Ok(Outcome::Success)
}

fn select_catalog_rules(
    config: &Config,
    languages: &[Language],
    inactive_only: bool,
) -> Vec<RenderedRule> {
    RULE_DESCRIPTORS
        .iter()
        .zip(RULE_METADATA)
        .filter(|(descriptor, metadata)| catalog_includes(descriptor, metadata, config, languages))
        .filter_map(|(descriptor, _)| {
            let mode = mode_for(descriptor, config);
            if inactive_only && mode != "off" {
                return None;
            }
            Some(render_rule(descriptor, config, mode))
        })
        .collect()
}

fn catalog_includes(
    descriptor: &RuleDescriptor,
    metadata: &RuleMetadata,
    config: &Config,
    languages: &[Language],
) -> bool {
    if descriptor.mvvm && !config.dart_mvvm_enabled() {
        return false;
    }
    if metadata.languages.is_empty() {
        descriptor.language == "all"
            || languages
                .iter()
                .any(|language| language.id == descriptor.language)
    } else {
        languages
            .iter()
            .any(|language| metadata.languages.contains(&language.id))
    }
}

fn render_rule(descriptor: &RuleDescriptor, config: &Config, mode: &'static str) -> RenderedRule {
    RenderedRule {
        id: descriptor.id,
        language: descriptor.language,
        group: descriptor.group,
        mode,
        title: descriptor.title,
        inactive_reason: inactive_reason(descriptor, config, mode),
    }
}

fn inactive_reason(
    descriptor: &RuleDescriptor,
    config: &Config,
    mode: &'static str,
) -> Option<&'static str> {
    if mode != "off" {
        return None;
    }
    Some(if config.disabled_rules.contains(descriptor.id) {
        "explicitly disabled"
    } else if descriptor.group == "architecture" {
        "requires architecture configuration"
    } else if descriptor.group == "domain" {
        "requires a detected or configured domain profile"
    } else {
        "disabled by group or rule mode"
    })
}

fn print_json(options: &PreviewOptions, rules: &[RenderedRule]) -> Result<(), String> {
    let output = serde_json::to_string(&RulesReport {
        schema_version: 3,
        command: "rules",
        rules,
    })
    .map_err(|error| format!("failed to encode rules report: {error}"))?;
    super::write_report(options, |writer| writeln!(writer, "{output}"))
}

fn print_text(writer: &mut dyn std::io::Write, rules: &[RenderedRule]) -> std::io::Result<()> {
    writeln!(writer, "Code Buster rules")?;
    for rule in rules {
        let reason = rule
            .inactive_reason
            .map_or_else(String::new, |reason| format!(" ({reason})"));
        writeln!(
            writer,
            "{:<7} {} [{}/{}] — {}{}",
            rule.mode, rule.id, rule.language, rule.group, rule.title, reason
        )?;
    }
    Ok(())
}

fn mode_for(descriptor: &RuleDescriptor, config: &Config) -> &'static str {
    if config.disabled_rules.contains(descriptor.id) {
        return "off";
    }
    stable_mode(finding_controls::mode_for_code(
        descriptor.id,
        config,
        descriptor.group,
    ))
}

fn stable_mode(mode: &str) -> &'static str {
    match mode {
        "off" => "off",
        "report" => "report",
        _ => "count",
    }
}
