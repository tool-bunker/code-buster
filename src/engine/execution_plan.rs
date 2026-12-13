use std::collections::BTreeSet;

use crate::config::Config;
use crate::finding_controls;
use crate::options::PreviewOptions;
use crate::rule_catalog;

pub(super) fn validate_selection(options: &PreviewOptions, config: &Config) -> Result<(), String> {
    let id = options.only.as_str();
    if id.is_empty()
        || rule_catalog::metadata(id).is_some()
        || config.pattern_rules.iter().any(|rule| rule.id == id)
    {
        return Ok(());
    }
    // A provider can legitimately report no findings for the selected rule.
    if !options.ingest_sarif.is_empty()
        && id
            .strip_prefix("external:")
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(provider, rule)| !provider.is_empty() && !rule.is_empty())
    {
        return Ok(());
    }
    let closest = rule_catalog::RULE_METADATA
        .iter()
        .map(|rule| rule.id)
        .chain(config.pattern_rules.iter().map(|rule| rule.id.as_str()))
        .filter(|candidate| candidate.len().abs_diff(id.len()) <= 2 && candidate.len() < 128)
        .map(|candidate| (strsim::osa_distance(id, candidate), candidate))
        .filter(|(distance, _)| *distance <= 2)
        .min();
    let hint = closest.map_or_else(String::new, |(_, candidate)| {
        format!(" Did you mean '{candidate}'?")
    });
    Err(format!(
        "Unknown rule '{id}' for --only.{hint} Run 'cb rules' to list available rules."
    ))
}

pub struct ExecutionPlan<'a> {
    languages: BTreeSet<&'a str>,
    only_families: Option<&'static [&'static str]>,
    selected_rule: Option<&'a str>,
    selected_rule_active: bool,
}

impl<'a> ExecutionPlan<'a> {
    pub fn new(
        options: &'a PreviewOptions,
        config: &Config,
        languages: impl Iterator<Item = &'a str>,
    ) -> Self {
        let only_families = if options.only.is_empty() {
            None
        } else {
            packs_for_rule(&options.only)
        };
        let selected_rule_active =
            options.only.is_empty() || rule_active(&options.only, config, &options.finding_group);
        Self {
            languages: languages.collect(),
            only_families,
            selected_rule: (!options.only.is_empty()).then_some(options.only.as_str()),
            selected_rule_active,
        }
    }

    pub fn allows(&self, family: &str) -> bool {
        self.selected_rule_active
            && self
                .only_families
                .is_none_or(|families| families.contains(&family))
    }

    pub fn selects_language(&self, language: &str) -> bool {
        self.languages.contains(language)
    }

    pub fn selected_rule(&self) -> Option<&str> {
        self.selected_rule
    }

    pub fn needs_graph(&self) -> bool {
        // Custom and imported rules retain the full schedule. A selected pack can emit
        // more than the requested rule, so honor every rule owned by that pack.
        self.only_families.is_none()
            || rule_catalog::RULE_METADATA.iter().any(|metadata| {
                metadata.requirements.contains(&"graph")
                    && metadata.packs.iter().any(|family| self.allows(family))
            })
    }
}

fn rule_active(code: &str, config: &Config, requested_group: &str) -> bool {
    if config.disabled_rules.contains(code) {
        return false;
    }
    let group = rule_catalog::descriptor(code).map_or("security", |descriptor| descriptor.group);
    (requested_group.is_empty() || requested_group == group)
        && finding_controls::mode_for_code(code, config, group) != "off"
}

fn packs_for_rule(code: &str) -> Option<&'static [&'static str]> {
    rule_catalog::metadata(code).map(|metadata| metadata.packs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uses_pack_routing_from_canonical_rule_metadata() {
        assert_eq!(
            packs_for_rule("oop-feature-envy"),
            Some(&["dart-oop", "oop", "csharp", "typescript"][..])
        );
        assert_eq!(
            packs_for_rule("dart-null-assertion"),
            Some(&["dart-null-assertion"][..])
        );
        assert_eq!(packs_for_rule("tab-indent"), Some(&["layout"][..]));
    }
}
