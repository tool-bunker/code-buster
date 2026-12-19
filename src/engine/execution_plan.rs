use std::collections::BTreeSet;

use super::rule_packs::{RULE_PACKS, RulePack, RulePackPhase};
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
    selected_rule: Option<&'a str>,
    main: Vec<&'static RulePack>,
    after_main: Vec<&'static RulePack>,
    pub(super) needs_functions: bool,
    pub(super) needs_yagni_index: bool,
    pub(super) needs_dart_index: bool,
    needs_graph: bool,
}

impl<'a> ExecutionPlan<'a> {
    pub fn new<'lang>(
        options: &'a PreviewOptions,
        config: &Config,
        languages: impl Iterator<Item = &'lang str>,
    ) -> Self {
        let languages = languages.collect::<BTreeSet<_>>();
        let selected_rule = (!options.only.is_empty()).then_some(options.only.as_str());
        let only_families = selected_rule.and_then(packs_for_rule);
        let active = selected_rule.is_none_or(|id| rule_active(id, config, &options.finding_group));
        let allows = |family: &str| {
            active && only_families.is_none_or(|families| families.contains(&family))
        };

        // Custom and imported rules retain the full schedule. A selected pack can emit
        // more than the requested rule. An aggregate rule only runs when all
        // its prerequisite packs are scheduled, including its after-main pack.
        let needs_graph = only_families.is_none()
            || rule_catalog::RULE_METADATA.iter().any(|metadata| {
                metadata.requirements.contains(&"graph")
                    && metadata.packs.iter().all(|family| allows(family))
            });
        let mut plan = Self {
            selected_rule,
            main: Vec::new(),
            after_main: Vec::new(),
            needs_functions: false,
            needs_yagni_index: false,
            needs_dart_index: false,
            needs_graph,
        };
        let has_dart = languages.contains("dart");
        for pack in RULE_PACKS {
            if !allows(pack.family) || !pack.applies_to(&languages, &config.frameworks) {
                continue;
            }
            plan.needs_dart_index |= has_dart && pack.languages.contains(&"dart");
            plan.needs_functions |= (pack.needs_functions)(selected_rule);
            plan.needs_yagni_index |= pack.needs_yagni_index;
            match pack.phase {
                RulePackPhase::Main => plan.main.push(pack),
                RulePackPhase::AfterMain => plan.after_main.push(pack),
            }
        }
        plan
    }

    pub(super) fn packs(&self) -> impl Iterator<Item = &'static RulePack> + '_ {
        self.main.iter().chain(&self.after_main).copied()
    }

    pub fn selected_rule(&self) -> Option<&str> {
        self.selected_rule
    }

    pub fn needs_graph(&self) -> bool {
        self.needs_graph
    }
}

pub(super) fn rule_active(code: &str, config: &Config, requested_group: &str) -> bool {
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
