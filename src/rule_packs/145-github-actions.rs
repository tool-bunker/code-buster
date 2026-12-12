use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "github-actions",
    "github-actions",
    &[],
    None,
    false,
    false,
    analyze,
);

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    use crate::github_actions_rules::{analyze, analyze_contracts, local_targets, verification};

    let mut findings = analyze_contracts(context.source_context, context.selected_rule)?;
    if !matches!(
        context.selected_rule,
        Some(local_targets::RULE | verification::RULE)
    ) {
        findings.extend(analyze(context.source_context));
    }
    Ok(RulePackOutput::findings(findings))
}
