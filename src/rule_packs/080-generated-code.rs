use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "generated-code",
    "generated-code",
    &[],
    None,
    false,
    false,
    analyze,
);

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    let findings = crate::generated_code_risks::analyze(context.source_context, |code| {
        context.selected_rule.is_none_or(|selected| selected == code)
            && crate::engine::execution_plan::rule_active(code, &context.prepared.config, "")
    });
    Ok(RulePackOutput::findings(findings))
}
