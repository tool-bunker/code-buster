use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "react",
    "react",
    &["javascript", "typescript"],
    Some("react"),
    false,
    false,
    analyze,
);

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    Ok(RulePackOutput::findings(crate::react_rules::analyze(
        context.source_context,
    )))
}
