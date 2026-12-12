use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "inline-suppressions",
    "inline-suppressions",
    &["javascript", "python", "rust", "typescript"],
    None,
    false,
    false,
    analyze,
);

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    Ok(RulePackOutput::findings(
        crate::finding_controls::unknown_suppressions(
            context.source_context.sources(),
            &context.prepared.config,
        ),
    ))
}
