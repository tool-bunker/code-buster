use super::*;

pub(super) const PACK: RulePack = RulePack::main(
    "test-quality",
    "test-quality",
    &[],
    None,
    false,
    false,
    analyze,
);

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    Ok(RulePackOutput::findings(
        crate::rules::test_quality::analyze(
            context.source_context,
            context.prepared.config.include_all || context.prepared.config.include_tests,
            &context.prepared.selected_test_files,
        ),
    ))
}
