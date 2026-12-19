use super::*;

pub(super) const PACK: RulePack = RulePack {
    needs_functions: |only| {
        only.is_none_or(|id| {
            matches!(
                id,
                "unused-private-function" | "unused-private-method" | "test-only-private-function"
            )
        })
    },
    ..RulePack::main(
        "local-dead-code",
        "local-dead-code",
        &[
            "javascript",
            "typescript",
            "cpp",
            "rust",
            "go",
            "python",
            "java",
            "dart",
            "csharp",
        ],
        None,
        true,
        false,
        analyze,
    )
};

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    let mut findings = crate::rules::local_dead_code::analyze(
        context.source_context,
        context.functions,
        context.selected_rule,
    );
    findings.retain(|finding| {
        finding.code != "test-only-private-function"
            || !context.prepared.selected_test_files.contains(&finding.path)
    });
    Ok(RulePackOutput::findings(findings))
}
