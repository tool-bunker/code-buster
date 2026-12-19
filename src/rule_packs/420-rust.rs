use super::*;

pub(super) const PACK: RulePack = RulePack {
    needs_functions: crate::rust_rules::needs_functions,
    ..RulePack::main("rust", "rust", &["rust"], None, true, false, analyze)
};

fn analyze(context: &RulePackContext<'_, '_, '_>) -> Result<RulePackOutput, String> {
    let mut output = crate::rust_rules::analyze_profiled(
        context.source_context,
        context.functions,
        context.collect_timings,
        context.selected_rule,
    );
    // A standalone test helper has the same panic policy as an inline test.
    output.findings.retain(|finding| {
        !matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect" | "rust-panic-macro")
            || !context.prepared.selected_test_files.contains(&finding.path)
    });
    Ok(RulePackOutput {
        findings: output.findings,
        shared_durations_microseconds: output.shared_durations_microseconds,
        rule_durations_microseconds: output.rule_durations_microseconds,
    })
}
