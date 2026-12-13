//! Preserve the CLI's finding order and adjacent duplicate semantics.
use super::legacy_sort::dart_sort_indices;
use crate::findings::Finding;

pub(super) fn order_findings(findings: &mut Vec<Finding>) -> Result<(), String> {
    findings.sort_by_key(|finding| finding_family_rank(&finding.code));
    let style_start =
        findings.partition_point(|finding| finding_family_rank(&finding.code) < STYLE_FINDING_RANK);
    order_legacy_style_input(&mut findings[style_start..]);
    sort_style_findings_like_dart(findings, style_start)?;
    findings.dedup_by(|left, right| duplicate_finding(left, right));
    Ok(())
}

fn duplicate_finding(left: &Finding, right: &Finding) -> bool {
    !matches!(
        left.code.as_str(),
        "dart-dynamic"
            | "dart-json-cast-without-validation"
            | "large-number-ungrouped"
            | "nim-distinct-serialization-asymmetry"
            | "placeholder-identifier"
            | "rust-blocking-call-in-async"
    ) && left.code == right.code
        && left.path == right.path
        && left.line == right.line
        && left.end_line == right.end_line
        && left.message == right.message
        && left.related_files == right.related_files
}

const STYLE_FINDING_RANK: usize = 15;

fn finding_family_rank(code: &str) -> usize {
    // Keep exact IDs sorted for binary lookup; structure is a prefix family.
    const RANKS: &[(&str, usize)] = &[
        ("architecture-forbidden-dependency", 8),
        ("architecture-layer-cycle", 8),
        ("complex-function", 0),
        ("constant-argument-parameter", 3),
        ("cycle", 8),
        ("dead-file", 8),
        ("duplicate-block", 9),
        ("feature-flag", 13),
        ("goto-statement", 7),
        ("large-file", 7),
        ("long-function", 0),
        ("mvvm-forbidden-dependency", 8),
        ("near-duplicate-function", 10),
        ("parallel-contract-implementation", 11),
        ("repeated-condition", 12),
        ("single-product-factory", 2),
        ("single-use-trivial-wrapper", 1),
        ("unused-configuration-option", 6),
        ("unused-customization-hook", 4),
        ("unused-optional-parameter", 5),
    ];
    if code.starts_with("structure-") {
        return 14;
    }
    RANKS
        .binary_search_by_key(&code, |&(id, _)| id)
        .map_or(STYLE_FINDING_RANK, |index| RANKS[index].1)
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum LegacyStylePriority {
    Language(usize),
    Repository(usize),
    Unclassified,
}

fn order_legacy_style_input(findings: &mut [Finding]) {
    findings.sort_by(compare_legacy_style_input);
}

fn compare_legacy_style_input(left: &Finding, right: &Finding) -> std::cmp::Ordering {
    let left_priority = legacy_style_priority(left);
    let right_priority = legacy_style_priority(right);
    left_priority
        .cmp(&right_priority)
        .then_with(|| compare_legacy_language_ties(left, right, left_priority, right_priority))
}

fn legacy_style_priority(finding: &Finding) -> LegacyStylePriority {
    if let Some(rank) = legacy_repository_rule_rank(&finding.code) {
        return LegacyStylePriority::Repository(rank);
    }
    match legacy_language_rule_rank(finding) {
        STYLE_FINDING_RANK => LegacyStylePriority::Unclassified,
        rank => LegacyStylePriority::Language(rank),
    }
}

fn compare_legacy_language_ties(
    left: &Finding,
    right: &Finding,
    left_priority: LegacyStylePriority,
    right_priority: LegacyStylePriority,
) -> std::cmp::Ordering {
    match (left_priority, right_priority) {
        (LegacyStylePriority::Language(3), LegacyStylePriority::Language(3)) => {
            legacy_language_code_order(&left.code, &right.code)
                .then_with(|| compare_nim_findings(left, right))
        }
        (LegacyStylePriority::Language(_), LegacyStylePriority::Language(_)) => {
            legacy_language_code_order(&left.code, &right.code)
        }
        _ => std::cmp::Ordering::Equal,
    }
}

fn legacy_language_rule_rank(finding: &Finding) -> usize {
    if finding.code.starts_with("oop-") {
        return legacy_oop_rule_rank(&finding.path);
    }

    const PREFIX_RANKS: &[(&str, usize)] = &[
        ("html-", 0),
        ("css-", 1),
        ("wren-", 2),
        ("nim-", 3),
        ("lua-", 4),
        ("mojo-", 5),
        ("ts-", 6),
        ("js-", 6),
        ("react-", 6),
        ("svelte-", 6),
        ("go-", 7),
        ("py-", 8),
        ("fastapi-", 8),
        ("sql-", 9),
        ("rust-", 10),
        ("cargo-", 10),
        ("cpp-", 11),
        ("c-", 11),
        ("cs-", 12),
        ("java-", 13),
        ("dart-", 14),
        ("flutter-", 14),
    ];
    PREFIX_RANKS
        .iter()
        .find_map(|&(prefix, rank)| finding.code.starts_with(prefix).then_some(rank))
        .unwrap_or(STYLE_FINDING_RANK)
}

fn legacy_oop_rule_rank(path: &str) -> usize {
    match std::path::Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
        .unwrap_or_default()
    {
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => 6,
        "cs" => 12,
        "java" => 13,
        "dart" => 14,
        _ => STYLE_FINDING_RANK,
    }
}

fn legacy_language_code_order(left: &str, right: &str) -> std::cmp::Ordering {
    let family = |code: &str| usize::from(!code.starts_with("oop-"));
    family(left).cmp(&family(right)).then_with(|| {
        match (
            legacy_language_code_rank(left),
            legacy_language_code_rank(right),
        ) {
            (Some(left), Some(right)) => left.cmp(&right),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => left.cmp(right),
        }
    })
}

fn legacy_language_code_rank(code: &str) -> Option<usize> {
    const ORDERED_CODES: &[&str] = &[
        "mojo-deprecated-fn",
        "mojo-deprecated-let",
        "mojo-deprecated-alias",
        "mojo-parameter-decorator",
        "mojo-legacy-argument-convention",
        "mojo-legacy-stdlib-import",
        "mojo-string-index",
        "mojo-missing-raises",
        "rust-unwrap",
        "rust-expect",
        "rust-panic-macro",
        "rust-undocumented-unsafe-block",
        "rust-static-mut",
        "rust-raw-ownership-reconstruction",
        "rust-manual-send-sync-impl",
        "rust-mem-forget",
        "rust-dbg-macro",
        "rust-todo-macro",
        "rust-command-shell",
        "rust-panic-across-ffi-boundary",
        "rust-blocking-call-in-async",
        "rust-unbounded-channel",
        "dart-null-assertion",
        "dart-map-string-dynamic-boundary",
    ];
    ORDERED_CODES
        .iter()
        .position(|candidate| *candidate == code)
}

fn compare_nim_findings(left: &Finding, right: &Finding) -> std::cmp::Ordering {
    let project_finding =
        |finding: &Finding| finding.path == "." || finding.code == "nim-missing-test-for-module";
    project_finding(right)
        .cmp(&project_finding(left))
        .then_with(|| left.path.cmp(&right.path))
        .then_with(|| nim_finding_phase(&left.code).cmp(&nim_finding_phase(&right.code)))
        .then_with(|| left.line.cmp(&right.line))
        .then_with(|| nim_finding_tie_order(&left.code).cmp(&nim_finding_tie_order(&right.code)))
}

fn nim_finding_phase(code: &str) -> usize {
    match code {
        "nim-missing-test-for-module" | "nim-no-test-suite" => 0,
        "nim-exported-object-without-doc"
        | "nim-tuple-used-as-domain-type"
        | "nim-ref-object-inheritance"
        | "nim-missing-raises"
        | "nim-missing-doc"
        | "nim-broad-except" => 10,
        "nim-split-recursive-types" => 11,
        "nim-exported-template-missing-doc"
        | "nim-template-body-state-mutation"
        | "nim-state-restore-without-finally" => 20,
        "nim-average-openarray-risk"
        | "nim-divide-by-len-without-empty-check"
        | "nim-float-test-exact-equality" => 50,
        "nim-float-tests-missing-edge-cases" => 51,
        "nim-openarray-missing-empty-test" => 52,
        "nim-hook-overwrites-accumulator" => 80,
        "nim-distinct-serialization-asymmetry" => 81,
        "nim-update-blocking-io" | "nim-draw-loads-asset" => 100,
        "nim-input-in-draw" | "nim-per-frame-string-format" | "nim-sound-every-frame" => 110,
        "nim-render-state-not-restored" => 111,
        "nim-entity-access-after-destroy"
        | "nim-nil-component-access"
        | "nim-physics-variable-timestep"
        | "nim-draw-call-in-update"
        | "nim-hardcoded-screen-size"
        | "nim-debug-draw-not-gated" => 120,
        "nim-save-missing-version" => 121,
        "nim-camera-transform-leak" => 122,
        "nim-asset-loaded-not-freed" => 123,
        "nim-too-many-parameters" => 130,
        "nim-could-be-const" => 140,
        "nim-cast-usage" | "nim-return-instead-of-result" => 150,
        "nim-unordered-table-output" => 170,
        "nim-tainted-exec" => 171,
        "nim-exec-dynamic-command" => 172,
        "nim-std-import" | "nim-broad-import" | "nim-prefer-let" => 180,
        _ => 1000,
    }
}

fn nim_finding_tie_order(code: &str) -> usize {
    match code {
        "nim-exported-object-without-doc" | "nim-exported-template-missing-doc" => 0,
        "nim-tuple-used-as-domain-type" | "nim-template-body-state-mutation" => 1,
        "nim-ref-object-inheritance" | "nim-state-restore-without-finally" => 2,
        "nim-missing-raises" => 3,
        "nim-missing-doc" => 4,
        "nim-broad-except" => 5,
        _ => 1000,
    }
}

fn legacy_repository_rule_rank(code: &str) -> Option<usize> {
    const RULES: &[&str] = &[
        "tab-indent",
        "trailing-whitespace",
        "long-line",
        "todo-comment",
        "fixme-comment",
        "operation-on-same-value",
        "public-mutable-state",
        "commented-out-code",
        "placeholder-identifier",
        "mixed-boundary-responsibility",
        "repeated-policy-literal",
        "inconsistent-peer-file-naming",
        "changed-public-api-without-test",
        "changed-complexity-regression",
        "broad-refactor-in-focused-change",
        "style-drift-in-diff",
        "changed-behavior-without-test",
        "stale-contract-reference",
        "risky-change-without-test",
        "changed-duplicate-implementation",
        "optional-feature-bundle",
        "abstraction-cost-exceeds-use",
        "new-unused-declaration",
        "single-caller-wrapper",
        "unrelated-symbol-churn",
        "boolean-option-explosion",
        "caller-side-guard-duplication",
        "thin-dependency-for-trivial-capability",
        "excessive-comment-density",
        "narrating-implementation-comment",
        "trivial-comment-restatement",
        "single-method-delegating-class",
        "parallel-schema-definition",
        "suspicious-command-arg-space",
        "large-number-ungrouped",
        "large-inline-list",
        "needless-bool-branch",
        "css-duplicate-declaration-set",
        "css-design-token-drift",
        "html-parallel-control-pattern",
        "test-repeated-runtime-bootstrap",
        "sql-inline-string-concat",
        "ai-prompt-injection-instruction",
        "ai-untrusted-prompt-construction",
        "ai-model-output-execution",
        "rust-unpinned-git-dependency",
        "flutter-context-after-await",
    ];
    RULES.iter().position(|candidate| *candidate == code)
}

fn sort_style_findings_like_dart(findings: &mut Vec<Finding>, start: usize) -> Result<(), String> {
    if findings.len().saturating_sub(start) < 2 {
        return Ok(());
    }
    let mut order = (start..findings.len()).collect::<Vec<_>>();
    dart_sort_indices(&mut order, &|left, right| {
        let left = &findings[left];
        let right = &findings[right];
        if left.code.starts_with("nim-") && right.code.starts_with("nim-") {
            return compare_nim_findings(left, right);
        }
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
            .then_with(|| {
                let layout_rank = |code: &str| {
                    usize::from(!matches!(
                        code,
                        "tab-indent" | "trailing-whitespace" | "long-line"
                    ))
                };
                layout_rank(&left.code).cmp(&layout_rank(&right.code))
            })
    });
    let mut unsorted = findings.drain(start..).map(Some).collect::<Vec<_>>();
    for index in order {
        let Some(finding) = index
            .checked_sub(start)
            .and_then(|offset| unsorted.get_mut(offset))
            .and_then(Option::take)
        else {
            return Err("style finding scheduler produced an invalid permutation".to_owned());
        };
        findings.push(finding);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn legacy_language_order_is_total_for_known_and_unknown_rules() {
        let mut codes = vec![
            "rust-zeta",
            "rust-static-mut",
            "rust-alpha",
            "rust-unwrap",
            "rust-expect",
        ];

        codes.sort_by(|left, right| legacy_language_code_order(left, right));

        assert_eq!(
            codes,
            [
                "rust-unwrap",
                "rust-expect",
                "rust-static-mut",
                "rust-alpha",
                "rust-zeta",
            ]
        );
    }

    #[test]
    fn keeps_findings_with_distinct_related_evidence() {
        let first = Finding::structure(
            "oop-template-workflow-candidate",
            "Base.java".to_owned(),
            "same rendered workflow".to_owned(),
            "review",
            vec!["first/Child.java".to_owned()],
        );
        let second = Finding::structure(
            "oop-template-workflow-candidate",
            "Base.java".to_owned(),
            "same rendered workflow".to_owned(),
            "review",
            vec!["second/Child.java".to_owned()],
        );

        assert!(!duplicate_finding(&first, &second));
        assert!(duplicate_finding(&first, &first.clone()));
    }
}
