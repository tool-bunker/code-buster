use super::{SlashCommentMasker, finding, is_production_source};
use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
struct PolicyLiteral<'a> {
    concept: &'a str,
    literal: &'a str,
    path: &'a str,
    line: usize,
}

#[derive(Clone, Copy)]
struct PolicyConcept<'a> {
    name: &'a str,
    end: usize,
}

#[derive(Clone, Copy)]
struct CapturedPolicyConcept<'a> {
    concept: PolicyConcept<'a>,
    comparison: bool,
    named: bool,
}

struct PolicyTokenCaptures {
    locations: regex::CaptureLocations,
    literal: Option<usize>,
    concepts: [(Option<usize>, bool, bool); 3],
}

impl PolicyTokenCaptures {
    fn new() -> Self {
        let index = |name| {
            POLICY_TOKEN
                .capture_names()
                .position(|candidate| candidate == Some(name))
        };
        Self {
            locations: POLICY_TOKEN.capture_locations(),
            literal: index("literal"),
            concepts: [
                (index("named_comparison"), true, true),
                (index("comparison"), true, false),
                (index("named_only"), false, true),
            ],
        }
    }
}

#[derive(Clone, Copy)]
struct PolicyLocation<'a> {
    path: &'a str,
    line: usize,
}

struct PolicyGroup<'a> {
    first_seen: usize,
    locations: Vec<PolicyLocation<'a>>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct PolicyKey<'a> {
    scope: &'a str,
    concept: String,
    literal: &'a str,
}

type PolicyGroups<'a> = BTreeMap<PolicyKey<'a>, PolicyGroup<'a>>;

struct QualifiedPolicy<'groups, 'source> {
    concept: &'groups str,
    literal: &'source str,
    group: &'groups PolicyGroup<'source>,
    primary: &'groups PolicyLocation<'source>,
}

pub(super) fn repeated_policy_literals(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let literals = collect_policy_literals(context);
    let groups = group_policy_literals(literals);
    emit_repeated_policy_literals(qualify_policy_groups(&groups))
}

fn collect_policy_literals<'a>(context: &'a SourceAnalysisContext<'_>) -> Vec<PolicyLiteral<'a>> {
    let mut literals = Vec::new();
    let mut captures = PolicyTokenCaptures::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| is_production_source(path))
    {
        let mut comment_masker = SlashCommentMasker::default();
        for (index, line) in context.masked_lines(path).iter().enumerate() {
            let line = if path.ends_with(".py") {
                line.split_once('#').map_or(line.as_str(), |(code, _)| code)
            } else {
                line.as_str()
            };
            let code = comment_masker.code(line);
            // Unicode decimal digits are valid POLICY_TOKEN literals too.
            if code
                .bytes()
                .any(|byte| byte.is_ascii_digit() || !byte.is_ascii())
            {
                collect_line_policy_literals(
                    line,
                    &code,
                    path,
                    index + 1,
                    &mut literals,
                    &mut captures,
                );
            }
        }
    }
    literals
}

fn collect_line_policy_literals<'a>(
    line: &'a str,
    code: &str,
    path: &'a str,
    line_number: usize,
    literals: &mut Vec<PolicyLiteral<'a>>,
    captures: &mut PolicyTokenCaptures,
) {
    if NAMED_POLICY_CONSTANT.is_match(code) {
        return;
    }
    let first_line_literal = literals.len();
    let mut named = Vec::new();
    let mut comparison_concept: Option<PolicyConcept<'a>> = None;
    let mut named_concepts = Vec::new();

    let mut offset = 0;
    while let Some(matched) = POLICY_TOKEN.captures_read_at(&mut captures.locations, line, offset) {
        offset = matched.end();
        if code.get(matched.range()) != Some(matched.as_str()) {
            continue;
        }
        if let Some((start, end)) = captures
            .literal
            .and_then(|index| captures.locations.get(index))
        {
            let literal = &line[start..end];
            if let Some(concept) = comparison_concept.take()
                && is_policy_comparison(&line[concept.end..start])
                && !policy_literal_has_arithmetic_suffix(&line[end..])
            {
                push_line_policy_literal(
                    literals,
                    first_line_literal,
                    concept.name,
                    literal,
                    line,
                    path,
                    line_number,
                );
            }
            collect_named_policy_match(line, start, literal, &mut named_concepts, &mut named);
            continue;
        }

        let Some(captured) = captured_policy_concept(line, captures) else {
            continue;
        };
        comparison_concept = captured.comparison.then_some(captured.concept);
        if captured.named {
            named_concepts.push(captured.concept);
        }
    }

    for (concept, literal) in named {
        push_line_policy_literal(
            literals,
            first_line_literal,
            concept,
            literal,
            line,
            path,
            line_number,
        );
    }
}

fn captured_policy_concept<'a>(
    line: &'a str,
    captures: &PolicyTokenCaptures,
) -> Option<CapturedPolicyConcept<'a>> {
    let ((start, end), comparison, named) =
        captures
            .concepts
            .iter()
            .find_map(|&(index, comparison, named)| {
                index
                    .and_then(|index| captures.locations.get(index))
                    .map(|range| (range, comparison, named))
            })?;
    Some(CapturedPolicyConcept {
        concept: PolicyConcept {
            name: &line[start..end],
            end,
        },
        comparison,
        named,
    })
}

fn collect_named_policy_match<'a>(
    line: &str,
    literal_start: usize,
    literal: &'a str,
    concepts: &mut Vec<PolicyConcept<'a>>,
    matches: &mut Vec<(&'a str, &'a str)>,
) {
    if let Some(concept) = concepts
        .iter()
        .rev()
        .find(|concept| is_named_policy_gap(&line[concept.end..literal_start]))
        && !policy_literal_has_arithmetic_suffix(&line[literal_start + literal.len()..])
    {
        matches.push((concept.name, literal));
    }
    concepts.clear();
}

fn push_line_policy_literal<'a>(
    literals: &mut Vec<PolicyLiteral<'a>>,
    first_line_literal: usize,
    concept: &'a str,
    literal: &'a str,
    source_line: &str,
    path: &'a str,
    line: usize,
) {
    if is_excluded_policy_literal(concept, literal, source_line)
        || literals[first_line_literal..].iter().any(|existing| {
            existing.concept.eq_ignore_ascii_case(concept) && existing.literal == literal
        })
    {
        return;
    }
    literals.push(PolicyLiteral {
        concept,
        literal,
        path,
        line,
    });
}

fn is_policy_comparison(gap: &str) -> bool {
    matches!(gap.trim(), "<" | "<=" | ">" | ">=" | "==" | "!=")
}

fn policy_literal_has_arithmetic_suffix(suffix: &str) -> bool {
    suffix.trim_start().starts_with(['+', '-', '*', '/', '%'])
}

fn is_named_policy_gap(gap: &str) -> bool {
    !gap.contains([';', '+', '-', '*', '/', '%']) && gap.chars().count() <= 40
}

fn is_excluded_policy_literal(concept: &str, literal: &str, line: &str) -> bool {
    let normalized = literal.strip_suffix(".0").unwrap_or(literal);
    concept.eq_ignore_ascii_case("count")
        || (["min", "max"]
            .iter()
            .any(|excluded| concept.eq_ignore_ascii_case(excluded))
            && is_policy_call(line, concept))
        || matches!(normalized, "-1" | "0" | "1" | "2" | "10" | "100" | "1024")
}

fn is_policy_call(line: &str, concept: &str) -> bool {
    line.match_indices(concept)
        .any(|(start, _)| line[start + concept.len()..].trim_start().starts_with('('))
}

fn group_policy_literals<'a>(literals: Vec<PolicyLiteral<'a>>) -> PolicyGroups<'a> {
    let mut groups = PolicyGroups::new();
    for (order, literal) in literals.into_iter().enumerate() {
        let group = groups
            .entry(PolicyKey {
                scope: policy_scope(literal.path),
                concept: literal.concept.to_ascii_lowercase(),
                literal: literal.literal,
            })
            .or_insert_with(|| PolicyGroup {
                first_seen: order,
                locations: Vec::new(),
            });
        group.locations.push(PolicyLocation {
            path: literal.path,
            line: literal.line,
        });
    }
    groups
}

fn policy_scope(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn qualify_policy_groups<'groups, 'source>(
    groups: &'groups PolicyGroups<'source>,
) -> Vec<QualifiedPolicy<'groups, 'source>> {
    let mut qualified = Vec::new();
    for (key, group) in groups {
        let Some(primary) = group.locations.first() else {
            continue;
        };
        if group
            .locations
            .iter()
            .any(|location| location.path != primary.path)
        {
            qualified.push(QualifiedPolicy {
                concept: &key.concept,
                literal: key.literal,
                group,
                primary,
            });
        }
    }
    qualified.sort_unstable_by_key(|policy| policy.group.first_seen);
    qualified
}

fn emit_repeated_policy_literals(policies: Vec<QualifiedPolicy<'_, '_>>) -> Vec<Finding> {
    policies
        .into_iter()
        .map(|policy| {
            finding(
                "repeated-policy-literal",
                policy.primary.path,
                policy.primary.line,
                format!(
                    "policy literal `{}` for `{}` appears {} times without a shared name",
                    policy.literal,
                    policy.concept,
                    policy.group.locations.len()
                ),
                "medium",
                related_policy_paths(&policy),
            )
        })
        .collect()
}

fn related_policy_paths(policy: &QualifiedPolicy<'_, '_>) -> Vec<String> {
    let mut related = Vec::new();
    for location in &policy.group.locations {
        if location.path != policy.primary.path
            && related
                .last()
                .is_none_or(|previous| previous != location.path)
        {
            related.push(location.path.to_owned());
        }
    }
    related
}

static NAMED_POLICY_CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:pub(?:\([^)]*\))?|export|public|private|protected|static|final)\s+)*(?:const|static|final)\s+(?:[A-Za-z_][\w:<>]*\s+)?[A-Z][A-Z0-9_]*\s*(?::[^=]+)?=").unwrap()
});

static POLICY_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:(?P<named_comparison>capacity|limit|max|min|retries|retry|threshold|timeout)\b|(?P<comparison>(?:attempts?|capacity|complexity|count|depth|files?|height|limit|lines?|max|min|retries|retry|score|size|threshold|timeout|width)\w*)|(?P<named_only>Duration(?:::[A-Za-z_]\w*)?)\b)|(?P<literal>-?\b\d+(?:\.\d+)?\b))").unwrap()
});

#[cfg(test)]
#[test]
fn preserves_unicode_policy_literals_and_comment_boundaries() {
    let source = "Duration::from_secs(٤٥);\n\
if (size > ٣٠) reject();\n\
if (width > /* threshold 50 */ 60) reject();\n\
if (height > 70) reject(); // timeout = 80\n";
    let sources = BTreeMap::from([("src/a.rs".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let literals = collect_policy_literals(&context);

    assert_eq!(
        literals
            .iter()
            .map(|literal| (literal.concept, literal.literal, literal.line))
            .collect::<Vec<_>>(),
        vec![
            ("Duration::from_secs", "٤٥", 1),
            ("size", "٣٠", 2),
            ("width", "60", 3),
            ("height", "70", 4),
        ]
    );
}
