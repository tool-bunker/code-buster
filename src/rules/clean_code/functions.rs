mod regions;

use super::peer_naming::file_stem;
use super::{SlashCommentMasker, count_byte, finding, is_test};
use crate::findings::Finding;
use crate::generic_rules::mask_generic_rule_strings;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

const MIN_LINES: usize = 8;

pub(super) fn mixed_boundary_responsibilities(
    context: &SourceAnalysisContext<'_>,
    clean: &super::CleanFiles<'_>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        if clean.contains(path) || is_test(path) {
            continue;
        }
        analyze_boundaries(path, regions::blocks(context, path), &mut findings);
    }
    findings
}

type BoundaryGroups = BTreeMap<&'static str, BTreeMap<String, usize>>;

fn analyze_boundaries(path: &str, blocks: Vec<FunctionBlock>, findings: &mut Vec<Finding>) {
    let mut groups = BoundaryGroups::new();
    for function in blocks {
        if function.lines < MIN_LINES || ORCHESTRATOR_NAME.is_match(&function.name) {
            continue;
        }
        let boundaries = BOUNDARIES
            .iter()
            .filter_map(|(name, pattern)| {
                let found = pattern.is_match(&function.body)
                    || (path.ends_with(".py") && python_boundary(name, &function.body));
                found.then_some(*name)
            })
            .collect::<Vec<_>>();
        if let [boundary] = boundaries.as_slice() {
            if *boundary != "telemetry" {
                groups
                    .entry(*boundary)
                    .or_default()
                    .insert(function.name, function.line);
            }
        } else if boundaries.len() >= 3 {
            findings.push(finding(
                "mixed-boundary-responsibility",
                path,
                function.line,
                format!(
                    "{} directly coordinates {} boundaries",
                    function.name,
                    boundaries.join(", ")
                ),
                "medium",
                Vec::new(),
            ));
        }
    }
    record_file_boundaries(path, groups, findings);
}

fn python_boundary(name: &str, body: &str) -> bool {
    static HTTP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\b(?:requests|httpx)\s*\.\s*(?:get|post|put|patch|delete|head)\s*\(").unwrap()
    });
    static OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bwith\s+open\s*\(").unwrap());
    match name {
        "network" => HTTP.is_match(body),
        "filesystem" => OPEN.is_match(body),
        _ => false,
    }
}

fn record_file_boundaries(path: &str, mut groups: BoundaryGroups, findings: &mut Vec<Finding>) {
    groups.retain(|_, names| names.len() >= 2);
    if groups.len() >= 3 || (groups.len() == 2 && groups.values().all(|names| names.len() >= 4)) {
        let line = groups
            .values()
            .flat_map(|names| names.values())
            .min()
            .copied()
            .unwrap_or(1);
        let examples = groups
            .iter()
            .map(|(boundary, names)| {
                let mut examples = names.iter().collect::<Vec<_>>();
                examples.sort_by_key(|(_, line)| *line);
                let pair = examples
                    .into_iter()
                    .take(2)
                    .map(|(name, _)| name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{boundary} ({pair})")
            })
            .collect::<Vec<_>>()
            .join(", ");
        findings.push(finding(
            "mixed-file-responsibilities",
            path,
            line,
            format!("separate functions handle {examples}"),
            "medium",
            Vec::new(),
        ));
    }
}

pub(super) fn changed_public_api_without_test(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    if !context.has_changed_base() || context.changed_paths().is_empty() {
        return Vec::new();
    }
    let changed_tests = context
        .changed_paths()
        .iter()
        .filter(|path| is_test(path))
        .collect::<Vec<_>>();
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        if !context.changed_paths().contains(path) || is_test(path) {
            continue;
        }
        let Some(index) = context
            .masked_lines(path)
            .iter()
            .position(|line| PUBLIC_API.is_match(line))
        else {
            continue;
        };
        let concepts = path_concepts(path);
        let related_test = changed_tests
            .iter()
            .any(|test| !path_concepts(test).is_disjoint(&concepts));
        if !related_test {
            findings.push(finding(
                "changed-public-api-without-test",
                path,
                index + 1,
                "changed public API has no concept-related changed test".to_owned(),
                "medium",
                Vec::new(),
            ));
        }
    }
    findings
}

pub(super) fn changed_complexity_regressions(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    if !context.has_changed_base() || context.base_sources().is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        let Some(before) = context.base_sources().get(path) else {
            continue;
        };
        let script = crate::complexity::is_script(path);
        let (old_blocks, current_blocks) = if script {
            (
                regions::script_complexity(before),
                regions::script_complexity(&context.sources()[path]),
            )
        } else {
            (
                function_blocks(&mask_generic_rule_strings(before, path), false),
                function_blocks(context.masked_lines(path), false),
            )
        };
        let old_functions = old_blocks
            .into_iter()
            .map(|function| (function.name.clone(), function))
            .collect::<BTreeMap<_, _>>();
        for current in current_blocks {
            let Some(old) = old_functions.get(&current.name) else {
                continue;
            };
            let current_complexity = complexity(&current.body, script);
            let old_complexity = complexity(&old.body, script);
            if current_complexity >= 10 && current_complexity - old_complexity >= 4 {
                let mut regression = finding(
                    "changed-complexity-regression",
                    path,
                    current.line,
                    format!(
                        "{} complexity increased from {old_complexity} to {current_complexity}",
                        current.name
                    ),
                    "high",
                    Vec::new(),
                );
                regression.end_line = current.line + current.lines - 1;
                findings.push(regression);
            }
        }
    }
    findings
}

#[derive(Clone)]
struct FunctionBlock {
    name: String,
    body: String,
    line: usize,
    lines: usize,
}

fn function_blocks(masked_lines: &[String], multiline: bool) -> Vec<FunctionBlock> {
    let mut comment_masker = SlashCommentMasker::default();
    let lines = masked_lines
        .iter()
        .map(|line| comment_masker.code(line))
        .collect::<Vec<_>>();
    let mut result = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let Some(header) = declaration_header(&lines[index..], multiline) else {
            index += 1;
            continue;
        };
        let Some(declaration) = FUNCTION_DECLARATION.captures(&header) else {
            index += 1;
            continue;
        };
        if declaration
            .name("name")
            .is_some_and(|name| is_control_flow_name(name.as_str()))
        {
            index += 1;
            continue;
        }
        let (body, end, seen_brace) = collect_function_body(&lines, index);
        if seen_brace {
            result.push(FunctionBlock {
                name: declaration.name("name").unwrap().as_str().to_owned(),
                body,
                line: index + 1,
                lines: end.min(lines.len() - 1) - index + 1,
            });
        }
        index = end + 1;
    }
    result
}

fn declaration_header<'a>(lines: &'a [Cow<'_, str>], multiline: bool) -> Option<Cow<'a, str>> {
    let first = lines[0].as_ref();
    if !first.contains('(') || first.contains("=>") {
        return None;
    }
    if first.contains('{') {
        return first.contains(')').then_some(Cow::Borrowed(first));
    }
    if !multiline || first.contains(';') {
        return None;
    }
    // Bound lookahead on incomplete declarations and stop at statement boundaries.
    for (index, line) in lines.iter().enumerate().take(32).skip(1) {
        if line.contains('{') {
            return Some(Cow::Owned(lines[..=index].join(" ")));
        }
        if line.contains([';', '}']) || line.contains("=>") {
            break;
        }
    }
    None
}

fn collect_function_body(lines: &[Cow<'_, str>], start: usize) -> (String, usize, bool) {
    let mut depth = 0isize;
    let mut seen_brace = false;
    let mut body = String::new();
    let mut end = start;
    while end < lines.len() {
        let line = &lines[end];
        body.push_str(line);
        body.push('\n');
        let opens = count_byte(line, b'{');
        let closes = count_byte(line, b'}');
        seen_brace |= opens > 0;
        depth += opens - closes;
        if seen_brace && depth <= 0 {
            break;
        }
        end += 1;
    }
    (body, end, seen_brace)
}

fn is_control_flow_name(name: &str) -> bool {
    matches!(
        name,
        "if" | "for" | "foreach" | "while" | "switch" | "catch" | "try"
    )
}

fn complexity(body: &str, script: bool) -> usize {
    // Keep ternaries, but skip optional access, nullish defaults and
    // optional TypeScript properties.
    let code = if script && body.contains('?') {
        SCRIPT_QUESTION_MARKS.replace_all(body, " ")
    } else {
        Cow::Borrowed(body)
    };
    1 + COMPLEXITY_TOKEN.find_iter(&code).count()
}

fn path_concepts(path: &str) -> BTreeSet<String> {
    let ignored = ["src", "lib", "test", "tests", "spec", "index", "main"];
    file_stem(path)
        .to_ascii_lowercase()
        .split(['_', '-', '.'])
        .filter(|part| part.len() >= 3 && !ignored.contains(part))
        .map(str::to_owned)
        .collect()
}

static ORCHESTRATOR_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:main|bootstrap|migrate|transaction)\b").unwrap());

static BOUNDARIES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("persistence", Regex::new(r"(?i)\b(?:repository|database|db)\s*\.\s*\w+\s*\(|\b(?:connection|transaction)\s*\.\s*(?:execute|query|insert|update|delete)\s*\(|\bexecuteSql\s*\(").unwrap()),
        ("network", Regex::new(r"(?i)\b(?:fetch|request|(?:https?|client)\s*\.\s*(?:get|post|put|patch|delete|send|request))\s*\(").unwrap()),
        ("filesystem", Regex::new(r"(?:^|[^:\w]|[^:]:)(?:File|Directory)\s*\(|\b(?:readAs|writeAs|openSync|readFile|writeFile)\s*\(").unwrap()),
        ("process", Regex::new(r"\bProcess\s*\.\s*(?:run|start)\s*\(|\b(?:child_process|subprocess)\s*\.\s*(?:exec|spawn|run|Popen|call|check_call|check_output)\s*\(|\b(?:std::process::)?Command::new\s*\(").unwrap()),
        ("telemetry", Regex::new(r"(?i)\b(?:analytics|telemetry|metrics|track)\s*\.\s*\w+\s*\(").unwrap()),
        ("navigation", Regex::new(r"\b(?:Navigator\s*\.\s*\w+|(?i:redirect|navigate))\s*\(").unwrap()),
    ]
});

static PUBLIC_API: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:export\s+|public\s+|abstract\s+interface\s+class\s+|class\s+[A-Z])")
        .unwrap()
});

static FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:public|private|protected|internal|static|final|async|export)\s+)*(?:[A-Za-z_$][\w$<>,?\[\].]*\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*\([^;]*\)\s*(?:async\s*)?(?:=>|\{)").unwrap()
});

static SCRIPT_QUESTION_MARKS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\?[?.:]").expect("fixed script question mark pattern"));
static COMPLEXITY_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?").unwrap());
