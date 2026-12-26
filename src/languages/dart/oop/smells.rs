use super::super::quote_aware_split_top_level_with_angles;
use super::{
    Class, Field, Method, Project, WHITESPACE, base_type, direct_body, finding, mask_strings,
    matching_delimiter, next_non_whitespace,
};
use crate::dart_null_assertion::dart_source_with_interpolations;
use crate::findings::Finding;
use crate::languages::line_at;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

static SWITCH_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bswitch\s*\(").unwrap());
static CASE_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bcase\s+(.+?)(?:\s+when\s+.+?)?\s*:").unwrap());
static CALL_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*(?:<[^;(){}]+>)?\s*\(").unwrap());
static UNSUPPORTED_THROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bthrow\s+(?:UnsupportedError|UnimplementedError)\s*\(").unwrap()
});
const CONTROL_WORDS: &[&str] = &["if", "for", "while", "switch", "catch", "assert"];

pub(super) fn data_clumps(project: &Project) -> Vec<Finding> {
    let mut groups = BTreeMap::<String, Vec<(String, usize)>>::new();
    for (path, method) in all_methods(project) {
        let Some(parameters) = &method.parameters else {
            continue;
        };
        if parameters.len() < 3 {
            continue;
        }
        let mut values = parameters
            .iter()
            .map(|parameter| format!("{} {}", parameter.type_name, parameter.name))
            .collect::<Vec<_>>();
        values.sort();
        let names = values
            .iter()
            .filter_map(|parameter| parameter.split_whitespace().next_back())
            .collect::<BTreeSet<_>>();
        if names.contains("id")
            && names.contains("severity")
            && (names.contains("message") || names.contains("group"))
        {
            continue;
        }
        groups
            .entry(values.join("|"))
            .or_default()
            .push((path.to_owned(), method.line));
    }
    grouped_occurrence_findings(groups, "oop-data-clump", "high", |key, count, paths| {
        let names = key
            .split('|')
            .filter_map(|parameter| parameter.split_whitespace().next_back())
            .collect::<Vec<_>>()
            .join(", ");
        format!("Parameters {names} recur together in {count} declarations across {paths} files")
    })
}

pub(super) fn strategy_dispatch(project: &Project) -> Vec<Finding> {
    let mut groups = BTreeMap::<String, Vec<(String, usize)>>::new();
    for (path, source) in &project.sources {
        let code = dart_source_with_interpolations(source, &mask_strings(source));
        for switch in switch_blocks(&code) {
            let cases = switch_cases(&switch.body);
            if cases.len() < 3 {
                continue;
            }
            let call_sets = cases
                .iter()
                .map(|(_, body)| call_names(body).into_iter().collect::<BTreeSet<_>>())
                .collect::<Vec<_>>();
            if call_sets.iter().any(BTreeSet::is_empty) || !has_distinct_calls(&call_sets) {
                continue;
            }
            let mut labels = cases
                .into_iter()
                .map(|(label, _)| label)
                .collect::<Vec<_>>();
            labels.sort();
            groups
                .entry(labels.join("|"))
                .or_default()
                .push((path.to_owned(), line_at(&code, switch.start)));
        }
    }
    grouped_occurrence_findings(
        groups,
        "oop-repeated-strategy-dispatch",
        "medium",
        |key, count, paths| {
            format!(
                "{count} switches repeat dispatch for {} across {paths} files",
                key.split('|').collect::<Vec<_>>().join(", ")
            )
        },
    )
}

fn has_distinct_calls(call_sets: &[BTreeSet<String>]) -> bool {
    fn assign(
        index: usize,
        sets: &[BTreeSet<String>],
        owners: &mut BTreeMap<String, usize>,
        visited: &mut BTreeSet<String>,
    ) -> bool {
        for call in &sets[index] {
            if !visited.insert(call.clone()) {
                continue;
            }
            if owners
                .get(call)
                .copied()
                .is_none_or(|owner| assign(owner, sets, owners, visited))
            {
                owners.insert(call.clone(), index);
                return true;
            }
        }
        false
    }
    let mut owners = BTreeMap::new();
    (0..call_sets.len()).all(|index| assign(index, call_sets, &mut owners, &mut BTreeSet::new()))
}

pub(super) fn interface_pressure(project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    for contract in project.classes.iter().filter(|class| {
        class
            .methods
            .iter()
            .filter(|method| method.is_empty)
            .count()
            >= 4
    }) {
        let contract_methods = contract
            .methods
            .iter()
            .filter(|method| method.is_empty)
            .map(|method| method.name.clone())
            .collect::<BTreeSet<_>>();
        let rejecting = project
            .classes
            .iter()
            .filter(|class| class.interfaces.contains(&contract.name))
            .filter_map(|class| {
                let methods = class
                    .methods
                    .iter()
                    .filter(|method| {
                        contract_methods.contains(&method.name)
                            && throws_unsupported(&direct_body(&method.body))
                    })
                    .map(|method| method.name.clone())
                    .collect::<BTreeSet<_>>();
                (!methods.is_empty()).then_some((class, methods))
            })
            .collect::<Vec<_>>();
        let rejected_count = rejecting
            .iter()
            .map(|(_, methods)| methods.len())
            .sum::<usize>();
        let rejected_methods = rejecting
            .iter()
            .flat_map(|(_, methods)| methods.iter().cloned())
            .collect::<BTreeSet<_>>();
        if rejecting.len() < 2 || rejected_count < 3 || rejected_methods.len() < 2 {
            continue;
        }
        let related = rejecting
            .iter()
            .map(|(class, _)| class.path.clone())
            .filter(|path| path != &contract.path)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        findings.push(finding(
            "oop-interface-segregation-pressure",
            &contract.path,
            contract.line,
            format!(
                "{} has {} operations; {} implementors contain {} rejected implementations across {} operations",
                contract.name,
                contract_methods.len(),
                rejecting.len(),
                rejected_count,
                rejected_methods.len()
            ),
            "high",
            related,
        ));
    }
    findings
}

pub(super) fn state_behavior(project: &Project) -> Vec<Finding> {
    project
        .classes
        .iter()
        .filter_map(state_behavior_finding)
        .collect()
}

fn state_behavior_finding(class: &Class) -> Option<Finding> {
    for field in class.fields.iter().filter(|field| {
        !field.is_static
            && !field.is_final
            && !field.is_const
            && ["State", "Status", "Phase"]
                .iter()
                .any(|suffix| field.type_name.ends_with(suffix))
    }) {
        if !state_field_is_assigned(class, field) {
            continue;
        }
        let Some((cases, methods)) = repeated_state_cases(class, field) else {
            continue;
        };
        return Some(finding(
            "oop-state-behavior-candidate",
            &class.path,
            class.line,
            format!(
                "{} switches on mutable {} across {} methods for {}",
                class.name,
                field.name,
                methods.len(),
                cases.split('|').collect::<Vec<_>>().join(", ")
            ),
            "medium",
            Vec::new(),
        ));
    }
    None
}

fn state_field_is_assigned(class: &Class, field: &Field) -> bool {
    let assignment =
        Regex::new(&format!(r"\b(?:this\.)?{}\s*=", regex::escape(&field.name))).unwrap();
    class
        .methods
        .iter()
        .any(|method| assignment.is_match(&direct_body(&method.body)))
}

fn repeated_state_cases(class: &Class, field: &Field) -> Option<(String, BTreeSet<String>)> {
    let mut methods_by_cases = BTreeMap::<String, BTreeSet<String>>::new();
    for method in &class.methods {
        for switch in switch_blocks(&method.body) {
            let Some(case_key) =
                qualifying_state_case_key(&switch.expression, &switch.body, &field.name)
            else {
                continue;
            };
            methods_by_cases
                .entry(case_key)
                .or_default()
                .insert(method.name.clone());
        }
    }
    methods_by_cases
        .into_iter()
        .find(|(_, methods)| methods.len() >= 3)
}

fn qualifying_state_case_key(
    expression: &str,
    switch_body: &str,
    field_name: &str,
) -> Option<String> {
    if !switches_on_state_field(expression, field_name) {
        return None;
    }
    let mut labels = switch_cases(switch_body)
        .into_iter()
        .map(|(label, _)| label)
        .collect::<Vec<_>>();
    if labels.len() < 3 {
        return None;
    }
    labels.sort();
    Some(labels.join("|"))
}

fn switches_on_state_field(expression: &str, field_name: &str) -> bool {
    let expression = expression.trim();
    expression == field_name || expression.strip_prefix("this.") == Some(field_name)
}

pub(super) fn refused_bequests(project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    for base in project.classes.iter().filter(|class| {
        class
            .methods
            .iter()
            .filter(|method| !method.is_static && !method.is_constructor)
            .map(|method| &method.name)
            .collect::<BTreeSet<_>>()
            .len()
            >= 4
    }) {
        let methods = base
            .methods
            .iter()
            .filter(|method| !method.is_static && !method.is_constructor)
            .map(|method| method.name.clone())
            .collect::<BTreeSet<_>>();
        let rejecting = project
            .classes
            .iter()
            .filter(|class| class.parent.as_deref() == Some(base.name.as_str()))
            .filter_map(|class| {
                let rejected = class
                    .methods
                    .iter()
                    .filter(|method| {
                        method.is_override
                            && methods.contains(&method.name)
                            && throws_unsupported(&direct_body(&method.body))
                    })
                    .map(|method| method.name.clone())
                    .collect::<BTreeSet<_>>();
                (rejected.len() >= 2).then_some((class, rejected))
            })
            .collect::<Vec<_>>();
        let rejected = rejecting
            .iter()
            .flat_map(|(_, methods)| methods.iter().cloned())
            .collect::<BTreeSet<_>>();
        if rejecting.len() < 2 || rejected.len() < 3 {
            continue;
        }
        findings.push(finding(
            "oop-refused-bequest",
            &base.path,
            base.line,
            format!(
                "{} has {} inherited operations rejected by {} direct subclasses",
                base.name,
                rejected.len(),
                rejecting.len()
            ),
            "high",
            rejecting
                .iter()
                .map(|(class, _)| class.path.clone())
                .filter(|path| path != &base.path)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect(),
        ));
    }
    findings
}

pub(super) fn repeated_adapter_mappings(project: &Project) -> Vec<Finding> {
    let mut groups = BTreeMap::<String, Vec<(String, usize)>>::new();
    for (path, method) in all_methods(project) {
        let Some(parameters) = &method.parameters else {
            continue;
        };
        let Some(return_type) = method.return_type.as_deref() else {
            continue;
        };
        if parameters.len() != 1 {
            continue;
        }
        let parameter = &parameters[0];
        let target = base_type(return_type);
        let body = direct_body(&method.body);
        let matches = constructor_mappings(&body, &target, &parameter.name);
        if matches.len() != 1 || matches[0].len() < 3 {
            continue;
        }
        let mut fields = matches[0].clone();
        fields.sort();
        groups
            .entry(
                std::iter::once(base_type(&parameter.type_name))
                    .chain(std::iter::once(target))
                    .chain(fields)
                    .collect::<Vec<_>>()
                    .join("|"),
            )
            .or_default()
            .push((path.to_owned(), method.line));
    }
    grouped_occurrence_findings(
        groups,
        "oop-repeated-adapter-mapping",
        "high",
        |key, count, paths| {
            let mut parts = key.split('|');
            let source = parts.next().unwrap_or_default();
            let target = parts.next().unwrap_or_default();
            format!(
                "{source} to {target} mapping is repeated in {count} functions across {paths} files"
            )
        },
    )
}

fn constructor_mappings(body: &str, target: &str, source: &str) -> Vec<Vec<String>> {
    let pattern = Regex::new(&format!(r"\b{}\s*\(", regex::escape(target))).unwrap();
    let mut matches = Vec::new();
    for call in pattern.find_iter(body) {
        let open = call.end() - 1;
        let Some(close) = matching_delimiter(body, open, b'(', b')') else {
            continue;
        };
        let mut fields = Vec::new();
        let mut valid = true;
        for argument in quote_aware_split_top_level_with_angles(&body[open + 1..close], b',') {
            if argument.trim().is_empty() {
                continue;
            }
            let regex = Regex::new(&format!(
                r"^\s*([A-Za-z_$][\w$]*)\s*:\s*{}\.([A-Za-z_$][\w$]*)\s*$",
                regex::escape(source)
            ))
            .unwrap();
            if let Some(capture) = regex.captures(argument) {
                fields.push(format!("{}={}", &capture[1], &capture[2]));
            } else {
                valid = false;
                break;
            }
        }
        if valid && !fields.is_empty() {
            matches.push(fields);
        }
    }
    matches
}

struct Workflow<'a> {
    class: &'a Class,
    method: &'a Method,
    calls: Vec<String>,
}

struct TemplateWorkflowMatch<'workflow, 'project> {
    left: &'workflow Workflow<'project>,
    right: &'workflow Workflow<'project>,
    varying_call: usize,
}

pub(super) fn template_workflows(project: &Project) -> Vec<Finding> {
    let workflows = collect_template_workflow_candidates(project);
    aggregate_template_workflow_matches(&workflows)
        .into_iter()
        .filter_map(template_workflow_finding)
        .collect()
}

fn collect_template_workflow_candidates(project: &Project) -> Vec<Workflow<'_>> {
    let mut workflows = Vec::new();
    for class in project
        .classes
        .iter()
        .filter(|class| class.parent.is_some())
    {
        for method in class.methods.iter().filter(|method| {
            method.is_override && method.name != "analyze" && !method.name.starts_with("visit")
        }) {
            let calls = call_names(&direct_body(&method.body));
            if (4..=10).contains(&calls.len()) {
                workflows.push(Workflow {
                    class,
                    method,
                    calls,
                });
            }
        }
    }
    workflows.sort_by(|left, right| {
        left.class
            .path
            .cmp(&right.class.path)
            .then_with(|| left.method.line.cmp(&right.method.line))
    });
    workflows
}

fn aggregate_template_workflow_matches<'workflow, 'project>(
    workflows: &'workflow [Workflow<'project>],
) -> Vec<TemplateWorkflowMatch<'workflow, 'project>> {
    let mut matches = Vec::new();
    let mut reported = BTreeSet::new();
    for (left_index, left) in workflows.iter().enumerate() {
        for right in &workflows[left_index + 1..] {
            let Some(varying_call) = workflow_variation(left, right) else {
                continue;
            };
            if reported.insert(workflow_pair_key(left, right)) {
                matches.push(TemplateWorkflowMatch {
                    left,
                    right,
                    varying_call,
                });
            }
        }
    }
    matches
}

fn workflow_variation(left: &Workflow<'_>, right: &Workflow<'_>) -> Option<usize> {
    if left.class.path == right.class.path
        || left.class.parent != right.class.parent
        || left.method.name != right.method.name
        || left.calls.len() != right.calls.len()
    {
        return None;
    }
    let mut varying = None;
    for (index, (left_call, right_call)) in left.calls.iter().zip(&right.calls).enumerate() {
        if left_call == right_call {
            continue;
        }
        if varying.replace(index).is_some() {
            return None;
        }
    }
    varying
}

fn workflow_pair_key(left: &Workflow<'_>, right: &Workflow<'_>) -> String {
    let (first, second) = if left.class.name <= right.class.name {
        (&left.class.name, &right.class.name)
    } else {
        (&right.class.name, &left.class.name)
    };
    format!("{first}|{second}")
}

fn template_workflow_finding(workflow: TemplateWorkflowMatch<'_, '_>) -> Option<Finding> {
    let left_varying = workflow.left.calls.get(workflow.varying_call)?;
    let right_varying = workflow.right.calls.get(workflow.varying_call)?;
    Some(finding(
        "oop-template-workflow-candidate",
        &workflow.left.class.path,
        workflow.left.method.line,
        format!(
            "{}.{} and {}.{} repeat {} calls and vary only {} versus {}",
            workflow.left.class.name,
            workflow.left.method.name,
            workflow.right.class.name,
            workflow.right.method.name,
            workflow.left.calls.len() - 1,
            left_varying,
            right_varying
        ),
        "high",
        vec![workflow.right.class.path.clone()],
    ))
}

fn all_methods(project: &Project) -> Vec<(&str, &Method)> {
    project
        .functions
        .iter()
        .map(|(path, method)| (path.as_str(), method))
        .chain(project.classes.iter().flat_map(|class| {
            class
                .methods
                .iter()
                .map(|method| (class.path.as_str(), method))
        }))
        .collect()
}

struct SwitchBlock {
    expression: String,
    body: String,
    start: usize,
}

fn switch_blocks(body: &str) -> Vec<SwitchBlock> {
    let mut result = Vec::new();
    for matched in SWITCH_START.find_iter(body) {
        let Some(round_open) = body[matched.start()..matched.end()]
            .find('(')
            .map(|offset| matched.start() + offset)
        else {
            continue;
        };
        let Some(round_close) = matching_delimiter(body, round_open, b'(', b')') else {
            continue;
        };
        let curly_open = next_non_whitespace(body, round_close + 1);
        if body.as_bytes().get(curly_open) != Some(&b'{') {
            continue;
        }
        let Some(curly_close) = matching_delimiter(body, curly_open, b'{', b'}') else {
            continue;
        };
        result.push(SwitchBlock {
            expression: body[round_open + 1..round_close].to_owned(),
            body: body[curly_open + 1..curly_close].to_owned(),
            start: matched.start(),
        });
    }
    result
}

fn switch_cases(body: &str) -> Vec<(String, String)> {
    let labels = CASE_LABEL
        .captures_iter(body)
        .filter_map(|capture| {
            let whole = capture.get(0)?;
            let label = capture.get(1)?;
            Some((
                whole.start(),
                whole.end(),
                WHITESPACE
                    .replace_all(label.as_str().trim(), " ")
                    .into_owned(),
            ))
        })
        .collect::<Vec<_>>();
    let mut cases = Vec::with_capacity(labels.len());
    let mut labels = labels.into_iter().peekable();
    while let Some((_, start, label)) = labels.next() {
        let end = labels
            .peek()
            .map_or(body.len(), |(next_start, _, _)| *next_start);
        if let Some(case_body) = body.get(start..end) {
            cases.push((label, case_body.to_owned()));
        }
    }
    cases
}

fn is_distributed_repetition(occurrences: usize, paths: usize) -> bool {
    occurrences >= 3 && paths >= 2
}

fn grouped_occurrence_findings(
    groups: BTreeMap<String, Vec<(String, usize)>>,
    code: &str,
    confidence: &str,
    message: impl Fn(&str, usize, usize) -> String,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (key, mut occurrences) in groups {
        let paths = occurrences
            .iter()
            .map(|(path, _)| path.clone())
            .collect::<BTreeSet<_>>();
        if !is_distributed_repetition(occurrences.len(), paths.len()) {
            continue;
        }
        occurrences.sort();
        let first = &occurrences[0];
        findings.push(finding(
            code,
            &first.0,
            first.1,
            message(&key, occurrences.len(), paths.len()),
            confidence,
            paths.into_iter().filter(|path| path != &first.0).collect(),
        ));
    }
    findings
}

fn call_names(body: &str) -> Vec<String> {
    CALL_NAME
        .captures_iter(body)
        .filter_map(|capture| {
            let whole = capture.get(0).unwrap();
            let previous = body[..whole.start()]
                .split(|character: char| !character.is_ascii_alphanumeric() && character != '_')
                .rfind(|word| !word.is_empty());
            let name = capture[1].to_owned();
            (!CONTROL_WORDS.contains(&name.as_str()) && !matches!(previous, Some("const" | "new")))
                .then_some(name)
        })
        .collect()
}

fn throws_unsupported(body: &str) -> bool {
    UNSUPPORTED_THROW.is_match(body)
}

#[cfg(test)]
mod panic_hardening_tests {
    use super::{call_names, switch_blocks, switch_cases};

    #[test]
    fn skips_incomplete_switches_without_changing_complete_case_parsing() {
        let blocks = switch_blocks(
            "switch (unfinished\n\
             switch (kind) {\n\
               case Kind.alpha: runAlpha();\n\
               case Kind.beta when enabled: runBeta();\n\
               case Kind.gamma: runGamma();\n\
             }",
        );

        assert_eq!(blocks.len(), 1);
        let cases = switch_cases(&blocks[0].body);
        assert_eq!(
            cases
                .iter()
                .map(|(label, _)| label.as_str())
                .collect::<Vec<_>>(),
            ["Kind.alpha", "Kind.beta", "Kind.gamma"]
        );
        assert_eq!(
            cases
                .iter()
                .flat_map(|(_, body)| call_names(body))
                .collect::<Vec<_>>(),
            ["runAlpha", "runBeta", "runGamma"]
        );
        assert!(switch_cases("case Kind.unfinished").is_empty());
    }
}
