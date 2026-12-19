use super::*;

struct SingleUseCandidate<'a> {
    contract: &'a Class,
    implementation: &'a Class,
}

struct SingleUseUsage<'a> {
    candidate: SingleUseCandidate<'a>,
    references: usize,
    constructions: usize,
}

pub(super) fn single_use_abstractions(project: &Project) -> Vec<Finding> {
    let candidates = discover_single_use_candidates(project);
    aggregate_single_use_usage(candidates, project)
        .into_iter()
        .filter(single_use_abstraction_qualifies)
        .map(single_use_abstraction_finding)
        .collect()
}

fn discover_single_use_candidates(project: &Project) -> Vec<SingleUseCandidate<'_>> {
    project
        .classes
        .iter()
        .filter(|class| {
            (1..=2).contains(&class.methods.len())
                && class.methods.iter().all(|m| m.is_empty)
                && class.fields.is_empty()
        })
        .filter_map(|contract| {
            unique_single_use_implementor(project, contract).map(|implementation| {
                SingleUseCandidate {
                    contract,
                    implementation,
                }
            })
        })
        .collect()
}

fn unique_single_use_implementor<'a>(project: &'a Project, contract: &Class) -> Option<&'a Class> {
    let mut implementors = project.classes.iter().filter(|class| {
        class.interfaces.len() == 1
            && class.interfaces[0] == contract.name
            && class.parent.is_none()
            && !class.has_mixin
    });
    let implementation = implementors.next()?;
    implementors.next().is_none().then_some(implementation)
}

fn aggregate_single_use_usage<'a>(
    candidates: Vec<SingleUseCandidate<'a>>,
    project: &Project,
) -> Vec<SingleUseUsage<'a>> {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());
    if candidates.is_empty() {
        return Vec::new();
    }
    let mut references = BTreeMap::new();
    let mut constructions = BTreeMap::new();
    for candidate in &candidates {
        references.insert(candidate.contract.name.as_str(), 0);
        constructions.insert(candidate.implementation.name.as_str(), 0);
    }
    for source in project.sources.values() {
        for token in WORD.find_iter(source) {
            if let Some(count) = references.get_mut(token.as_str()) {
                *count += 1;
            }
            if let Some(count) = constructions.get_mut(token.as_str())
                && source[token.end()..].trim_start().starts_with('(')
            {
                *count += 1;
            }
        }
    }
    candidates
        .into_iter()
        .map(|candidate| SingleUseUsage {
            references: references[candidate.contract.name.as_str()],
            constructions: constructions[candidate.implementation.name.as_str()],
            candidate,
        })
        .collect()
}

fn single_use_abstraction_qualifies(usage: &SingleUseUsage<'_>) -> bool {
    let contract = usage.candidate.contract;
    let implementation = usage.candidate.implementation;
    let mut operations = contract
        .methods
        .iter()
        .map(|m| (m.name.as_str(), m.parameters.as_ref().map(Vec::len)))
        .collect::<BTreeMap<_, _>>();
    if operations.len() != contract.methods.len() {
        return false;
    }
    for method in implementation
        .methods
        .iter()
        .filter(|m| !m.is_static && !m.is_constructor)
    {
        if operations.remove(method.name.as_str()) != Some(method.parameters.as_ref().map(Vec::len))
            || !is_small_behavior(&method.body)
        {
            return false;
        }
    }
    operations.is_empty()
        && implementation.fields.is_empty()
        && usage.references <= 2
        && usage.constructions == 1
}

fn single_use_abstraction_finding(usage: SingleUseUsage<'_>) -> Finding {
    crate::oop_rules::single_use_abstraction_finding(
        usage.candidate.contract.methods.len(),
        &usage.candidate.contract.name,
        &usage.candidate.implementation.name,
        &usage.candidate.contract.path,
        usage.candidate.contract.line,
        &usage.candidate.implementation.path,
    )
}

struct MiddleManUsage<'a> {
    class: &'a Class,
    field: String,
    forwarding_count: usize,
    method_count: usize,
}

pub(super) fn middle_men(project: &Project) -> Vec<Finding> {
    middle_man_candidates(project)
        .filter_map(aggregate_middle_man_usage)
        .filter(middle_man_qualifies)
        .map(middle_man_finding)
        .collect()
}

fn middle_man_candidates(project: &Project) -> impl Iterator<Item = &Class> {
    project
        .classes
        .iter()
        .filter(|class| class.parent.is_none() && class.interfaces.is_empty() && !class.has_mixin)
}

fn aggregate_middle_man_usage(class: &Class) -> Option<MiddleManUsage<'_>> {
    let private_fields = class
        .fields
        .iter()
        .filter(|field| !field.is_static && field.name.starts_with('_'))
        .map(|field| field.name.clone())
        .collect::<BTreeSet<_>>();
    if private_fields.is_empty() {
        return None;
    }
    let methods = class
        .methods
        .iter()
        .filter(|method| {
            !method.is_static && !method.is_constructor && !method.name.starts_with('_')
        })
        .collect::<Vec<_>>();
    if methods.len() < 3 || (methods.len() < 5 && !only_public_operations(class)) {
        return None;
    }
    let mut forwarding = BTreeMap::<String, usize>::new();
    for method in &methods {
        if let Some(field) = direct_forward(method, &private_fields) {
            *forwarding.entry(field).or_default() += 1;
        }
    }
    let (field, forwarding_count) = forwarding
        .into_iter()
        .max_by(|left, right| left.1.cmp(&right.1).then_with(|| right.0.cmp(&left.0)))?;
    Some(MiddleManUsage {
        class,
        field,
        forwarding_count,
        method_count: methods.len(),
    })
}

fn only_public_operations(class: &Class) -> bool {
    class.fields.len() == 1
        && class
            .methods
            .iter()
            .all(|m| m.is_constructor || (!m.is_static && !m.name.starts_with('_')))
}

fn middle_man_qualifies(usage: &MiddleManUsage<'_>) -> bool {
    crate::oop_rules::forwarding_threshold(usage.forwarding_count, usage.method_count)
}

fn middle_man_finding(usage: MiddleManUsage<'_>) -> Finding {
    finding(
        "oop-middle-man-delegation",
        &usage.class.path,
        usage.class.line,
        format!(
            "{} forwards {} of {} public methods unchanged to {}",
            usage.class.name, usage.forwarding_count, usage.method_count, usage.field
        ),
        "high",
        Vec::new(),
    )
}

fn direct_forward(method: &Method, fields: &BTreeSet<String>) -> Option<String> {
    let body = method.body.trim();
    let body = body.strip_prefix("return ").unwrap_or(body).trim();
    let body = body.strip_suffix(';').unwrap_or(body).trim();
    let capture = DIRECT_CALL.captures(body)?;
    if capture[2] != method.name || !fields.contains(&capture[1]) {
        return None;
    }
    let arguments = quote_aware_split_top_level_with_angles(&capture[3], b',')
        .into_iter()
        .filter(|argument| !argument.trim().is_empty())
        .map(|argument| argument.trim().to_owned())
        .collect::<Vec<_>>();
    let parameters = method
        .parameters
        .as_ref()?
        .iter()
        .map(|parameter| parameter.name.clone())
        .collect::<Vec<_>>();
    (arguments == parameters).then(|| capture[1].to_owned())
}

fn is_small_behavior(body: &str) -> bool {
    let body = body.trim();
    !body.is_empty()
        && body.len() <= 180
        && !COMPLEX_BEHAVIOR.is_match(body)
        && !body.contains('?')
        && !TYPE_CALL.is_match(body)
}
