use super::*;

#[derive(Clone, Copy)]
struct SingleUseAbstractionCandidate<'a> {
    contract: &'a OopClass,
    implementation: &'a OopClass,
}

#[derive(Default)]
struct SingleUseUsageIndex<'a> {
    contract_references: BTreeMap<&'a str, usize>,
    constructions: BTreeMap<&'a str, usize>,
}

pub(super) fn single_use_abstractions(project: &Project) -> Vec<Finding> {
    let candidates = collect_single_use_abstraction_candidates(project);
    let usage = aggregate_single_use_usage(project, &candidates);
    emit_single_use_abstraction_findings(candidates, &usage)
}

fn collect_single_use_abstraction_candidates(
    project: &Project,
) -> Vec<SingleUseAbstractionCandidate<'_>> {
    let mut implementations_by_contract = BTreeMap::<&str, Vec<&OopClass>>::new();
    for implementation in project.classes.iter().filter(|class| {
        !class.is_interface && class.parent.is_none() && class.interfaces.len() == 1
    }) {
        if let Some(contract_name) = implementation.interfaces.first() {
            implementations_by_contract
                .entry(contract_name)
                .or_default()
                .push(implementation);
        }
    }

    project
        .classes
        .iter()
        .filter(|class| class.is_interface && (1..=2).contains(&class.methods.len()))
        .filter_map(|contract| {
            let implementations = implementations_by_contract.get(contract.name.as_str())?;
            let [implementation] = implementations.as_slice() else {
                return None;
            };
            Some(SingleUseAbstractionCandidate {
                contract,
                implementation,
            })
        })
        .collect()
}

fn aggregate_single_use_usage<'a>(
    project: &Project,
    candidates: &[SingleUseAbstractionCandidate<'a>],
) -> SingleUseUsageIndex<'a> {
    static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b\w+\b").unwrap());
    let mut usage = SingleUseUsageIndex::default();
    if candidates.is_empty() {
        return usage;
    }
    for candidate in candidates {
        usage
            .contract_references
            .insert(&candidate.contract.name, 0);
        usage
            .constructions
            .insert(&candidate.implementation.name, 0);
    }
    // Count all candidate names in one pass over the masked project.
    for source in project.sources.values() {
        let mut new_end = None;
        for token in WORD.find_iter(source) {
            let name = token.as_str();
            if let Some(count) = usage.contract_references.get_mut(name) {
                *count += 1;
            }
            if let Some(end) = new_end
                && source[end..token.start()].trim().is_empty()
                && let Some(count) = usage.constructions.get_mut(name)
            {
                *count += 1;
            }
            new_end = (name == "new").then_some(token.end());
        }
    }
    usage
}

fn qualifies_as_single_use_abstraction(
    candidate: SingleUseAbstractionCandidate<'_>,
    usage: &SingleUseUsageIndex<'_>,
) -> bool {
    candidate.implementation.fields.is_empty()
        && matching_operations(candidate.contract, candidate.implementation)
        && usage
            .constructions
            .get(candidate.implementation.name.as_str())
            .copied()
            == Some(1)
        && usage
            .contract_references
            .get(candidate.contract.name.as_str())
            .copied()
            .is_some_and(|references| references <= 2)
}

fn matching_operations(contract: &OopClass, implementation: &OopClass) -> bool {
    let mut operations = contract
        .methods
        .iter()
        .map(|m| (m.name.as_str(), m.parameters.len()))
        .collect::<BTreeMap<_, _>>();
    if operations.len() != contract.methods.len() {
        return false;
    }
    for method in implementation
        .methods
        .iter()
        .filter(|m| !m.is_static && m.name != implementation.name && m.name != "constructor")
    {
        if operations.remove(method.name.as_str()) != Some(method.parameters.len())
            || !is_trivial_owned_behavior(&method.body)
        {
            return false;
        }
    }
    operations.is_empty()
}

fn emit_single_use_abstraction_findings(
    mut candidates: Vec<SingleUseAbstractionCandidate<'_>>,
    usage: &SingleUseUsageIndex<'_>,
) -> Vec<Finding> {
    candidates.sort_by(|left, right| {
        (&left.contract.path, left.contract.line).cmp(&(&right.contract.path, right.contract.line))
    });
    candidates
        .into_iter()
        .filter(|candidate| qualifies_as_single_use_abstraction(*candidate, usage))
        .map(|candidate| {
            single_use_abstraction_finding(
                candidate.contract.methods.len(),
                &candidate.contract.name,
                &candidate.implementation.name,
                &candidate.contract.path,
                candidate.contract.line,
                &candidate.implementation.path,
            )
        })
        .collect()
}

fn is_trivial_owned_behavior(body: &str) -> bool {
    let normalized = body.trim();
    !normalized.is_empty()
        && normalized.len() <= 180
        && !COMPLEX_BEHAVIOR.is_match(normalized)
        && !normalized.contains('?')
        && !NEW_EXPRESSION.is_match(normalized)
        && normalized.matches(';').count() <= 1
}

struct MiddleManCandidate<'a> {
    owner: &'a OopClass,
    public_method_count: usize,
    forwarding_counts: BTreeMap<&'a str, usize>,
}

struct QualifiedMiddleMan<'a> {
    owner: &'a OopClass,
    public_method_count: usize,
    field: &'a str,
    forwarded_count: usize,
}

pub(super) fn middle_men(project: &Project) -> Vec<Finding> {
    let candidates = collect_middle_man_candidates(project);
    emit_middle_man_findings(candidates)
}

fn collect_middle_man_candidates(project: &Project) -> Vec<MiddleManCandidate<'_>> {
    project
        .classes
        .iter()
        .filter_map(aggregate_middle_man_candidate)
        .collect()
}

fn aggregate_middle_man_candidate(owner: &OopClass) -> Option<MiddleManCandidate<'_>> {
    let methods = owner
        .methods
        .iter()
        .filter(|m| m.is_public && !m.is_static && m.name != owner.name && m.name != "constructor");
    let public_method_count = methods.clone().count();
    if !eligible_forwarder(owner, public_method_count) {
        return None;
    }
    let mut forwarding_counts = BTreeMap::<&str, usize>::new();
    for method in methods {
        if let Some(field) = forwarded_field(method, &owner.fields) {
            *forwarding_counts.entry(field).or_default() += 1;
        }
    }
    Some(MiddleManCandidate {
        owner,
        public_method_count,
        forwarding_counts,
    })
}

fn eligible_forwarder(owner: &OopClass, count: usize) -> bool {
    if owner.is_interface
        || owner.parent.is_some()
        || !owner.interfaces.is_empty()
        || owner.fields.is_empty()
    {
        return false;
    }
    if count >= 5 {
        return true;
    }
    count >= 3
        && owner.fields.len() == 1
        && owner.methods.iter().all(|m| {
            m.name == owner.name || m.name == "constructor" || (m.is_public && !m.is_static)
        })
}

fn qualify_middle_man_candidate(
    candidate: MiddleManCandidate<'_>,
) -> Option<QualifiedMiddleMan<'_>> {
    let (field, forwarded_count) = candidate
        .forwarding_counts
        .into_iter()
        .max_by(|left, right| left.1.cmp(&right.1).then_with(|| right.0.cmp(left.0)))?;
    forwarding_threshold(forwarded_count, candidate.public_method_count).then_some(
        QualifiedMiddleMan {
            owner: candidate.owner,
            public_method_count: candidate.public_method_count,
            field,
            forwarded_count,
        },
    )
}

fn emit_middle_man_findings(candidates: Vec<MiddleManCandidate<'_>>) -> Vec<Finding> {
    candidates
        .into_iter()
        .filter_map(qualify_middle_man_candidate)
        .map(|candidate| {
            finding(
                "oop-middle-man-delegation",
                &candidate.owner.path,
                candidate.owner.line,
                format!(
                    "{} forwards {} of {} public methods unchanged to {}",
                    candidate.owner.name,
                    candidate.forwarded_count,
                    candidate.public_method_count,
                    candidate.field
                ),
                "high",
                Vec::new(),
            )
        })
        .collect()
}

fn forwarded_field<'a>(method: &'a OopMethod, fields: &BTreeSet<String>) -> Option<&'a str> {
    let call = FORWARDED_CALL.captures(&method.body)?;
    let field = call.get(1)?.as_str();
    if call[2] != method.name || !fields.contains(field) {
        return None;
    }
    let parameters = method
        .parameters
        .iter()
        .map(|parameter| parameter.name.as_str());
    let arguments_match = if call[3].trim().is_empty() {
        method.parameters.is_empty()
    } else {
        call[3].split(',').map(str::trim).eq(parameters)
    };
    arguments_match.then_some(field)
}
