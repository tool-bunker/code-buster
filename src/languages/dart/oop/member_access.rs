use super::{
    Class, Method, Parameter, Project, base_type, direct_body, excluded_analysis_class, finding,
    mask_strings, matching_delimiter, next_non_whitespace,
};
use crate::dart_null_assertion::dart_source_with_interpolations;
use crate::findings::Finding;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn message_chains(project: &Project) -> Vec<Finding> {
    let mut findings = Vec::new();
    for class in project
        .classes
        .iter()
        .filter(|class| !excluded_analysis_class(class))
    {
        let mut count = 0;
        let mut methods = 0;
        let mut maximum = 0;
        for method in class.methods.iter().filter(|method| !method.is_constructor) {
            let direct = direct_body(&method.body);
            let depths = chain_depths(&direct);
            if depths.is_empty() {
                continue;
            }
            methods += 1;
            count += depths.len();
            maximum = maximum.max(depths.into_iter().max().unwrap_or(0));
        }
        if count >= 3 && methods >= 2 {
            findings.push(finding(
                "oop-message-chain",
                &class.path,
                class.line,
                format!(
                    "{} contains {} collaboration chains of at least four hops across {} methods (maximum {})",
                    class.name, count, methods, maximum
                ),
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}

pub(super) fn chain_depths(body: &str) -> Vec<usize> {
    let direct = direct_body(body);
    let source = dart_source_with_interpolations(&direct, &mask_strings(&direct));
    collect_chain_depths(&source)
}

fn collect_chain_depths(source: &str) -> Vec<usize> {
    let bytes = source.as_bytes();
    let mut depths = Vec::new();
    let mut index = 0usize;
    while index < bytes.len() {
        if !(bytes[index].is_ascii_alphabetic() || matches!(bytes[index], b'_' | b'$')) {
            index += 1;
            continue;
        }
        let Some(depth) = chain_root_depth(source, index) else {
            index += 1;
            continue;
        };
        let cursor = chain_identifier_end(bytes, index);
        let cursor = skip_chain_call(source, cursor, &mut depths);
        index = traverse_chain(source, cursor, depth, &mut depths).max(index + 1);
    }
    depths
}

enum ChainTransition {
    Assertion,
    Index(usize),
    Member(usize),
    Stop,
}

fn traverse_chain(
    source: &str,
    mut cursor: usize,
    mut depth: usize,
    depths: &mut Vec<usize>,
) -> usize {
    let mut recordable = true;
    loop {
        cursor = next_non_whitespace(source, cursor);
        match chain_transition(source, cursor, depths) {
            ChainTransition::Assertion => {
                record_chain_depth(depth, recordable, depths);
                depth = 0;
                recordable = false;
                cursor += 1;
            }
            ChainTransition::Index(close) => {
                depths.extend(chain_depths(&source[cursor + 1..close]));
                depth += 1;
                recordable = false;
                cursor = close + 1;
            }
            ChainTransition::Member(next) => {
                depth += 1;
                recordable = true;
                cursor = next;
            }
            ChainTransition::Stop => break,
        }
    }
    record_chain_depth(depth, recordable, depths);
    cursor
}

fn chain_transition(source: &str, cursor: usize, depths: &mut Vec<usize>) -> ChainTransition {
    let bytes = source.as_bytes();
    match bytes.get(cursor) {
        Some(b'!') => ChainTransition::Assertion,
        Some(b'[') => matching_delimiter(source, cursor, b'[', b']')
            .map_or(ChainTransition::Stop, ChainTransition::Index),
        _ => next_chain_member(source, cursor, depths)
            .map_or(ChainTransition::Stop, ChainTransition::Member),
    }
}

fn next_chain_member(source: &str, cursor: usize, depths: &mut Vec<usize>) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut cursor = match (bytes.get(cursor), bytes.get(cursor + 1)) {
        (Some(b'?'), Some(b'.')) => cursor + 2,
        (Some(b'.'), next) if next != Some(&b'.') => cursor + 1,
        _ => return None,
    };
    cursor = next_non_whitespace(source, cursor);
    if !bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(*byte, b'_' | b'$'))
    {
        return None;
    }
    cursor = chain_identifier_end(bytes, cursor);
    Some(skip_chain_call(source, cursor, depths))
}

fn record_chain_depth(depth: usize, recordable: bool, depths: &mut Vec<usize>) {
    if recordable && depth >= 4 {
        depths.push(depth);
    }
}

fn chain_identifier_end(bytes: &[u8], mut cursor: usize) -> usize {
    cursor += 1;
    while bytes
        .get(cursor)
        .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'$'))
    {
        cursor += 1;
    }
    cursor
}

enum ChainRootCandidate {
    Independent,
    Member { dot: usize },
}

fn chain_root_depth(source: &str, index: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    qualify_chain_root(bytes, parse_chain_root_candidate(bytes, index)?)
}

fn parse_chain_root_candidate(bytes: &[u8], index: usize) -> Option<ChainRootCandidate> {
    if index == 0 {
        return Some(ChainRootCandidate::Independent);
    }
    let previous = previous_non_whitespace_byte(bytes, index);
    if previous == 0 || (previous < index && bytes[previous - 1] != b'.') {
        return Some(ChainRootCandidate::Independent);
    }
    match bytes[previous - 1] {
        byte if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') => None,
        b'.' => Some(ChainRootCandidate::Member { dot: previous - 1 }),
        _ => Some(ChainRootCandidate::Independent),
    }
}

fn qualify_chain_root(bytes: &[u8], candidate: ChainRootCandidate) -> Option<usize> {
    match candidate {
        ChainRootCandidate::Independent => Some(0),
        ChainRootCandidate::Member { dot } => {
            let receiver = member_receiver_end(bytes, dot);
            bytes
                .get(receiver.checked_sub(1)?)
                .is_some_and(|byte| matches!(*byte, b')' | b'!'))
                .then_some(1)
        }
    }
}

fn skip_chain_call(source: &str, offset: usize, depths: &mut Vec<usize>) -> usize {
    let mut open = next_non_whitespace(source, offset);
    if source.as_bytes().get(open) == Some(&b'<') {
        let Some(close) = matching_delimiter(source, open, b'<', b'>') else {
            return offset;
        };
        open = next_non_whitespace(source, close + 1);
    }
    if source.as_bytes().get(open) != Some(&b'(') {
        return offset;
    }
    matching_delimiter(source, open, b'(', b')').map_or(offset, |close| {
        depths.extend(chain_depths(&source[open + 1..close]));
        close + 1
    })
}

struct FeatureEnvyCandidate<'a> {
    class: &'a Class,
    method: &'a Method,
    parameters: Vec<&'a Parameter>,
}

struct FeatureEnvyMatch<'a> {
    class: &'a Class,
    method: &'a Method,
    parameter: &'a Parameter,
    access_count: usize,
    distinct_members: usize,
}

#[derive(Default)]
struct ParameterAccessSummary {
    count: usize,
    members: BTreeSet<String>,
}

pub(super) fn feature_envy(project: &Project) -> Vec<Finding> {
    collect_feature_envy_candidates(project)
        .into_iter()
        .filter_map(|candidate| qualify_feature_envy(project, candidate))
        .map(feature_envy_finding)
        .collect()
}

fn collect_feature_envy_candidates(project: &Project) -> Vec<FeatureEnvyCandidate<'_>> {
    let mut candidates = Vec::new();
    for class in project
        .classes
        .iter()
        .filter(|class| !excluded_analysis_class(class))
    {
        for method in class.methods.iter().filter(|method| !method.is_static) {
            let Some(parameters) = &method.parameters else {
                continue;
            };
            let parameters = parameters
                .iter()
                .filter(|parameter| {
                    base_type(&parameter.type_name) != class.name && parameter.type_name != "String"
                })
                .collect::<Vec<_>>();
            if parameters.is_empty() || excluded_feature_envy_projection(method) {
                continue;
            }
            candidates.push(FeatureEnvyCandidate {
                class,
                method,
                parameters,
            });
        }
    }
    candidates
}

fn excluded_feature_envy_projection(method: &Method) -> bool {
    method
        .return_type
        .as_deref()
        .is_some_and(|return_type| return_type == "Map" || return_type.starts_with("Map<"))
        || returns_constructed_projection(method)
}

fn qualify_feature_envy<'a>(
    project: &Project,
    candidate: FeatureEnvyCandidate<'a>,
) -> Option<FeatureEnvyMatch<'a>> {
    let unmasked = direct_body(&candidate.method.body);
    let direct = dart_source_with_interpolations(&unmasked, &mask_strings(&unmasked));
    let received = received_access_count(&direct);
    let access = aggregate_parameter_accesses(&direct, &candidate.parameters)?;
    let mut best: Option<FeatureEnvyMatch<'a>> = None;
    for parameter in candidate.parameters {
        let Some(summary) = access.get(parameter.name.as_str()) else {
            continue;
        };
        if qualifies_feature_envy(summary, received)
            && best
                .as_ref()
                .is_none_or(|best| summary.count > best.access_count)
        {
            best = Some(FeatureEnvyMatch {
                class: candidate.class,
                method: candidate.method,
                parameter,
                access_count: summary.count,
                distinct_members: summary.members.len(),
            });
        }
    }
    best.filter(|best| {
        !flutter_widget_composition(
            project,
            best.class,
            best.method,
            best.parameter,
            best.access_count,
        )
    })
}

fn qualifies_feature_envy(summary: &ParameterAccessSummary, received: usize) -> bool {
    summary.count >= 5 && summary.members.len() >= 3 && summary.count * 5 >= received * 3
}

fn feature_envy_finding(envy: FeatureEnvyMatch<'_>) -> Finding {
    finding(
        "oop-feature-envy",
        &envy.class.path,
        envy.method.line,
        format!(
            "{}.{} accesses {} parameter {} {} times across {} members",
            envy.class.name,
            envy.method.name,
            envy.parameter.type_name,
            envy.parameter.name,
            envy.access_count,
            envy.distinct_members
        ),
        "high",
        Vec::new(),
    )
}

fn aggregate_parameter_accesses<'a>(
    source: &str,
    parameters: &[&'a Parameter],
) -> Option<BTreeMap<&'a str, ParameterAccessSummary>> {
    let names = parameters
        .iter()
        .map(|parameter| regex::escape(&parameter.name))
        .collect::<Vec<_>>()
        .join("|");
    let direct = Regex::new(&format!(
        r"\b({names})\s*(?:\?\s*\.|\.)\s*([A-Za-z_$][\w$]*)"
    ))
    .ok()?;
    let cascade = Regex::new(&format!(r"\b({names})\s*(?:\?\s*\.\s*\.|\.\s*\.)")).ok()?;
    let mut summaries = parameters
        .iter()
        .map(|parameter| (parameter.name.as_str(), ParameterAccessSummary::default()))
        .collect::<BTreeMap<_, _>>();

    for capture in direct.captures_iter(source) {
        let Some(parameter) = capture.get(1) else {
            continue;
        };
        let Some(member) = capture.get(2) else {
            continue;
        };
        if let Some(summary) = summaries.get_mut(parameter.as_str()) {
            summary.count += 1;
            summary.members.insert(member.as_str().to_owned());
        }
    }
    for capture in cascade.captures_iter(source) {
        let Some(whole) = capture.get(0) else {
            continue;
        };
        let Some(parameter) = capture.get(1) else {
            continue;
        };
        let end = source[whole.start()..]
            .find(';')
            .map_or(source.len(), |offset| whole.start() + offset + 1);
        let Some(summary) = summaries.get_mut(parameter.as_str()) else {
            continue;
        };
        for member in CASCADE_MEMBER_ACCESS.captures_iter(&source[whole.start()..end]) {
            let Some(member) = member.get(1) else {
                continue;
            };
            summary.count += 1;
            summary.members.insert(member.as_str().to_owned());
        }
    }
    Some(summaries)
}

static CASCADE_MEMBER_ACCESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\?\s*\.\s*\.|\.\s*\.)\s*([A-Za-z_$][\w$]*)").unwrap());

fn received_access_count(source: &str) -> usize {
    let bytes = source.as_bytes();
    (1..bytes.len().saturating_sub(1))
        .filter(|index| is_received_member_access(bytes, *index))
        .count()
}

fn is_received_member_access(bytes: &[u8], index: usize) -> bool {
    if bytes[index] != b'.'
        || is_decimal_separator(bytes, index)
        || bytes[index - 1] == b'.'
        || bytes[index + 1] == b'.'
    {
        return false;
    }
    let before = member_receiver_end(bytes, index);
    let after = next_non_whitespace_byte(bytes, index + 1);
    before > 0
        && is_member_receiver_byte(bytes[before - 1])
        && bytes
            .get(after)
            .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(*byte, b'_' | b'$'))
}

fn is_decimal_separator(bytes: &[u8], index: usize) -> bool {
    bytes[index - 1].is_ascii_digit() && bytes[index + 1].is_ascii_digit()
}

fn member_receiver_end(bytes: &[u8], dot: usize) -> usize {
    let mut before = previous_non_whitespace_byte(bytes, dot);
    if before > 0 && bytes[before - 1] == b'?' {
        before = previous_non_whitespace_byte(bytes, before - 1);
    }
    before
}

fn previous_non_whitespace_byte(bytes: &[u8], mut end: usize) -> usize {
    while end > 0 && bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    end
}

fn next_non_whitespace_byte(bytes: &[u8], mut start: usize) -> usize {
    while start < bytes.len() && bytes[start].is_ascii_whitespace() {
        start += 1;
    }
    start
}

fn is_member_receiver_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b')' | b']')
}

fn returns_constructed_projection(method: &Method) -> bool {
    let Some(return_type) = method.return_type.as_deref() else {
        return false;
    };
    let target = base_type(return_type);
    let body = method.body.trim();
    !body.contains(';')
        && Regex::new(&format!(r"^{}\s*\(", regex::escape(&target)))
            .unwrap()
            .is_match(body)
}

fn flutter_widget_composition(
    project: &Project,
    class: &Class,
    method: &Method,
    parameter: &Parameter,
    count: usize,
) -> bool {
    if method.return_type.as_deref() != Some("Widget")
        || !project
            .sources
            .get(&class.path)
            .is_some_and(|source| source.contains("import 'package:flutter/"))
    {
        return false;
    }
    let returned = if !method.body.contains(';') {
        method.body.as_str()
    } else if let Some(index) = method.body.rfind("return ") {
        &method.body[index + 7..]
    } else {
        ""
    };
    Regex::new(&format!(
        r"\b{}\s*\.\s*[A-Za-z_$][\w$]*",
        regex::escape(&parameter.name)
    ))
    .unwrap()
    .find_iter(returned)
    .count()
        == count
}
