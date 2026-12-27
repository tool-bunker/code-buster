mod conditions;

use conditions::{getter_conditions_at, parse_condition};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::dart::comments::masked_lines_with_interpolations;
use crate::languages::line_at;
use crate::rule_catalog;
#[cfg(test)]
use crate::source_analysis_context::SourceAnalysisContext;

use super::{
    contains, index::DartSourceIndex, matching_delimiter, matching_open_backward, skip_whitespace,
};

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_index(&DartSourceIndex::new(context))
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in index.paths() {
        analyze_path(index, path, &mut findings);
    }
    findings
}

fn analyze_path(index: &DartSourceIndex<'_>, path: &str, findings: &mut Vec<Finding>) {
    let masked =
        masked_lines_with_interpolations(index.source(path), index.masked_lines(path)).join("\n");
    let if_regions = parse_if_regions(&masked);
    let mut reported_lines = BTreeSet::new();

    for assertion in assertions(&masked) {
        if assertion_is_safe(&masked, &assertion, &if_regions)
            || !reported_lines.insert(assertion.line)
        {
            continue;
        }
        findings.push(finding(path, assertion.line, assertion.end_line));
    }
}

fn assertion_is_safe(source: &str, assertion: &Assertion, if_regions: &[IfRegion]) -> bool {
    if assertion.guaranteed {
        return true;
    }
    let Some(target) = assertion.target.as_deref() else {
        return false;
    };
    key_proven_by_iteration(source, assertion.start, target)
        || lexically_proven_non_null(source, assertion.start, target)
        || proven_non_null(
            source,
            assertion.start,
            target,
            if_regions,
            &getter_conditions_at(source, assertion.start),
        )
}

#[derive(Debug)]
struct Assertion {
    start: usize,
    line: usize,
    end_line: usize,
    target: Option<String>,
    guaranteed: bool,
}

#[derive(Clone, Copy)]
struct AssertionCandidate {
    marker: usize,
    operand_end: usize,
}

fn assertions(source: &str) -> Vec<Assertion> {
    let bytes = source.as_bytes();
    bytes
        .iter()
        .enumerate()
        .filter_map(|(index, _)| assertion_candidate(bytes, index))
        .map(|candidate| qualify_assertion(source, candidate))
        .collect()
}

fn assertion_candidate(bytes: &[u8], marker: usize) -> Option<AssertionCandidate> {
    if bytes[marker] != b'!' {
        return None;
    }
    let operand_end = skip_horizontal_whitespace_backward(bytes, marker);
    if operand_end == 0 || !can_end_assertion_operand(bytes[operand_end - 1]) {
        return None;
    }
    let after = skip_horizontal_whitespace_forward(bytes, marker + 1);
    can_follow_assertion(bytes.get(after)).then_some(AssertionCandidate {
        marker,
        operand_end,
    })
}

fn skip_horizontal_whitespace_backward(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor > 0 && matches!(bytes[cursor - 1], b' ' | b'\t') {
        cursor -= 1;
    }
    cursor
}

fn skip_horizontal_whitespace_forward(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor < bytes.len() && matches!(bytes[cursor], b' ' | b'\t') {
        cursor += 1;
    }
    cursor
}

fn can_end_assertion_operand(byte: u8) -> bool {
    matches!(
        byte,
        b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'_'
            | b')'
            | b']'
            | 0x80..=0xff
    )
}

fn can_follow_assertion(byte: Option<&u8>) -> bool {
    matches!(byte, Some(b'.' | b';' | b')' | b']'))
}

fn qualify_assertion(source: &str, candidate: AssertionCandidate) -> Assertion {
    let operand_start = postfix_operand_start(source, candidate.operand_end);
    let operand = source[operand_start..candidate.operand_end].trim();
    Assertion {
        start: candidate.marker,
        line: line_at(source, operand_start),
        end_line: line_at(source, candidate.marker),
        target: SIMPLE_TARGET.is_match(operand).then(|| operand.to_owned()),
        guaranteed: WHOLE_MATCH.is_match(operand),
    }
}

fn postfix_operand_start(source: &str, before: usize) -> usize {
    let bytes = source.as_bytes();
    let mut cursor = skip_whitespace_backward(bytes, before);
    while let Some(suffix) = consume_postfix_component(source, &mut cursor) {
        let component_start = cursor;
        cursor = skip_whitespace_backward(bytes, cursor);
        if consume_member_separator(bytes, &mut cursor) {
            continue;
        }
        if suffix && previous_byte_can_end_operand(bytes, cursor) {
            continue;
        }
        return component_start;
    }
    cursor
}

fn consume_postfix_component(source: &str, cursor: &mut usize) -> Option<bool> {
    let bytes = source.as_bytes();
    match bytes.get(cursor.wrapping_sub(1)) {
        Some(b']') => consume_balanced_suffix(bytes, cursor, b'[', b']'),
        Some(b')') => consume_balanced_suffix(bytes, cursor, b'(', b')'),
        Some(byte) if is_identifier_byte(*byte) => {
            consume_identifier_backward(source, cursor);
            Some(false)
        }
        _ => None,
    }
}

fn consume_balanced_suffix(
    bytes: &[u8],
    cursor: &mut usize,
    opening: u8,
    closing: u8,
) -> Option<bool> {
    *cursor = matching_open_backward(bytes, *cursor - 1, opening, closing)?;
    Some(true)
}

fn consume_identifier_backward(source: &str, cursor: &mut usize) {
    let bytes = source.as_bytes();
    *cursor -= 1;
    while *cursor > 0 && is_identifier_byte(bytes[*cursor - 1]) {
        *cursor -= 1;
    }
    while !source.is_char_boundary(*cursor) {
        *cursor -= 1;
    }
}

fn is_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_' || byte >= 0x80
}

fn skip_whitespace_backward(bytes: &[u8], mut cursor: usize) -> usize {
    while cursor > 0 && bytes[cursor - 1].is_ascii_whitespace() {
        cursor -= 1;
    }
    cursor
}

fn consume_member_separator(bytes: &[u8], cursor: &mut usize) -> bool {
    if *cursor == 0 || bytes[*cursor - 1] != b'.' {
        return false;
    }
    *cursor -= 1;
    if *cursor > 0 && bytes[*cursor - 1] == b'?' {
        *cursor -= 1;
    }
    *cursor = skip_whitespace_backward(bytes, *cursor);
    true
}

fn previous_byte_can_end_operand(bytes: &[u8], cursor: usize) -> bool {
    cursor > 0
        && (is_identifier_byte(bytes[cursor - 1]) || matches!(bytes[cursor - 1], b')' | b']'))
}

fn map_lookup(target: &str) -> Option<(&str, &str)> {
    let lookup = MAP_LOOKUP.captures(target)?;
    Some((lookup.name("map")?.as_str(), lookup.name("key")?.as_str()))
}

fn key_proven_by_iteration(source: &str, assertion: usize, target: &str) -> bool {
    let Some((map, key)) = map_lookup(target) else {
        return false;
    };
    let expected = Regex::new(&format!(
        r"\bfor\s*\([^;{{}}]*\b{}\s+in\s+{}\.keys(?:\.toList\(\)\.\.sort\(\))?\s*\)",
        regex::escape(key),
        regex::escape(map)
    ))
    .unwrap();
    let incomplete = FOR_START
        .find_iter(&source[..assertion])
        .filter(|matched| {
            let open = matched.end() - 1;
            matching_delimiter(source, open, b'(', b')').is_some_and(|close| close >= assertion)
        })
        .max_by_key(|matched| matched.start());
    if incomplete.is_some() {
        return false;
    }
    let nearest = FOR_HEADER
        .find_iter(&source[..assertion])
        .filter(|matched| {
            let after = skip_whitespace(source, matched.end());
            if source.as_bytes().get(after) == Some(&b'{') {
                matching_delimiter(source, after, b'{', b'}').is_some_and(|end| assertion < end)
            } else {
                !source[matched.end()..assertion].contains([';', '}'])
            }
        })
        .max_by_key(|matched| matched.start());
    nearest.is_some_and(|matched| expected.is_match(matched.as_str()))
}

#[derive(Debug)]
struct IfRegion {
    start: usize,
    condition: String,
    then_range: (usize, usize),
    else_range: Option<(usize, usize)>,
    then_exits: bool,
    else_exits: bool,
    end: usize,
    parent_block: Option<usize>,
}

fn parse_if_regions(source: &str) -> Vec<IfRegion> {
    let mut regions = Vec::new();
    for matched in IF_START.find_iter(source) {
        let open = matched.end() - 1;
        let Some(close) = matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        let statement_start = skip_whitespace(source, close + 1);
        if source[statement_start..].starts_with("...") {
            continue;
        }
        let Some((then_start, then_end, then_exits)) = statement_range(source, close + 1) else {
            continue;
        };
        let after_then = skip_whitespace(source, then_end);
        let mut else_range = None;
        let mut else_exits = false;
        let mut end = then_end;
        if source[after_then..].starts_with("else")
            && is_keyword_boundary(source, after_then, after_then + 4)
            && let Some((start, finish, exits)) = statement_range(source, after_then + 4)
        {
            else_range = Some((start, finish));
            else_exits = exits;
            end = finish;
        }
        regions.push(IfRegion {
            start: matched.start(),
            condition: source[open + 1..close].trim().to_owned(),
            then_range: (then_start, then_end),
            else_range,
            then_exits,
            else_exits,
            end,
            parent_block: enclosing_braces(source, matched.start()).last().copied(),
        });
    }
    regions
}

fn statement_range(source: &str, offset: usize) -> Option<(usize, usize, bool)> {
    let start = skip_whitespace(source, offset);
    if source.as_bytes().get(start) == Some(&b'{') {
        let close = matching_delimiter(source, start, b'{', b'}')?;
        let body = &source[start + 1..close];
        return Some((start, close + 1, block_always_exits(body)));
    }
    let end = statement_end(source, start)?;
    let statement = source[start..end].trim_start();
    Some((start, end, statement_always_exits(statement)))
}

fn statement_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut round = 0usize;
    let mut square = 0usize;
    let mut index = start;
    while index < bytes.len() {
        match bytes[index] {
            b'(' => round += 1,
            b')' => round = round.saturating_sub(1),
            b'[' => square += 1,
            b']' => square = square.saturating_sub(1),
            b';' if round == 0 && square == 0 => return Some(index + 1),
            _ => {}
        }
        index += 1;
    }
    None
}

fn block_always_exits(body: &str) -> bool {
    let trimmed = body.trim_end();
    let start = trimmed
        .rfind([';', '}'])
        .map_or(0, |delimiter| delimiter.saturating_add(1));
    statement_always_exits(trimmed[start..].trim_start()) || EXITING_STATEMENT_END.is_match(trimmed)
}

fn statement_always_exits(statement: &str) -> bool {
    EXITING_STATEMENT_START.is_match(statement)
}

#[derive(Clone, Copy)]
struct ProofConstraint<'a> {
    condition: &'a str,
    expected: bool,
}

struct ProofQualification {
    assertion: usize,
    scope_start: usize,
    last_write: usize,
    assertion_blocks: Vec<usize>,
}

impl ProofQualification {
    fn at(source: &str, assertion: usize, target: &str) -> Self {
        let scope_start = source[..assertion]
            .rfind("=>")
            .filter(|arrow| !source[arrow + 2..assertion].contains([';', '}']))
            .map_or(0, |arrow| arrow + 2);
        Self {
            assertion,
            scope_start,
            last_write: last_write_before(source, assertion, target),
            assertion_blocks: enclosing_braces(source, assertion),
        }
    }

    fn includes(&self, region: &IfRegion) -> bool {
        region.start >= self.scope_start
    }

    fn completed_guard_applies(&self, region: &IfRegion) -> bool {
        region.end <= self.assertion
            && region.start > self.last_write
            && region
                .parent_block
                .is_some_and(|block| self.assertion_blocks.contains(&block))
    }
}

fn proven_non_null(
    source: &str,
    assertion: usize,
    target: &str,
    if_regions: &[IfRegion],
    getters: &BTreeMap<String, String>,
) -> bool {
    if !SIMPLE_TARGET.is_match(target) {
        return false;
    }
    let qualification = ProofQualification::at(source, assertion, target);
    let mut constraints = region_proof_constraints(if_regions, assertion, &qualification);
    constraints.extend(line_expression_constraints(source, assertion));
    constraints_prove_non_null(&constraints, target, getters)
}

fn region_proof_constraints<'a>(
    if_regions: &'a [IfRegion],
    assertion: usize,
    qualification: &ProofQualification,
) -> Vec<ProofConstraint<'a>> {
    let mut constraints = Vec::new();
    for region in if_regions {
        if !qualification.includes(region) {
            continue;
        }
        constraints.extend(active_branch_constraint(region, assertion));
        constraints.extend(completed_guard_constraint(region, qualification));
    }
    constraints
}

fn active_branch_constraint(region: &IfRegion, assertion: usize) -> Option<ProofConstraint<'_>> {
    if contains(region.then_range, assertion) {
        Some(ProofConstraint {
            condition: &region.condition,
            expected: true,
        })
    } else if region
        .else_range
        .is_some_and(|range| contains(range, assertion))
    {
        Some(ProofConstraint {
            condition: &region.condition,
            expected: false,
        })
    } else {
        None
    }
}

fn completed_guard_constraint<'a>(
    region: &'a IfRegion,
    qualification: &ProofQualification,
) -> Option<ProofConstraint<'a>> {
    if !qualification.completed_guard_applies(region) {
        return None;
    }
    match (region.then_exits, region.else_exits) {
        (true, false) => Some(ProofConstraint {
            condition: &region.condition,
            expected: false,
        }),
        (false, true) => Some(ProofConstraint {
            condition: &region.condition,
            expected: true,
        }),
        _ => None,
    }
}

fn constraints_prove_non_null(
    constraints: &[ProofConstraint<'_>],
    target: &str,
    getters: &BTreeMap<String, String>,
) -> bool {
    if constraints.is_empty() {
        return false;
    }
    let expressions = constraints
        .iter()
        .map(|constraint| {
            (
                parse_condition(constraint.condition, target, getters, &mut BTreeSet::new()),
                constraint.expected,
            )
        })
        .collect::<Vec<_>>();
    let atoms = expressions
        .iter()
        .flat_map(|(expression, _)| expression.atoms())
        .collect::<BTreeSet<_>>();
    if atoms.len() > 12 {
        return false;
    }
    let atom_list = atoms.into_iter().collect::<Vec<_>>();
    for mask in 0..(1usize << atom_list.len()) {
        let assignment = atom_list
            .iter()
            .enumerate()
            .map(|(index, atom)| (atom.as_str(), mask & (1 << index) != 0))
            .collect::<BTreeMap<_, _>>();
        if expressions
            .iter()
            .all(|(expression, expected)| expression.evaluate(&assignment) == *expected)
        {
            return false;
        }
    }
    true
}

fn line_expression_constraints(source: &str, assertion: usize) -> Vec<ProofConstraint<'_>> {
    let statement_start = statement_floor(source, assertion);
    let prefix = &source[statement_start..assertion];
    let mut constraints = Vec::new();

    if let Some((condition, expected)) = ternary_branch_constraint(prefix) {
        constraints.push(ProofConstraint {
            condition,
            expected,
        });
    }

    if let Some((operator, index)) = last_boolean_operator(prefix) {
        let condition = expression_tail(&prefix[..index]);
        if !condition.is_empty() {
            constraints.push(ProofConstraint {
                condition,
                expected: operator == "&&",
            });
        }
    }
    constraints
}

fn ternary_branch_constraint(prefix: &str) -> Option<(&str, bool)> {
    let bytes = prefix.as_bytes();
    let mut depth = super::DelimiterDepth::default();
    let mut question = None;
    let mut colon_after_question = false;
    for (index, byte) in bytes.iter().enumerate() {
        if depth.consume(*byte) {
            continue;
        }
        match *byte {
            b'?' if bytes.get(index.wrapping_sub(1)) != Some(&b'?')
                && bytes.get(index + 1) != Some(&b'?')
                && bytes.get(index + 1) != Some(&b'.') =>
            {
                question = Some((index, depth));
                colon_after_question = false;
            }
            b':' if question.is_some_and(|(_, question_depth)| question_depth == depth) => {
                colon_after_question = true;
            }
            _ => {}
        }
    }
    let (question, _) = question?;
    let condition = expression_tail(&prefix[..question]);
    (!condition.is_empty()).then_some((condition, !colon_after_question))
}

fn last_boolean_operator(prefix: &str) -> Option<(&'static str, usize)> {
    let bytes = prefix.as_bytes();
    let mut depth = 0usize;
    let mut operator_depth = None;
    let mut result = None;
    let mut index = 0usize;
    while index + 1 < bytes.len() {
        match bytes[index] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b'&' if bytes[index + 1] == b'&' => {
                if operator_depth.is_none_or(|current| depth <= current) {
                    operator_depth = Some(depth);
                    result = Some(("&&", index));
                }
                index += 1;
            }
            b'|' if bytes[index + 1] == b'|' => {
                if operator_depth.is_none_or(|current| depth <= current) {
                    operator_depth = Some(depth);
                    result = Some(("||", index));
                }
                index += 1;
            }
            _ => {}
        }
        index += 1;
    }
    result
}

fn lexically_proven_non_null(source: &str, assertion: usize, target: &str) -> bool {
    let floor = statement_floor(source, assertion);
    let prefix = &source[floor..assertion];
    for (comparison, operator) in [(r"!=\s*null", "&&"), (r"==\s*null", "||")] {
        let Ok(guard) = Regex::new(&format!(r"\b{}\s*{}", regex::escape(target), comparison))
        else {
            return false;
        };
        if let Some(matched) = guard.find_iter(prefix).last()
            && last_boolean_operator(&prefix[matched.end()..])
                .is_some_and(|(last, _)| last == operator)
        {
            return true;
        }
    }
    let Ok(null_guard) = Regex::new(&format!(r"\b{}\s*==\s*null", regex::escape(target))) else {
        return false;
    };
    null_guard.find_iter(prefix).last().is_some_and(|matched| {
        let suffix = &prefix[matched.end()..];
        suffix
            .find('?')
            .zip(suffix.rfind(':'))
            .is_some_and(|(question, colon)| question < colon)
    })
}

fn statement_floor(source: &str, offset: usize) -> usize {
    let bytes = source.as_bytes();
    let delimiter = (0..offset).rev().find(|index| {
        matches!(bytes[*index], b';' | b',' | b'}')
            || bytes[*index] == b'{' && bytes.get(index.wrapping_sub(1)) != Some(&b'$')
    });
    delimiter
        .map(|index| index + 1)
        .into_iter()
        .chain(source[..offset].rfind("=>").map(|index| index + 2))
        .max()
        .unwrap_or(0)
}

fn expression_tail(source: &str) -> &str {
    let mut start = 0usize;
    for delimiter in ["=>", "return ", ";", "{"] {
        if let Some(index) = source.rfind(delimiter) {
            start = start.max(index + delimiter.len());
        }
    }
    let bytes = source.as_bytes();
    for index in 0..bytes.len() {
        if bytes[index] == b'='
            && !matches!(
                bytes.get(index.wrapping_sub(1)),
                Some(b'=' | b'!' | b'<' | b'>')
            )
            && !matches!(bytes.get(index + 1), Some(b'=' | b'>'))
        {
            start = start.max(index + 1);
        }
    }
    let expression = source[start..].trim();
    ["if", "while"]
        .iter()
        .find_map(|keyword| {
            expression
                .strip_prefix(keyword)?
                .trim_start()
                .strip_prefix('(')
        })
        .map_or(expression, str::trim)
}

fn last_write_before(source: &str, assertion: usize, target: &str) -> usize {
    let pattern = Regex::new(&format!(
        r"(?:^|[^=!<>])\b{}\s*(?:=|\+\+|--|\?\?=)",
        regex::escape(target)
    ))
    .unwrap();
    pattern
        .find_iter(&source[..assertion])
        .filter(|matched| {
            source.as_bytes().get(matched.end()) != Some(&b'=')
                || !matched.as_str().trim_end().ends_with('=')
        })
        .map(|matched| matched.start())
        .max()
        .unwrap_or(0)
}
fn enclosing_braces(source: &str, offset: usize) -> Vec<usize> {
    let mut stack = Vec::new();
    for (index, byte) in source.as_bytes()[..offset].iter().enumerate() {
        if *byte == b'{' {
            stack.push(index);
        } else if *byte == b'}' {
            stack.pop();
        }
    }
    stack
}

fn is_keyword_boundary(source: &str, start: usize, end: usize) -> bool {
    let identifier = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_';
    source
        .as_bytes()
        .get(start.wrapping_sub(1))
        .is_none_or(|byte| !identifier(byte))
        && source
            .as_bytes()
            .get(end)
            .is_none_or(|byte| !identifier(byte))
}

fn finding(path: &str, line: usize, end_line: usize) -> Finding {
    let metadata = rule_catalog::metadata("dart-null-assertion")
        .expect("Dart null assertion metadata must exist");
    Finding {
        code: "dart-null-assertion".to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Dart null assertion severity must be valid"),
        path: path.to_owned(),
        line,
        end_line,
        message: "null assertion used".to_owned(),
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static WHOLE_MATCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:\?\.|\.)group\s*\(\s*0\s*\)$").unwrap()
});
static MAP_LOOKUP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<map>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\[(?P<key>[A-Za-z_]\w*)\]$").unwrap()
});
static SIMPLE_TARGET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*|\[[^\]]+\])*$").unwrap());
static IF_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bif\s*\(").unwrap());
static FOR_HEADER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfor\s*\([^{}]*\)").unwrap());
static FOR_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfor\s*\(").unwrap());
static EXITING_STATEMENT_START: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:return\b|break(?:\s+\w+)?\s*;|continue(?:\s+\w+)?\s*;|throw\b)").unwrap()
});
static EXITING_STATEMENT_END: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:return\b[^;]*;|break(?:\s+\w+)?\s*;|continue(?:\s+\w+)?\s*;|throw\b[^;]*;)\s*$")
        .unwrap()
});

#[cfg(test)]
mod tests;
