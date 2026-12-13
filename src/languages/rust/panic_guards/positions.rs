use super::Call;
use super::conditions::conjunct_operator;
use super::mutation::{
    completed_prefix_end, current_expression_may_mutate, expression_identifiers_occur,
};
use super::syntax::{
    call_before, decode_literal, enclosing_block, if_condition, is_ident_continue, is_ident_start,
    matching_open, previous_nonspace, simple_receiver, strip_parentheses, top_level_comma,
    trim_range,
};

pub(super) fn containment_position_guarded(
    source: &str,
    masked: &str,
    position: &Call<'_>,
) -> bool {
    if position.method != "position" {
        return false;
    }
    let Some(iterator) = call_before(masked, position.dot) else {
        return false;
    };
    if iterator.method != "iter" || !iterator.argument(masked).trim().is_empty() {
        return false;
    }
    let Some(receiver) = slice_expression(masked, iterator.dot) else {
        return false;
    };
    let Some(needle) = position_literal(source, masked, position) else {
        return false;
    };
    let Some(block_open) = enclosing_block(masked, receiver.0) else {
        return false;
    };
    let Some(condition) = if_condition(masked, block_open) else {
        return false;
    };
    let Some(guard_end) = contains_conjunct(source, masked, condition, receiver, needle.as_str())
    else {
        return false;
    };

    // A later conjunct runs after the proof but before the body. Any reuse of an identifier from
    // the indexed expression may hide mutation through a call, so do not attempt to classify it.
    if expression_identifiers_occur(
        &masked[guard_end..condition.1],
        &masked[receiver.0..receiver.1],
    ) {
        return false;
    }

    // Completed expressions in the body may mutate either the collection or its slice cursor.
    // Within the current expression, ordinary cursor reads are safe, but receiver reuse, method
    // calls, assignments, and mutable borrows are not.
    let body_prefix = &masked[block_open + 1..receiver.0];
    let completed_end = completed_prefix_end(body_prefix);
    !expression_identifiers_occur(
        &body_prefix[..completed_end],
        &masked[receiver.0..receiver.1],
    ) && !current_expression_may_mutate(
        &body_prefix[completed_end..],
        &masked[receiver.0..receiver.1],
    )
}

fn contains_conjunct(
    source: &str,
    masked: &str,
    condition: (usize, usize),
    receiver: (usize, usize),
    needle: &str,
) -> Option<usize> {
    let condition = strip_parentheses(masked, condition);
    let bytes = masked.as_bytes();
    let mut depth = 0usize;
    let mut conjunct_start = condition.0;
    let mut guarded_end = None;
    let mut index = condition.0;
    while index < condition.1 {
        match conjunct_operator(bytes, index, &mut depth) {
            Some(b'|') => return None,
            Some(b'&') => {
                let conjunct = trim_range(masked, conjunct_start, index);
                if exact_contains_guard(source, masked, conjunct, receiver, needle) {
                    guarded_end = Some(index);
                }
                conjunct_start = index + 2;
                index += 2;
            }
            _ => index += 1,
        }
    }
    let conjunct = trim_range(masked, conjunct_start, condition.1);
    if exact_contains_guard(source, masked, conjunct, receiver, needle) {
        guarded_end = Some(condition.1);
    }
    guarded_end
}

fn exact_contains_guard(
    source: &str,
    masked: &str,
    mut conjunct: (usize, usize),
    receiver: (usize, usize),
    needle: &str,
) -> bool {
    conjunct = strip_parentheses(masked, conjunct);
    let Some(call) = call_before(masked, conjunct.1) else {
        return false;
    };
    if call.close + 1 != conjunct.1 || call.method != "contains" {
        return false;
    }
    let Some(guarded) = slice_expression(masked, call.dot) else {
        return false;
    };
    guarded.0 == conjunct.0
        && same_expression(source, guarded, receiver)
        && referenced_literal(source, masked, &call).is_some_and(|literal| literal == needle)
}

fn position_literal(source: &str, masked: &str, position: &Call<'_>) -> Option<String> {
    let (start, end) = trim_range(source, position.open + 1, position.close);
    if top_level_comma(masked, start, end) {
        return None;
    }
    let argument = source[start..end].trim();
    let closure = argument.strip_prefix('|')?;
    let closure_bar = closure.find('|')?;
    let binding = closure[..closure_bar].trim();
    if binding.is_empty()
        || !is_ident_start(*binding.as_bytes().first()?)
        || !binding.as_bytes().iter().all(is_ident_continue)
    {
        return None;
    }
    let body = closure[closure_bar + 1..].trim();
    let (left, right) = body.split_once("==")?;
    if right.contains("==") || left.trim().strip_prefix('*')?.trim() != binding {
        return None;
    }
    decode_value_literal(right.trim())
}

fn referenced_literal(source: &str, masked: &str, call: &Call<'_>) -> Option<String> {
    let (start, end) = trim_range(source, call.open + 1, call.close);
    if top_level_comma(masked, start, end) {
        return None;
    }
    decode_value_literal(source[start..end].trim().strip_prefix('&')?.trim())
}

fn decode_value_literal(literal: &str) -> Option<String> {
    decode_literal(literal.strip_prefix('b').unwrap_or(literal))
}

fn slice_expression(masked: &str, dot: usize) -> Option<(usize, usize)> {
    let close = previous_nonspace(masked.as_bytes(), dot)?;
    if masked.as_bytes()[close] != b']' {
        return None;
    }
    let open = matching_open(masked.as_bytes(), close, b'[', b']')?;
    let base = simple_receiver(masked, open)?;
    Some((base.start, close + 1))
}

fn same_expression(source: &str, left: (usize, usize), right: (usize, usize)) -> bool {
    source[left.0..left.1]
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .eq(source[right.0..right.1]
            .bytes()
            .filter(|byte| !byte.is_ascii_whitespace()))
}
