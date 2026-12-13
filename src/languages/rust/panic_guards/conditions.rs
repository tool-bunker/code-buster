use super::mutation::receiver_reused;
use super::syntax::{
    call_before, enclosing_block, guard_call, if_condition, is_ident_continue, simple_receiver,
    strip_parentheses, trim_range,
};
use super::{Call, Receiver};

pub(super) fn conjunct_operator(bytes: &[u8], index: usize, depth: &mut usize) -> Option<u8> {
    match bytes[index] {
        b'(' | b'[' | b'{' => *depth += 1,
        b')' | b']' | b'}' => *depth = depth.saturating_sub(1),
        operator @ (b'|' | b'&') if *depth == 0 && bytes.get(index + 1) == Some(&operator) => {
            return Some(operator);
        }
        _ => {}
    }
    None
}

pub(super) fn guarded_receiver<'a>(
    masked: &'a str,
    access: &Call<'_>,
) -> Option<(Receiver<'a>, (usize, usize))> {
    let receiver = simple_receiver(masked, access.dot)?;
    let block_open = enclosing_block(masked, receiver.start)?;
    let condition = if_condition(masked, block_open)?;

    // Reject even harmless intervening uses. This deliberately errs toward reporting: with no
    // type information an arbitrary method call on the receiver may mutate it through interior
    // mutability, and a repeated binding may shadow it.
    if receiver_reused(&masked[block_open + 1..receiver.start], receiver.text()) {
        return None;
    }

    Some((receiver, condition))
}

pub(super) fn guard_call_conjunct(
    source: &str,
    masked: &str,
    condition: (usize, usize),
    receiver: &str,
    method: &str,
) -> Option<usize> {
    conjunct_guard_end(masked, condition, |conjunct| {
        guard_call(source, masked, conjunct, false, receiver, method).is_some()
    })
}

pub(super) fn conjunct_guard_end(
    masked: &str,
    condition: (usize, usize),
    proves: impl Fn((usize, usize)) -> bool,
) -> Option<usize> {
    boolean_guard_end(masked, condition, b'&', proves)
}

pub(super) fn boolean_guard_end(
    masked: &str,
    condition: (usize, usize),
    separator: u8,
    proves: impl Fn((usize, usize)) -> bool,
) -> Option<usize> {
    let condition = strip_parentheses(masked, condition);
    let bytes = masked.as_bytes();
    let mut depth = 0usize;
    let mut conjunct_start = condition.0;
    let mut guarded_end = None;
    let mut index = condition.0;
    while index < condition.1 {
        match conjunct_operator(bytes, index, &mut depth) {
            Some(operator) if operator != separator => return None,
            Some(_) => {
                let conjunct = trim_range(masked, conjunct_start, index);
                if proves(conjunct) {
                    guarded_end = Some(index);
                }
                conjunct_start = index + 2;
                index += 2;
            }
            _ => index += 1,
        }
    }
    let conjunct = trim_range(masked, conjunct_start, condition.1);
    if proves(conjunct) {
        guarded_end = Some(condition.1);
    }
    guarded_end
}

pub(super) fn non_empty_short_circuit_guarded(
    source: &str,
    masked: &str,
    receiver: Receiver<'_>,
) -> bool {
    short_circuit_guard(masked, receiver).is_some_and(|guard| {
        guard_call(source, masked, guard, true, receiver.text(), "is_empty").is_some()
    })
}

pub(super) fn len_short_circuit_guarded(masked: &str, receiver: Receiver<'_>) -> bool {
    short_circuit_guard(masked, receiver)
        .is_some_and(|guard| exact_len_one_guard(masked, guard, receiver.text()))
}

fn short_circuit_guard(masked: &str, receiver: Receiver<'_>) -> Option<(usize, usize)> {
    let prefix = &masked[..receiver.start];
    let boundary = prefix.rfind([';', '{', '}']).map_or(0, |index| index + 1);
    let (start, end) = trim_range(masked, boundary, receiver.start);
    if !masked[start..end].starts_with("if")
        || masked
            .as_bytes()
            .get(start + 2)
            .is_some_and(is_ident_continue)
    {
        return None;
    }
    let (guard_start, guard_end) = trim_range(masked, start + 2, end);
    let and_start = guard_end.checked_sub(2)?;
    if &masked[and_start..guard_end] != "&&" {
        return None;
    }
    Some(trim_range(masked, guard_start, and_start))
}

pub(super) fn one_comparison_left(masked: &str, guard: (usize, usize)) -> Option<(usize, usize)> {
    let guard = strip_parentheses(masked, guard);
    let equal = guard.0 + masked[guard.0..guard.1].find("==")?;
    let right = trim_range(masked, equal + 2, guard.1);
    (&masked[right.0..right.1] == "1").then(|| trim_range(masked, guard.0, equal))
}

pub(super) fn exact_len_one_guard(masked: &str, guard: (usize, usize), receiver: &str) -> bool {
    let Some(left) = one_comparison_left(masked, guard) else {
        return false;
    };
    let Some(call) = call_before(masked, left.1) else {
        return false;
    };
    if call.close + 1 != left.1 || call.method != "len" || !call.argument(masked).trim().is_empty()
    {
        return false;
    }
    simple_receiver(masked, call.dot)
        .is_some_and(|guarded| guarded.start == left.0 && guarded.text() == receiver)
}
