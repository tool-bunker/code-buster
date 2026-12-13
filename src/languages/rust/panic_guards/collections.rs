use super::conditions::{
    conjunct_guard_end, exact_len_one_guard, guarded_receiver, len_short_circuit_guarded,
    non_empty_short_circuit_guarded,
};
use super::mutation::{identifier_is_bounded, receiver_reused, receiver_reused_before_unwrap};
use super::options::unconditional_return;
use super::syntax::{
    call_before, enclosing_block, guard_call, identifier_start, if_condition, is_ident_continue,
    literal_argument, matching_close, matching_open, preceding_sibling_blocks, previous_nonspace,
    simple_receiver, trim_range, while_condition,
};
use super::{Call, Receiver};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn option_access_short_circuit_guarded(
    source: &str,
    masked: &str,
    access: &Call<'_>,
) -> bool {
    matches!(access.method, "first" | "last")
        && access.argument(masked).trim().is_empty()
        && simple_receiver(masked, access.dot).is_some_and(|receiver| {
            len_short_circuit_guarded(masked, receiver)
                || non_empty_short_circuit_guarded(source, masked, receiver)
        })
}

pub(super) fn collection_access_guarded(source: &str, masked: &str, access: &Call<'_>) -> bool {
    let collection = if access.is_next(masked) {
        let Some(iterator) = call_before(masked, access.dot) else {
            return false;
        };
        if !matches!(
            iterator.method,
            "iter" | "iter_mut" | "keys" | "values" | "values_mut"
        ) || !iterator.argument(masked).trim().is_empty()
        {
            return false;
        }
        iterator
    } else if matches!(
        access.method,
        "first" | "last" | "first_mut" | "last_mut" | "pop" | "pop_front"
    ) && access.argument(masked).trim().is_empty()
    {
        *access
    } else {
        return false;
    };
    let Some(receiver) = simple_receiver(masked, collection.dot) else {
        return false;
    };
    let Some(block_open) = enclosing_block(masked, receiver.start) else {
        return false;
    };
    if collection_let_else_guarded(masked, block_open, receiver) {
        return true;
    }
    if receiver_reused_before_unwrap(&masked[block_open + 1..receiver.start], receiver.text()) {
        return false;
    }
    let Some(condition) = if_condition(masked, block_open)
        .or_else(|| while_condition(masked, block_open))
        .or_else(|| match_arm_condition(masked, block_open))
    else {
        return false;
    };
    conjunct_guard_end(masked, condition, |conjunct| {
        exact_len_one_guard(masked, conjunct, receiver.text())
            || guard_call(source, masked, conjunct, true, receiver.text(), "is_empty").is_some()
    })
    .is_some_and(|guard_end| !receiver_reused(&masked[guard_end..condition.1], receiver.text()))
}

fn collection_let_else_guarded(masked: &str, block_open: usize, receiver: Receiver<'_>) -> bool {
    preceding_sibling_blocks(masked, block_open, receiver.start).any(|(open, close)| {
        collection_let_else_header(masked, open, receiver.text())
            && unconditional_return(&masked[open + 1..close])
            && !receiver_reused_before_unwrap(&masked[close + 1..receiver.start], receiver.text())
    })
}

fn collection_let_else_header(masked: &str, open: usize, receiver: &str) -> bool {
    let boundary = masked[..open]
        .rfind([';', '{', '}'])
        .map_or(0, |index| index + 1);
    let header = &masked[boundary..open];
    let Some(pattern) = LET_SOME_PATTERN.find(header) else {
        return false;
    };
    let pattern_open = boundary + pattern.end() - 1;
    let Some(pattern_close) = matching_close(masked.as_bytes(), pattern_open, b'(', b')') else {
        return false;
    };
    if pattern_close >= open {
        return false;
    }
    if receiver_reused(&masked[pattern_open + 1..pattern_close], receiver) {
        return false;
    }
    let (assignment, _) = trim_range(masked, pattern_close + 1, open);
    if masked.as_bytes().get(assignment) != Some(&b'=') {
        return false;
    }
    let Some(before_else) = header.trim_end().strip_suffix("else") else {
        return false;
    };
    let end = boundary + before_else.trim_end().len();
    let Some(access) = call_before(masked, end) else {
        return false;
    };
    matches!(access.method, "first" | "last" | "first_mut" | "last_mut")
        && access.argument(masked).trim().is_empty()
        && access.close + 1 == end
        && simple_receiver(masked, access.dot).is_some_and(|guarded| {
            guarded.text() == receiver
                && guarded.start == trim_range(masked, assignment + 1, open).0
        })
}

fn match_arm_condition(masked: &str, block_open: usize) -> Option<(usize, usize)> {
    let (match_open, arrow_start) = match_arm_header(masked, block_open)?;
    // Search only this arm's top-level pattern/guard, never nested patterns or earlier arms.
    let bytes = masked.as_bytes();
    let mut cursor = arrow_start;
    while let Some(at) = previous_nonspace(bytes, cursor) {
        if at <= match_open || bytes[at] == b',' {
            return None;
        }
        match bytes[at] {
            b')' => cursor = matching_open(bytes, at, b'(', b')')?,
            b']' => cursor = matching_open(bytes, at, b'[', b']')?,
            b'}' => return None,
            byte if is_ident_continue(&byte) => {
                let start = identifier_start(bytes, at + 1);
                if &masked[start..at + 1] == "if" {
                    return Some(trim_range(masked, at + 1, arrow_start));
                }
                cursor = start;
            }
            _ => cursor = at,
        }
    }
    None
}

fn match_arm_header(masked: &str, block_open: usize) -> Option<(usize, usize)> {
    let arrow_end = previous_nonspace(masked.as_bytes(), block_open)? + 1;
    let arrow_start = arrow_end.checked_sub(2)?;
    if &masked[arrow_start..arrow_end] != "=>" {
        return None;
    }
    let match_open = enclosing_block(masked, block_open)?;
    let prefix = &masked[..match_open];
    let boundary = prefix.rfind([';', '{', '}']).map_or(0, |at| at + 1);
    let header = &masked[boundary..match_open];
    header
        .match_indices("match")
        .any(|(at, _)| identifier_is_bounded(&header[..at], &header[at + 5..]))
        .then_some((match_open, arrow_start))
}

pub(super) fn access_guarded(source: &str, masked: &str, access: &Call<'_>) -> bool {
    let Some((receiver, condition)) = guarded_receiver(masked, access) else {
        return false;
    };

    match access.method {
        "find" => find_guarded(source, masked, access, receiver, condition),
        "split_once" => split_once_guarded(source, masked, access, receiver, condition),
        "first" if access.argument(masked).trim().is_empty() => {
            guard_call(source, masked, condition, true, receiver.text(), "is_empty").is_some()
        }
        _ => false,
    }
}

fn find_guarded(
    source: &str,
    masked: &str,
    access: &Call<'_>,
    receiver: Receiver<'_>,
    condition: (usize, usize),
) -> bool {
    let Some(needle) = literal_argument(source, masked, access) else {
        return false;
    };
    guard_call(
        source,
        masked,
        condition,
        false,
        receiver.text(),
        "contains",
    )
    .is_some_and(|guard| guard == needle)
}

fn split_once_guarded(
    source: &str,
    masked: &str,
    access: &Call<'_>,
    receiver: Receiver<'_>,
    condition: (usize, usize),
) -> bool {
    let Some(delimiter) = literal_argument(source, masked, access) else {
        return false;
    };
    guard_call(
        source,
        masked,
        condition,
        false,
        receiver.text(),
        "starts_with",
    )
    .is_some_and(|prefix| !delimiter.is_empty() && prefix.contains(&delimiter))
}

static LET_SOME_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*let\s+Some\s*\(").unwrap());
