use super::Receiver;
use super::conditions::{boolean_guard_end, conjunct_operator, guard_call_conjunct};
use super::mutation::{identifier_is_bounded, receiver_reused, receiver_reused_before_unwrap};
use super::syntax::{
    call_before, enclosing_block, guard_call, if_condition, is_ident_continue, matching_close,
    preceding_sibling_blocks, simple_receiver, trim_range,
};

pub(super) fn option_guarded(source: &str, masked: &str, unwrap_dot: usize) -> bool {
    let receiver = option_receiver(masked, unwrap_dot);
    let Some(receiver) = receiver else {
        return false;
    };
    if option_short_circuit_guarded(source, masked, receiver) {
        return true;
    }
    let Some(block_open) = enclosing_block(masked, receiver.start) else {
        return false;
    };
    if option_early_return_guarded(source, masked, block_open, receiver)
        || option_initialized_if_missing(source, masked, block_open, receiver)
    {
        return true;
    }
    let Some(condition) = if_condition(masked, block_open) else {
        return false;
    };
    if receiver_reused(&masked[block_open + 1..receiver.start], receiver.text()) {
        return false;
    }
    ["is_some", "is_ok"].iter().any(|method| {
        guard_call_conjunct(source, masked, condition, receiver.text(), method).is_some_and(
            |guard_end| !receiver_reused(&masked[guard_end..condition.1], receiver.text()),
        )
    })
}

fn option_receiver(masked: &str, unwrap_dot: usize) -> Option<Receiver<'_>> {
    match call_before(masked, unwrap_dot) {
        Some(call)
            if matches!(
                call.method,
                "as_ref" | "as_deref" | "as_mut" | "as_deref_mut"
            ) && call.argument(masked).trim().is_empty() =>
        {
            simple_receiver(masked, call.dot)
        }
        Some(_) => None,
        None => simple_receiver(masked, unwrap_dot),
    }
}

fn option_short_circuit_guarded(source: &str, masked: &str, receiver: Receiver<'_>) -> bool {
    let boundary = masked[..receiver.start]
        .rfind([';', '{', '}'])
        .map_or(0, |index| index + 1);
    let (start, _) = trim_range(masked, boundary, receiver.start);
    let Some(after_if) = masked[start..receiver.start].strip_prefix("if") else {
        return false;
    };
    if after_if.as_bytes().first().is_some_and(is_ident_continue) {
        return false;
    }
    let mut operand = start + 2;
    let mut cursor = operand;
    let mut depth = 0;
    let mut guard = None;
    while cursor < receiver.start {
        if let Some(operator) = conjunct_operator(masked.as_bytes(), cursor, &mut depth) {
            if guard.is_some_and(|(previous, _)| previous != operator) {
                guard = None;
            }
            let condition = trim_range(masked, operand, cursor);
            let methods = if operator == b'&' {
                ["is_some", "is_ok"]
            } else {
                ["is_none", "is_err"]
            };
            if methods.iter().any(|method| {
                guard_call(source, masked, condition, false, receiver.text(), method).is_some()
            }) {
                guard = Some((operator, cursor + 2));
            }
            operand = cursor + 2;
            cursor += 2;
        } else {
            cursor += 1;
        }
    }
    guard.is_some_and(|(_, end)| {
        !receiver_reused_before_unwrap(&masked[end..receiver.start], receiver.text())
    })
}

pub(super) fn assigned_some_is_invariant(masked: &str, unwrap_dot: usize) -> bool {
    let receiver = option_receiver(masked, unwrap_dot);
    let Some(receiver) = receiver else {
        return false;
    };
    let Some((assignment, _)) = masked[..receiver.start]
        .rmatch_indices(receiver.text())
        .find(|(at, _)| {
            identifier_is_bounded(&masked[..*at], &masked[*at + receiver.text().len()..])
        })
    else {
        return false;
    };
    let Some(block) = enclosing_block(masked, receiver.start) else {
        return false;
    };
    let before = masked[..assignment].trim_end();
    if !before.ends_with([';', '{', '}']) || enclosing_block(masked, assignment) != Some(block) {
        return false;
    }
    let after_receiver = assignment + receiver.text().len();
    let after_receiver = masked[after_receiver..].trim_start();
    let Some(value) = after_receiver.strip_prefix('=') else {
        return false;
    };
    let value = value.trim_start();
    let Some(argument) = value.strip_prefix("Some") else {
        return false;
    };
    let open = masked.len() - argument.trim_start().len();
    if masked.as_bytes().get(open) != Some(&b'(') {
        return false;
    }
    let Some(close) = matching_close(masked.as_bytes(), open, b'(', b')') else {
        return false;
    };
    if close >= receiver.start {
        return false;
    }
    let end = trim_range(masked, close + 1, receiver.start).0;
    masked.as_bytes().get(end) == Some(&b';')
        && !receiver_reused_before_unwrap(&masked[end + 1..receiver.start], receiver.text())
}

fn option_initialized_if_missing(
    source: &str,
    masked: &str,
    block_open: usize,
    receiver: Receiver<'_>,
) -> bool {
    preceding_sibling_blocks(masked, block_open, receiver.start).any(|(open, close)| {
        let boundary = masked[..open]
            .rfind([';', '{', '}'])
            .map_or(0, |index| index + 1);
        let standalone = masked[boundary..open].trim_start().starts_with("if");
        standalone
            && if_condition(masked, open).is_some_and(|condition| {
                guard_call(source, masked, condition, false, receiver.text(), "is_none").is_some()
            })
            && exact_some_assignment(masked, (open + 1, close), receiver.text())
            && !masked[close + 1..receiver.start]
                .trim_start()
                .starts_with("else")
            && !receiver_reused_before_unwrap(&masked[close + 1..receiver.start], receiver.text())
    })
}

fn exact_some_assignment(masked: &str, body: (usize, usize), receiver: &str) -> bool {
    let (mut start, end) = trim_range(masked, body.0, body.1);
    // References and smart-pointer wrappers may assign through a single dereference.
    if masked.as_bytes().get(start) == Some(&b'*') {
        start = trim_range(masked, start + 1, end).0;
    }
    let Some(after_receiver) = masked[start..end].strip_prefix(receiver) else {
        return false;
    };
    let Some(value) = after_receiver.trim_start().strip_prefix('=') else {
        return false;
    };
    let Some(argument) = value.trim_start().strip_prefix("Some") else {
        return false;
    };
    let open = end - argument.trim_start().len();
    if masked.as_bytes().get(open) != Some(&b'(') {
        return false;
    }
    matching_close(masked.as_bytes(), open, b'(', b')')
        .is_some_and(|close| masked[close + 1..end].trim() == ";")
}

fn option_early_return_guarded(
    source: &str,
    masked: &str,
    block_open: usize,
    receiver: Receiver<'_>,
) -> bool {
    preceding_sibling_blocks(masked, block_open, receiver.start).any(|(open, close)| {
        let boundary = masked[..open]
            .rfind([';', '{', '}'])
            .map_or(0, |index| index + 1);
        // An else-if guard need not execute, so only a standalone if can dominate the call.
        let standalone_if = masked[boundary..open].trim_start().starts_with("if");
        standalone_if
            && if_condition(masked, open).is_some_and(|condition| {
                ["is_none", "is_err"].iter().any(|method| {
                    boolean_guard_end(masked, condition, b'|', |disjunct| {
                        guard_call(source, masked, disjunct, false, receiver.text(), method)
                            .is_some()
                    })
                    .is_some_and(|guard_end| {
                        !receiver_reused(&masked[guard_end..condition.1], receiver.text())
                    })
                })
            })
            && (unconditional_return(&masked[open + 1..close])
                || (is_loop_body(masked, block_open)
                    && unconditional_loop_exit(&masked[open + 1..close])))
            && !receiver_reused_before_unwrap(&masked[close + 1..receiver.start], receiver.text())
    })
}

fn is_loop_body(masked: &str, open: usize) -> bool {
    let boundary = masked[..open]
        .rfind([';', '{', '}'])
        .map_or(0, |index| index + 1);
    let header = masked[boundary..open].trim_start();
    ["for", "while", "loop"].iter().any(|keyword| {
        header.strip_prefix(keyword).is_some_and(|after| {
            after
                .as_bytes()
                .first()
                .is_none_or(|byte| !is_ident_continue(byte))
        })
    })
}

fn unconditional_loop_exit(body: &str) -> bool {
    let bytes = body.as_bytes();
    let mut cursor = 0;
    let mut statement_start = 0;
    while cursor < body.len() {
        match bytes[cursor] {
            b'(' | b'[' | b'{' => {
                let closing = match bytes[cursor] {
                    b'(' => b')',
                    b'[' => b']',
                    _ => b'}',
                };
                let Some(close) = matching_close(bytes, cursor, bytes[cursor], closing) else {
                    return false;
                };
                if bytes[cursor] == b'{' {
                    statement_start = close + 1;
                }
                cursor = close + 1;
            }
            b';' => {
                if !body[cursor + 1..].trim().is_empty() {
                    statement_start = cursor + 1;
                }
                cursor += 1;
            }
            _ => cursor += 1,
        }
    }
    matches!(
        body[statement_start..].trim(),
        "continue;" | "continue" | "break;" | "break"
    )
}

pub(super) fn unconditional_return(body: &str) -> bool {
    // Simple completed statements (for example logging) may precede the terminal return.
    // Braces and closures remain unsupported so a nested return cannot prove dominance.
    let mut statement_start = 0;
    let mut statement_depth = 0usize;
    for (index, byte) in body.bytes().enumerate() {
        match byte {
            b'{' | b'}' | b'|' => return false,
            b'(' | b'[' => statement_depth += 1,
            b')' | b']' => statement_depth = statement_depth.saturating_sub(1),
            b';' if statement_depth == 0 && !body[index + 1..].trim().is_empty() => {
                statement_start = index + 1;
            }
            _ => {}
        }
    }
    let Some(expression) = body[statement_start..].trim().strip_prefix("return") else {
        return false;
    };
    if expression.as_bytes().first().is_some_and(is_ident_continue) {
        return false;
    }
    statement_depth == 0
}
