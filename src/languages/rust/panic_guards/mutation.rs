use super::syntax::{contains_receiver, is_ident_continue, is_ident_start};

pub(super) fn completed_prefix_end(prefix: &str) -> usize {
    let mut brace_depth = 0usize;
    let mut boundary = 0usize;
    for (index, byte) in prefix.bytes().enumerate() {
        match byte {
            b'{' => brace_depth += 1,
            b'}' if brace_depth > 0 => {
                brace_depth -= 1;
                if brace_depth == 0 {
                    boundary = index + 1;
                }
            }
            b';' if brace_depth == 0 => boundary = index + 1,
            _ => {}
        }
    }
    boundary
}

pub(super) fn current_expression_may_mutate(prefix: &str, expression: &str) -> bool {
    let mut identifier_start = 0usize;
    let mut first_identifier = true;
    while let Some((start, end)) = next_identifier(expression, identifier_start) {
        if identifier_may_mutate(prefix, &expression[start..end], first_identifier) {
            return true;
        }
        first_identifier = false;
        identifier_start = end;
    }
    false
}

fn next_identifier(expression: &str, start: usize) -> Option<(usize, usize)> {
    let bytes = expression.as_bytes();
    let identifier_start = bytes[start..]
        .iter()
        .position(|byte| is_ident_start(*byte))?
        + start;
    let mut identifier_end = identifier_start + 1;
    while identifier_end < bytes.len() && is_ident_continue(&bytes[identifier_end]) {
        identifier_end += 1;
    }
    Some((identifier_start, identifier_end))
}

fn identifier_may_mutate(prefix: &str, identifier: &str, first_identifier: bool) -> bool {
    for (at, _) in prefix.match_indices(identifier) {
        if occurrence_may_mutate(prefix, at, identifier.len(), first_identifier) {
            return true;
        }
    }
    false
}

fn occurrence_may_mutate(
    prefix: &str,
    at: usize,
    identifier_len: usize,
    first_identifier: bool,
) -> bool {
    let before = &prefix[..at];
    let after = &prefix[at + identifier_len..];
    if !identifier_is_bounded(before, after) {
        return false;
    }
    let after = after.trim_start();
    first_identifier
        || before.trim_end().ends_with("&mut")
        || after.starts_with('.')
        || starts_with_assignment_operator(after)
}

pub(super) fn identifier_is_bounded(before: &str, after: &str) -> bool {
    before
        .as_bytes()
        .last()
        .is_none_or(|byte| !is_ident_continue(byte))
        && after
            .as_bytes()
            .first()
            .is_none_or(|byte| !is_ident_continue(byte))
}

fn starts_with_assignment_operator(value: &str) -> bool {
    ["=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="]
        .iter()
        .any(|operator| value.starts_with(operator))
}

pub(super) fn expression_identifiers_occur(haystack: &str, expression: &str) -> bool {
    let bytes = expression.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        if !is_ident_start(bytes[start]) {
            start += 1;
            continue;
        }
        let mut end = start + 1;
        while end < bytes.len() && is_ident_continue(&bytes[end]) {
            end += 1;
        }
        if contains_receiver(haystack, &expression[start..end]) {
            return true;
        }
        start = end;
    }
    false
}

pub(super) fn receiver_reused(prefix: &str, receiver: &str) -> bool {
    let mut fields = receiver.split('.').map(str::trim);
    let Some(root) = fields.next() else {
        return true;
    };
    prefix.match_indices(root).any(|(at, _)| {
        let before = &prefix[..at];
        let mut remaining = &prefix[at + root.len()..];
        if !identifier_is_bounded(before, remaining) {
            return false;
        }
        for field in fields.clone() {
            remaining = remaining.trim_start();
            let Some(after_dot) = remaining.strip_prefix('.') else {
                return true;
            };
            remaining = after_dot.trim_start();
            let end = remaining.bytes().take_while(is_ident_continue).count();
            if end == 0 {
                return true;
            }
            let actual = &remaining[..end];
            remaining = &remaining[end..];
            if actual != field {
                // Sibling fields are independent, but a method on a shared parent
                // could replace the guarded field.
                return remaining.trim_start().starts_with(['(', ':']);
            }
        }
        true
    })
}

pub(super) fn receiver_reused_before_unwrap(prefix: &str, receiver: &str) -> bool {
    // A closure without braces does not introduce an enclosing_block boundary, and may run later.
    if prefix.contains('|') {
        return true;
    }
    let boundary = completed_prefix_end(prefix);
    let tail = prefix[boundary..].trim();
    let declaration = tail
        .strip_prefix("let ")
        .and_then(|binding| binding.strip_suffix('='))
        .map(str::trim)
        .map(|binding| binding.strip_prefix("mut ").unwrap_or(binding).trim());
    // A shadow binding is not in scope until its initializer finishes. Ignore only an exact
    // simple binding at the call, not earlier shadowing, assignments, or other receiver uses.
    if declaration == Some(receiver) {
        receiver_reused(&prefix[..boundary], receiver)
    } else {
        receiver_reused(prefix, receiver)
    }
}
