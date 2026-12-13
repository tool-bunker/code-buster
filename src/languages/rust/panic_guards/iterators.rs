use super::conditions::{guarded_receiver, one_comparison_left};
use super::mutation::identifier_is_bounded;
use super::syntax::{
    call_before, contains_receiver, enclosing_block, if_condition, is_ident_continue,
    is_ident_start, matching_close, matching_open, previous_nonspace, simple_receiver,
    strip_parentheses, trim_range,
};
use super::{Call, Receiver};

pub(super) fn iterator_next_is_invariant(masked: &str, next: &Call<'_>) -> bool {
    cursor_guarded(masked, next)
        || chars_count_guarded(masked, next)
        || char_case_iterator_next(masked, next)
        || split_iterator_access(masked, next)
}

fn chars_count_guarded(masked: &str, next: &Call<'_>) -> bool {
    let Some(chars) = next_chars_call(masked, next) else {
        return false;
    };
    let Some((receiver, condition)) = guarded_receiver(masked, &chars) else {
        return false;
    };
    let Some(left) = one_comparison_left(masked, condition) else {
        return false;
    };
    let Some(count) = call_before(masked, left.1) else {
        return false;
    };
    if count.close + 1 != left.1
        || count.method != "count"
        || !count.argument(masked).trim().is_empty()
    {
        return false;
    }
    let Some(guard_chars) = call_before(masked, count.dot) else {
        return false;
    };
    guard_chars.method == "chars"
        && guard_chars.argument(masked).trim().is_empty()
        && simple_receiver(masked, guard_chars.dot)
            .is_some_and(|guarded| guarded.start == left.0 && guarded.text() == receiver.text())
}

fn next_chars_call<'a>(masked: &'a str, next: &Call<'_>) -> Option<Call<'a>> {
    if !next.is_next(masked) {
        return None;
    }
    let chars = call_before(masked, next.dot)?;
    (chars.method == "chars" && chars.argument(masked).trim().is_empty()).then_some(chars)
}

fn char_case_iterator_next(masked: &str, next: &Call<'_>) -> bool {
    if !next.is_next(masked) {
        return false;
    }
    let Some(case) = call_before(masked, next.dot) else {
        return false;
    };
    if !matches!(case.method, "to_lowercase" | "to_uppercase")
        || !case.argument(masked).trim().is_empty()
    {
        return false;
    }
    let Some(receiver) = simple_receiver(masked, case.dot) else {
        return false;
    };
    // char case mappings yield one or more characters, unlike arbitrary iterators:
    // https://doc.rust-lang.org/std/primitive.char.html#method.to_lowercase
    // Establish the char from a local chars().next() binding, not the method name alone.
    immutable_binding_initializer(masked, receiver)
        .is_some_and(|initializer| chars_first_initializer(masked, initializer))
}

fn immutable_binding_initializer(masked: &str, receiver: Receiver<'_>) -> Option<(usize, usize)> {
    if !receiver.text().bytes().all(|byte| is_ident_continue(&byte)) {
        return None;
    }
    let (binding, _) = masked[..receiver.start]
        .rmatch_indices(receiver.text())
        .find(|(at, _)| {
            identifier_is_bounded(
                &masked[..*at],
                &masked[*at + receiver.text().len()..receiver.start],
            )
        })?;
    let before_let = masked[..binding].trim_end().strip_suffix("let")?;
    if before_let.as_bytes().last().is_some_and(is_ident_continue) {
        return None;
    }
    let scope = enclosing_block(masked, binding)?;
    if matching_close(masked.as_bytes(), scope, b'{', b'}')? < receiver.start {
        return None;
    }
    let after_binding = binding + receiver.text().len();
    let equal = trim_range(masked, after_binding, receiver.start).0;
    if masked.as_bytes().get(equal) != Some(&b'=') {
        return None;
    }
    let initializer_start = equal + 1;
    let end = initializer_start + masked[initializer_start..receiver.start].find(';')?;
    Some(trim_range(masked, initializer_start, end))
}

fn chars_first_initializer(masked: &str, initializer: (usize, usize)) -> bool {
    let Some(unwrapped) = call_before(masked, initializer.1) else {
        return false;
    };
    if !matches!(unwrapped.method, "unwrap" | "expect") {
        return false;
    }
    let Some(first) = call_before(masked, unwrapped.dot) else {
        return false;
    };
    let Some(chars) = next_chars_call(masked, &first) else {
        return false;
    };
    simple_receiver(masked, chars.dot).is_some_and(|text| text.start == initializer.0)
}

fn split_iterator_access(masked: &str, access: &Call<'_>) -> bool {
    matches!(access.method, "next" | "last" | "next_back")
        && access.argument(masked).trim().is_empty()
        && call_before(masked, access.dot)
            .is_some_and(|iterator| matches!(iterator.method, "split" | "rsplit"))
}

fn cursor_guarded(masked: &str, next: &Call<'_>) -> bool {
    let Some((slice_open, slice_close)) = cursor_chars_slice(masked, next) else {
        return false;
    };
    let Some(text) = simple_receiver(masked, slice_open) else {
        return false;
    };
    let (cursor_start, cursor_end) = trim_range(masked, slice_open + 1, slice_close);
    let Some(dots) = cursor_end.checked_sub(2) else {
        return false;
    };
    if &masked[dots..cursor_end] != ".." {
        return false;
    }
    let cursor_range = trim_range(masked, cursor_start, dots);
    let cursor = &masked[cursor_range.0..cursor_range.1];
    if cursor.is_empty()
        || !cursor
            .as_bytes()
            .first()
            .is_some_and(|byte| is_ident_start(*byte))
        || !cursor.as_bytes().iter().all(is_ident_continue)
    {
        return false;
    }
    let Some(block_open) = enclosing_block(masked, text.start) else {
        return false;
    };
    let Some(condition) = if_condition(masked, block_open) else {
        return false;
    };
    let intervening = &masked[block_open + 1..text.start];
    if contains_receiver(intervening, text.text()) || contains_receiver(intervening, cursor) {
        return false;
    }
    exact_cursor_guard(masked, condition, cursor, text.text())
}

fn cursor_chars_slice(masked: &str, next: &Call<'_>) -> Option<(usize, usize)> {
    let chars = next_chars_call(masked, next)?;
    let bytes = masked.as_bytes();
    let slice_close = previous_nonspace(bytes, chars.dot)?;
    if bytes[slice_close] != b']' {
        return None;
    }
    let slice_open = matching_open(bytes, slice_close, b'[', b']')?;
    Some((slice_open, slice_close))
}

fn exact_cursor_guard(
    masked: &str,
    mut condition: (usize, usize),
    cursor: &str,
    text: &str,
) -> bool {
    condition = strip_parentheses(masked, condition);
    let Some(less) = masked[condition.0..condition.1]
        .find('<')
        .map(|at| condition.0 + at)
    else {
        return false;
    };
    let left = trim_range(masked, condition.0, less);
    if &masked[left.0..left.1] != cursor {
        return false;
    }
    let right = trim_range(masked, less + 1, condition.1);
    let Some(call) = call_before(masked, right.1) else {
        return false;
    };
    if call.close + 1 != right.1 || call.method != "len" || !call.argument(masked).trim().is_empty()
    {
        return false;
    }
    simple_receiver(masked, call.dot)
        .is_some_and(|guarded| guarded.start == right.0 && guarded.text() == text)
}
