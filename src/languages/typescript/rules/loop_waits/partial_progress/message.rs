//! Recognize a completed item count reported in a thrown error message.
use super::super::super::syntax::{has_unmasked_literal, matching_delimiter, split_top_level};
use super::super::super::{without_comments, without_string_literal_text};
use super::super::{item_argument_root, unshadowed_global};
use super::{ProgressLoop, forbidden_tokens, uses};
use regex::Regex;
use std::ops::Range;
use std::sync::LazyLock;

static MESSAGE_LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*const\s+(?P<item>[A-Za-z_$][\w$]*|\{\s*[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*\s*\})\s+of\s+(?P<list>[A-Za-z_$][\w$]*)\s*$",
    )
    .expect("message prefix loop header regex")
});
static AWAIT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*await\s+[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)*\s*\(")
        .expect("message prefix awaited call regex")
});
static WRITE_BRANCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*if\s*\(\s*([A-Za-z_$][\w$]*)\s*\)").expect("message prefix write branch regex")
});
static MARK_FAILURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*else\s*\{\s*([A-Za-z_$][\w$]*)\s*=\s*true\s*;")
        .expect("message prefix alternate write regex")
});
static THROW_MESSAGE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*throw[ \t]+new\s+Error\s*\(").expect("message prefix error regex")
});
static TEMPLATE_INTERPOLATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\A\{((?:[^{}'"`\\]|'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*")*)\}"#)
        .expect("message prefix template interpolation regex")
});
static CAUSE_EXPRESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\A([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)*(?:\s*\(\s*([A-Za-z_$][\w$]*)\s*\))?\z",
    )
    .expect("message prefix cause expression regex")
});

pub(super) fn reports_progress(
    progress: &ProgressLoop<'_>,
    attempt: Range<usize>,
    handler: Range<usize>,
    error: &str,
    flag: Option<&str>,
) -> bool {
    let Some(header) = MESSAGE_LOOP.captures(progress.header) else {
        return false;
    };
    let bindings = &header["item"];
    let list = &header["list"];
    if [list, error].contains(&progress.counter)
        || error == list
        || uses(bindings, list) != 0
        || flag.is_some_and(|flag| [list, progress.counter].contains(&flag))
        || !guarded_writes(&progress.syntax[attempt.clone()], bindings, flag)
        || has_unmasked_literal(&progress.source[attempt])
        || !reports_prefix(
            &progress.syntax[handler.clone()],
            &progress.source[handler],
            progress.counter,
            list,
            error,
        )
        || !unshadowed_global(progress.syntax, "Error")
    {
        return false;
    }
    // Include references in template expressions, not comments or literal prose.
    let function = without_string_literal_text(&without_comments(
        &progress.source[progress.owner.start..progress.owner.body.end],
    ));
    uses(&function, progress.counter) == 3
}

fn guarded_writes(attempt: &str, bindings: &str, flag: Option<&str>) -> bool {
    let Some((args, rest)) = awaited_call(attempt) else {
        return false;
    };
    if !args.trim().is_empty() {
        return false;
    }
    let writes_item = |args: &str| {
        !args.contains(['(', ')'])
            && split_top_level(args).is_some_and(|arguments| {
                arguments.iter().any(|argument| {
                    item_argument_root(argument).is_some_and(|name| uses(bindings, name) != 0)
                })
            })
    };
    if let Some(flag) = flag {
        let Some(branch) = WRITE_BRANCH.captures(rest) else {
            return false;
        };
        if uses(bindings, &branch[1]) != 1 || uses(bindings, flag) != 0 {
            return false;
        }
        let Some((args, rest)) = awaited_call(&rest[branch.get(0).expect("branch match").end()..])
        else {
            return false;
        };
        let Some(mark) = MARK_FAILURE.captures(rest) else {
            return false;
        };
        &mark[1] == flag
            && writes_item(args)
            && awaited_call(&rest[mark.get(0).expect("mark match").end()..])
                .is_some_and(|(args, tail)| writes_item(args) && tail.trim() == "}")
    } else {
        awaited_call(rest).is_some_and(|(args, tail)| writes_item(args) && tail.trim().is_empty())
    }
}

fn awaited_call(statement: &str) -> Option<(&str, &str)> {
    let open = AWAIT_CALL.find(statement)?.end() - 1;
    let close = matching_delimiter(statement, open, b'(', b')')?;
    let rest = statement[close + 1..].trim_start().strip_prefix(';')?;
    Some((&statement[open + 1..close], rest))
}

fn reports_prefix(handler: &str, raw: &str, counter: &str, list: &str, error: &str) -> bool {
    let Some(thrown) = THROW_MESSAGE.find(handler) else {
        return false;
    };
    let open = thrown.end() - 1;
    let Some(close) = matching_delimiter(handler, open, b'(', b')') else {
        return false;
    };
    if !handler[open + 1..close].trim().is_empty() || handler[close + 1..].trim() != ";" {
        return false;
    }
    let argument = without_comments(&raw[open + 1..close]);
    let Some(template) = argument
        .trim()
        .strip_prefix('`')
        .and_then(|text| text.strip_suffix('`'))
    else {
        return false;
    };
    template_reports_prefix(template, counter, list, error)
}

fn template_reports_prefix(mut template: &str, counter: &str, list: &str, error: &str) -> bool {
    let mut count_seen = false;
    let mut total_after_count = false;
    let mut cause_seen = false;
    loop {
        let expression = match next_template_interpolation(&mut template) {
            Ok(Some(expression)) => expression.trim(),
            Ok(None) => return total_after_count && cause_seen,
            Err(()) => return false,
        };
        if expression == counter {
            if std::mem::replace(&mut count_seen, true) {
                return false;
            }
        } else if expression.split_once('.').is_some_and(|(target, field)| {
            target.trim_end() == list && field.trim_start() == "length"
        }) {
            total_after_count |= count_seen;
        } else {
            if !safe_message_interpolation(expression) {
                return false;
            }
            cause_seen = cause_seen || renders_error(expression, error);
        }
    }
}

// Prose does not require regex captures. Only `${…}` goes through the
// deliberately narrow interpolation grammar; gaps and malformed escapes
// cannot be ignored after enough evidence has already been found.
fn next_template_interpolation<'a>(remaining: &mut &'a str) -> Result<Option<&'a str>, ()> {
    while let Some((at, delimiter)) = remaining.match_indices(['\\', '`', '$']).next() {
        *remaining = &remaining[at + 1..];
        match delimiter {
            "\\" => {
                let escaped = remaining.chars().next().ok_or(())?;
                *remaining = &remaining[escaped.len_utf8()..];
            }
            "`" => return Err(()),
            "$" if remaining.starts_with('{') => {
                let interpolation = TEMPLATE_INTERPOLATION.captures(remaining).ok_or(())?;
                *remaining = &remaining[interpolation.get(0).ok_or(())?.end()..];
                return Ok(Some(interpolation.get(1).ok_or(())?.as_str()));
            }
            _ => {}
        }
    }
    Ok(None)
}

fn safe_message_interpolation(expression: &str) -> bool {
    let masked;
    let code = if expression.contains(['\'', '"', '`', '/']) {
        masked = without_string_literal_text(expression);
        masked.as_str()
    } else {
        expression
    };
    !forbidden_tokens(code, &["await", "yield", "eval", "function"]) && !code.contains("=>")
}

fn renders_error(expression: &str, error: &str) -> bool {
    CAUSE_EXPRESSION
        .captures(expression)
        .is_some_and(|matched| {
            matched
                .get(2)
                .or_else(|| matched.get(1))
                .is_some_and(|value| value.as_str() == error)
        })
}
