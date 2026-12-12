use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::languages::functions::JavascriptFunctionRegion;

static FOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bfor\s*\(").expect("progress loop regex"));
static COUNTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\blet\s+([A-Za-z_$][\w$]*)\s*=\s*0\s*;\s*$")
        .expect("progress counter declaration regex")
});
static TRY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*try\s*\{").expect("progress try regex"));
static CATCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*catch\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{")
        .expect("progress catch binding regex")
});
static INCREMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*([A-Za-z_$][\w$]*)\s*(?:\+\+\s*;|\+=\s*(?:[A-Za-z_$][\w$]*|[1-9][0-9]*)\s*;)",
    )
    .expect("successful progress increment regex")
});
static PUBLICATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*([A-Za-z_$][\w$]*)\.[A-Za-z_$][\w$]*\s*=\s*([A-Za-z_$][\w$]*)\s*;")
        .expect("partial progress error field regex")
});
static THROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bthrow\s+([A-Za-z_$][\w$]*)\s*;\s*$").expect("progress error propagation regex")
});
static RETURN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*return\s+([A-Za-z_$][\w$]*)\s*;\s*$")
        .expect("successful progress return regex")
});
static MESSAGE_LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*const\s+(?P<item>[A-Za-z_$][\w$]*|\{\s*[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*\s*\})\s+of\s+(?P<list>[A-Za-z_$][\w$]*)\s*$",
    )
    .expect("message prefix loop header regex")
});
static FAILURE_FLAG: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*let\s+([A-Za-z_$][\w$]*)\s*=\s*false\s*;")
        .expect("message prefix local failure flag regex")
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

struct ProgressLoop<'a> {
    source: &'a str,
    syntax: &'a str,
    header: &'a str,
    counter: &'a str,
    owner: &'a JavascriptFunctionRegion,
}

pub(super) fn awaited_lines(
    source: &str,
    syntax: &str,
    functions: &[JavascriptFunctionRegion],
) -> Vec<usize> {
    if !syntax.contains("throw") || !(syntax.contains("+=") || syntax.contains("++")) {
        return Vec::new();
    }
    let mut regions = FOR
        .find_iter(syntax)
        .filter_map(|candidate| progress_region(source, syntax, candidate, functions))
        .collect::<Vec<_>>();
    if regions.is_empty() {
        return Vec::new();
    }
    regions.sort_unstable_by_key(|region| region.start);
    let mut regions = regions.into_iter().peekable();
    let mut offset = 0;
    let mut lines = Vec::new();
    for (line, text) in syntax.split_inclusive('\n').enumerate() {
        let trimmed = text.trim_start();
        let start = offset + text.len() - trimmed.len();
        offset += text.len();
        while regions.peek().is_some_and(|region| region.end <= start) {
            regions.next();
        }
        let Some(region) = regions.peek() else {
            break;
        };
        if trimmed.starts_with("await ") && region.contains(&start) {
            lines.push(line);
        }
    }
    lines
}

fn progress_region(
    source: &str,
    syntax: &str,
    candidate: regex::Match<'_>,
    functions: &[JavascriptFunctionRegion],
) -> Option<Range<usize>> {
    let owner = functions
        .iter()
        .filter(|function| function.body.contains(&candidate.start()))
        .min_by_key(|function| function.body.len())?;
    let prefix = &syntax[owner.body.start..candidate.start()];
    let declaration = COUNTER.captures(prefix)?;
    let counter = declaration.get(1)?.as_str();
    let header_end = super::super::matching_delimiter(syntax, candidate.end() - 1, b'(', b')')?;
    let open = syntax.len() - syntax[header_end + 1..].trim_start().len();
    let close = super::super::matching_delimiter(syntax, open, b'{', b'}')?;
    if close >= owner.body.end {
        return None;
    }
    if uses(prefix, counter) != 1
        || functions
            .iter()
            .any(|function| (open..close).contains(&function.start))
    {
        return None;
    }
    let body = &syntax[open + 1..close];
    if body.contains("=>")
        || forbidden_tokens(
            body,
            &[
                "for", "while", "do", "function", "class", "finally", "return", "break", "continue",
            ],
        )
    {
        return None;
    }
    awaited_progress(
        &ProgressLoop {
            source,
            syntax,
            header: &syntax[candidate.end()..header_end],
            counter,
            owner,
        },
        candidate.start()..close + 1,
        body,
    )
}

fn awaited_progress(
    progress: &ProgressLoop<'_>,
    loop_region: Range<usize>,
    body: &str,
) -> Option<Range<usize>> {
    let ProgressLoop {
        source,
        syntax,
        counter,
        owner,
        ..
    } = *progress;
    let (progress_body, flag) = if let Some(flag) = FAILURE_FLAG.captures(body) {
        (&body[flag.get(0)?.end()..], Some(flag.get(1)?.as_str()))
    } else {
        (body, None)
    };
    let (attempt, handler, error) = attempt_and_handler(progress_body)?;
    let after_loop = loop_region.end;
    let body_start = after_loop - 1 - progress_body.len();
    let attempt = body_start + attempt.start..body_start + attempt.end;
    let handler = body_start + handler.start..body_start + handler.end;
    let attempt_source = &syntax[attempt.clone()];
    let handler_source = &syntax[handler.clone()];
    let increment = INCREMENT
        .captures_iter(attempt_source)
        .find(|increment| &increment[1] == counter)?;
    let statement = increment.get(0)?;
    let before_increment = &attempt_source[..statement.start()];
    let awaited = attempt.start..attempt.start + statement.start();
    let structured = flag.is_none()
        && RETURN
            .captures(&syntax[after_loop..owner.body.end])
            .is_some_and(|result| &result[1] == counter)
        && uses(&syntax[loop_region], counter) == 2
        && top_level_statement(before_increment)
        && publishes_progress(handler_source, counter, error);
    if structured {
        return Some(awaited);
    }
    (attempt_source[increment.get(1)?.end()..].trim() == "++;"
        && attempt_source[statement.end()..].trim().is_empty()
        && message_progress(
            progress,
            before_increment,
            &source[awaited.clone()],
            handler_source,
            &source[handler],
            error,
            flag,
        ))
    .then_some(awaited)
}

fn message_progress(
    progress: &ProgressLoop<'_>,
    attempt: &str,
    raw_attempt: &str,
    handler: &str,
    raw_handler: &str,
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
        || !guarded_writes(attempt, bindings, flag)
        || super::has_unmasked_literal(raw_attempt)
        || !reports_prefix(handler, raw_handler, progress.counter, list, error)
        || !super::unshadowed_global(progress.syntax, "Error")
    {
        return false;
    }
    // Include references in template expressions, not comments or literal prose.
    let function = super::super::without_string_literal_text(&super::super::without_comments(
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
            && super::super::split_top_level(args).is_some_and(|arguments| {
                arguments.iter().any(|argument| {
                    super::item_argument_root(argument)
                        .is_some_and(|name| uses(bindings, name) != 0)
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
    let close = super::super::matching_delimiter(statement, open, b'(', b')')?;
    let rest = statement[close + 1..].trim_start().strip_prefix(';')?;
    Some((&statement[open + 1..close], rest))
}

fn reports_prefix(handler: &str, raw: &str, counter: &str, list: &str, error: &str) -> bool {
    let Some(thrown) = THROW_MESSAGE.find(handler) else {
        return false;
    };
    let open = thrown.end() - 1;
    let Some(close) = super::super::matching_delimiter(handler, open, b'(', b')') else {
        return false;
    };
    if !handler[open + 1..close].trim().is_empty() || handler[close + 1..].trim() != ";" {
        return false;
    }
    let argument = super::super::without_comments(&raw[open + 1..close]);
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
        masked = super::super::without_string_literal_text(expression);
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

fn attempt_and_handler(body: &str) -> Option<(Range<usize>, Range<usize>, &str)> {
    let attempt = TRY.find(body)?;
    let attempt_close = super::super::matching_delimiter(body, attempt.end() - 1, b'{', b'}')?;
    let handler = CATCH.captures(&body[attempt_close + 1..])?;
    let handler_open = attempt_close + handler.get(0)?.end();
    let handler_close = super::super::matching_delimiter(body, handler_open, b'{', b'}')?;
    if !body[handler_close + 1..].trim().is_empty() {
        return None;
    }
    Some((
        attempt.end()..attempt_close,
        handler_open + 1..handler_close,
        handler.get(1)?.as_str(),
    ))
}

static PUBLICATION_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)\bif\s*\([^{};]*\)\s*$").expect("partial progress guard regex")
});

fn publishes_progress(handler: &str, counter: &str, error: &str) -> bool {
    if forbidden_tokens(
        handler,
        &[
            "let", "const", "var", "catch", "return", "continue", "break",
        ],
    ) {
        return false;
    }
    let Some(thrown) = THROW.captures(handler) else {
        return false;
    };
    let (Some(statement), Some(name)) = (thrown.get(0), thrown.get(1)) else {
        return false;
    };
    if name.as_str() != error || !top_level_statement(&handler[..statement.start()]) {
        return false;
    }
    PUBLICATION.captures_iter(handler).any(|publication| {
        publication
            .get(1)
            .is_some_and(|name| name.as_str() == error)
            && publication
                .get(2)
                .is_some_and(|name| name.as_str() == counter)
            && publication.get(0).is_some_and(|statement| {
                direct_publication(&handler[..statement.start()])
                    && uses(&handler[statement.end()..], error) == 1
            })
    })
}

fn direct_publication(before: &str) -> bool {
    let mut depth = 0_i32;
    let mut guard_start = 0;
    for (offset, byte) in before.bytes().enumerate() {
        match byte {
            b'{' => {
                if depth == 0 {
                    guard_start = offset;
                }
                depth += 1;
            }
            b'}' => depth -= 1,
            _ => {}
        }
    }
    depth == 0 || depth == 1 && PUBLICATION_GUARD.is_match(&before[..guard_start])
}

fn top_level_statement(before: &str) -> bool {
    let depth = before.bytes().fold(0_i32, |depth, byte| match byte {
        b'{' => depth + 1,
        b'}' => depth - 1,
        _ => depth,
    });
    depth == 0 && before.trim_end().ends_with([';', '}'])
}

fn uses(source: &str, name: &str) -> usize {
    super::super::JAVASCRIPT_IDENTIFIERS
        .find_iter(source)
        .filter(|token| token.as_str() == name)
        .count()
}

fn forbidden_tokens(source: &str, forbidden: &[&str]) -> bool {
    super::super::JAVASCRIPT_IDENTIFIERS
        .find_iter(source)
        .any(|token| forbidden.contains(&token.as_str()))
}

#[cfg(test)]
mod tests {
    use crate::source_analysis_context::SourceAnalysisContext;
    use std::collections::BTreeMap;

    fn findings(source: &str) -> Vec<crate::findings::Finding> {
        let sources = BTreeMap::from([("src/send.ts".to_owned(), source.to_owned())]);
        super::super::super::analyze(&SourceAnalysisContext::unchanged(&sources))
            .into_iter()
            .filter(|finding| finding.code == "ts-await-in-loop")
            .collect()
    }

    const MESSAGE: &str = r#"async function deliver(plan) {
let committed = 0;
// Preserve the prefix if delivery stops part way through.
for (const { file, path, before } of plan) {
let creating = false;
try {
  await checkDestination();
  if (before) await replace(path, file.bytes);
  else {
    creating = true;
    await save(path, file.bytes, { createNew: true });
  }
  committed++;
} catch (cause) {
  throw new Error(`Stopped at ${committed} of ${plan.length}. "${file.name}": ${formatCause(cause)}${creating ? ' Item may be incomplete.' : ''}`);
}
}
}"#;

    #[test]
    fn recognizes_committed_prefix_reported_in_error_message() {
        for source in [
            format!(
                "const describe = error => error instanceof Error ? error.message : String(error);\n{MESSAGE}"
            ),
            MESSAGE.replace('\n', "\r\n"),
            MESSAGE
                .replace("committed", "count")
                .replace("plan", "deliveries")
                .replace("Stopped at", "Delivered"),
            MESSAGE.replace("new Error(`Stopped", "new Error(\n/* progress */ `Stopped"),
            MESSAGE.replace(
                "// Preserve the prefix if delivery stops part way through.",
                "// committed records successful writes, not attempted writes.",
            ),
            MESSAGE.replace("${committed}", r"\${committed}: ${committed}"),
            MESSAGE.replace("Stopped at", "Stopped $ at"),
            MESSAGE.replace("Stopped at", r"\é literal \` $ at"),
            r"async function run(items) {
let processed = 0;
for (const item of items) {
try {
  await prepare();
  await persist(item);
  processed++;
} catch (cause) {
  throw new Error(`${processed}/${items.length}: ${cause}`);
}
}
}"
            .to_owned(),
        ] {
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn retains_unproven_message_progress_contracts() {
        for source in [
            MESSAGE.replace("${committed}", "${metrics.committed}"),
            MESSAGE.replace("${committed}", r"\${committed}"),
            MESSAGE.replace("${committed}", "${'committed'}"),
            MESSAGE.replace("${plan.length}", "${remaining.length}"),
            MESSAGE.replace("${committed} of ${plan.length}", "${plan.length} of ${committed}"),
            MESSAGE.replace("${plan.length}", "${committed} of ${plan.length}"),
            MESSAGE.replace("${formatCause(cause)}", "${await formatCause(cause)}"),
            MESSAGE.replace("${formatCause(cause)}", "${formatCause(other)}"),
            MESSAGE.replace("${formatCause(cause)}", "${details.cause}"),
            MESSAGE.replace(
                "${creating ? ' Item may be incomplete.' : ''}",
                "${detail({ retry: false })}",
            ),
            MESSAGE.replace("  committed++;", "  if (check()) committed++;"),
            MESSAGE.replace("  committed++;", "  committed += 1;"),
            MESSAGE.replace(
                "  await checkDestination();",
                "  await checkDestination();\n  await extra();",
            ),
            MESSAGE.replace(
                "  await checkDestination();",
                "  if (skip) continue;\n  await checkDestination();",
            ),
            MESSAGE.replace("save(path, file.bytes", "save(outside, outside.bytes"),
            MESSAGE.replace("save(path, file.bytes", "save(path && outside, file ? outside : other"),
            MESSAGE.replace(
                "save(path, file.bytes",
                "save([outside, path, outside][0], outside.bytes",
            ),
            MESSAGE.replace(
                "save(path, file.bytes",
                "save({ first: outside, path, last: outside }.first, outside.bytes",
            ),
            MESSAGE.replace(
                "  throw new Error",
                "  console.error(`Stopped at ${committed} of ${plan.length}: ${cause}`);\n  throw new Error",
            ),
            MESSAGE.replace(
                "  throw new Error",
                "  if (recoverable) throw cause;\n  throw new Error",
            ),
            MESSAGE.replace(
                "  throw new Error",
                "  throw new Error('Failure');\n  // throw new Error",
            ),
            MESSAGE.replace(
                "    creating = true;",
                "    creating = true;\n    observe();",
            ),
            MESSAGE.replace("  committed++;", "  committed++;\n  observe();"),
            MESSAGE.replace("deliver(plan)", "deliver(plan, Error)"),
        ] {
            let found = findings(&source);
            assert_eq!(found.len(), 1, "{source}");
            let mut awaited = source.lines().enumerate().filter_map(|(line, text)| {
                text.trim_start().starts_with("await ").then_some(line + 1)
            });
            assert_eq!(Some(found[0].line), awaited.next(), "{source}");
            assert_eq!(
                found[0].related_files,
                awaited
                    .map(|line| format!("src/send.ts:{line}"))
                    .collect::<Vec<_>>(),
                "{source}",
            );
            assert_eq!(found[0].path, "src/send.ts");
            assert_eq!(found[0].confidence, "medium");
        }
    }

    #[test]
    fn does_not_suppress_loops_neighboring_message_progress() {
        let source = format!(
            "{MESSAGE}\nasync function other(items) {{\nfor (const item of items) {{\nawait submit(item);\n}}\n}}"
        );
        let found = findings(&source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 21);
        assert!(found[0].related_files.is_empty());
    }

    const PREFIX: &str = "async function run(items) {\nlet completed = 0;\nfor (const { body, amount } of items) {\ntry {\ntry {\nawait submit(body);\n} catch (error) {\nrefresh();\nawait submit(body);\n}\ncompleted += amount;\nobserveSuccess();\n} catch (error) {\nif (error instanceof DeliveryFailure) {\nerror.accepted = completed;\n}\nobserveFailure();\nthrow error;\n}\n}\nreturn completed;\n}";

    #[test]
    fn recognizes_propagated_success_prefix_without_domain_names() {
        for source in [
            PREFIX.to_owned(),
            PREFIX
                .replace("completed", "count")
                .replace("accepted", "processed"),
            PREFIX.replace("completed += amount;", "completed++;"),
            PREFIX.replace('\n', "\r\n"),
            PREFIX.replace(
                "observeSuccess();",
                "// café: success accounted above\nobserveSuccess();",
            ),
        ] {
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn retains_unproven_or_unrelated_progress_accounting() {
        for source in [
            PREFIX.replace("error.accepted = completed;", "error.accepted = 0;"),
            PREFIX.replace("throw error;", "throw other;"),
            PREFIX.replace("throw error;", "observe(error);"),
            PREFIX.replace("throw error;", "if (propagate)\nthrow error;"),
            PREFIX.replace("completed += amount;", "completed += 0;"),
            PREFIX.replace("completed += amount;", "if (ok) { completed += amount; }"),
            PREFIX.replace("completed += amount;", "continue;\ncompleted += amount;"),
            PREFIX.replace("refresh();", "try { check(); } finally { continue; }"),
            PREFIX.replace(
                "completed += amount;",
                "const update = () => completed += amount;",
            ),
            PREFIX.replace("observeFailure();", "reset(error);"),
            PREFIX.replace("observeFailure();", "error.accepted = 0;"),
            PREFIX.replace("observeFailure();", "if (ignored) continue;"),
            PREFIX.replace("observeSuccess();", "const escaped = completed;"),
            PREFIX.replace(
                "error.accepted = completed;",
                "const completed = 0;\nerror.accepted = completed;",
            ),
            PREFIX.replace(
                "error.accepted = completed;",
                "const error = other;\nerror.accepted = completed;",
            ),
            PREFIX.replace(
                "error.accepted = completed;",
                "// error.accepted = completed;\nconst text = 'error.accepted = completed';",
            ),
        ] {
            let found = findings(&source);
            assert_eq!(found.len(), 1, "{source}");
            assert_eq!(found[0].line, 6, "{source}");
            assert_eq!(found[0].related_files, ["src/send.ts:9"], "{source}");
            assert_eq!(found[0].path, "src/send.ts");
            assert_eq!(found[0].confidence, "medium");
        }
    }

    #[test]
    fn does_not_borrow_other_function_loop_or_catch_contracts() {
        for source in [
            PREFIX.replace("error.accepted = completed;", "notify({ report(error) {\nerror.accepted = completed;\n} });"),
            PREFIX.replace("observeSuccess();", "for (const other of others) { await store(other); }"),
            PREFIX.replace("} catch (error) {\nif", "} catch (error) {\ntry { check(); } catch (error) { error.accepted = completed; }\nif"),
            PREFIX.replace("completed += amount;", "update();").replace("refresh();", "completed += amount;"),
        ] {
            let found = findings(&source);
            assert_eq!(found.len(), 1, "{source}");
            assert_eq!(found[0].line, 6, "{source}");
            assert!(found[0].related_files.iter().any(|location| location == "src/send.ts:9"), "{source}");
        }
    }

    #[test]
    fn preserves_independent_neighboring_work() {
        let source = format!(
            "{PREFIX}\nasync function all(items) {{\nfor (const item of items) {{\nawait store(item);\n}}\n}}\n{MESSAGE}"
        );
        let found = findings(&source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 25);
        assert!(found[0].related_files.is_empty());
    }
}
