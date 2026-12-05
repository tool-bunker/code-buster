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
static TEMPLATE_PART: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\\[\s\S]|[^\\`$]+|\$\{((?:[^{}'"`\\]|'(?:\\[\s\S]|[^'\\])*'|"(?:\\[\s\S]|[^"\\])*")*)\}|\$"#)
        .expect("message prefix template parts regex")
});
static CAUSE_EXPRESSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\A([A-Za-z_$][\w$]*)(?:\s*\.\s*[A-Za-z_$][\w$]*)*(?:\s*\(\s*([A-Za-z_$][\w$]*)\s*\))?\z",
    )
    .expect("message prefix cause expression regex")
});

struct MessageProgress<'a> {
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
    let regions = FOR
        .find_iter(syntax)
        .filter_map(|candidate| progress_region(source, syntax, candidate, functions))
        .collect::<Vec<_>>();
    if regions.is_empty() {
        return Vec::new();
    }
    let mut offset = 0;
    let mut lines = Vec::new();
    for (line, text) in syntax.split_inclusive('\n').enumerate() {
        let start = offset + text.len() - text.trim_start().len();
        if text.trim_start().starts_with("await ")
            && regions.iter().any(|region| region.contains(&start))
        {
            lines.push(line);
        }
        offset += text.len();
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
    let open = header_end + 1 + syntax[header_end + 1..].len()
        - syntax[header_end + 1..].trim_start().len();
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
    let (progress_body, flag) = if let Some(flag) = FAILURE_FLAG.captures(body) {
        (&body[flag.get(0)?.end()..], Some(flag.get(1)?.as_str()))
    } else {
        (body, None)
    };
    let (attempt, handler, error) = attempt_and_handler(progress_body)?;
    let body_start = close - progress_body.len();
    let attempt_source = &progress_body[attempt.clone()];
    let increment = INCREMENT.captures_iter(attempt_source).find(|increment| {
        increment
            .get(1)
            .is_some_and(|name| name.as_str() == counter)
    })?;
    let increment_start = increment.get(0)?.start();
    let before_increment = &attempt_source[..increment_start];
    let structured = flag.is_none()
        && RETURN
            .captures(&syntax[close + 1..owner.body.end])
            .is_some_and(|result| &result[1] == counter)
        && uses(&syntax[candidate.start()..=close], counter) == 2
        && top_level_statement(before_increment)
        && publishes_progress(&progress_body[handler.clone()], counter, error);
    let attempt_start = body_start + attempt.start;
    if !(structured
        || attempt_source[increment.get(1)?.end()..].trim() == "++;"
            && attempt_source[increment.get(0)?.end()..].trim().is_empty()
            && message_progress(
                &MessageProgress {
                    source,
                    syntax,
                    header: &syntax[candidate.end()..header_end],
                    counter,
                    owner,
                },
                before_increment,
                &source[attempt_start..attempt_start + increment_start],
                &progress_body[handler.clone()],
                &source[body_start + handler.start..body_start + handler.end],
                error,
                flag,
            ))
    {
        return None;
    }
    Some(attempt_start..attempt_start + increment_start)
}

fn message_progress(
    progress: &MessageProgress<'_>,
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

fn template_reports_prefix(template: &str, counter: &str, list: &str, error: &str) -> bool {
    let mut end = 0;
    let (mut committed, mut total, mut cause) = (false, false, false);
    for part in TEMPLATE_PART.captures_iter(template) {
        let whole = part.get(0).expect("template part match");
        if whole.start() != end
            || (whole.as_str() == "$" && template[whole.end()..].starts_with('{'))
        {
            return false;
        }
        end = whole.end();
        let Some(expression) = part.get(1) else {
            continue;
        };
        let expression = expression.as_str().trim();
        if expression == counter {
            if committed {
                return false;
            }
            committed = true;
        } else if expression.split_once('.').is_some_and(|(target, field)| {
            target.trim_end() == list && field.trim_start() == "length"
        }) {
            total = committed;
        } else {
            let code = super::super::without_string_literal_text(expression);
            if forbidden_tokens(&code, &["await", "yield", "eval", "function"])
                || code.contains("=>")
            {
                return false;
            }
            cause |= CAUSE_EXPRESSION.captures(expression).is_some_and(|cause| {
                cause
                    .get(2)
                    .or_else(|| cause.get(1))
                    .is_some_and(|value| value.as_str() == error)
            });
        }
    }
    end == template.len() && committed && total && cause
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
            "{PREFIX}\nasync function all(items) {{\nfor (const item of items) {{\nawait store(item);\n}}\n}}"
        );
        let found = findings(&source);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].line, 25);
        assert!(found[0].related_files.is_empty());
    }
}
