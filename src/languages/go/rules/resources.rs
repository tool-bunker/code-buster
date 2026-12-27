use super::{finding, go_structure, newline_count};
use crate::findings::Finding;
use crate::function_sources::FunctionSource;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn deferred_close_before_error_check(functions: &[FunctionSource]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        let structure = go_structure(&function.source);
        let lines = structure.lines().collect::<Vec<_>>();
        for (defer_index, line) in lines.iter().enumerate() {
            let Some(close) = DEFERRED_CLOSE.captures(line) else {
                continue;
            };
            let resource = &close["resource"];
            let Some((assignment_index, error)) = lines[..defer_index]
                .iter()
                .enumerate()
                .rev()
                .find_map(|(index, candidate)| {
                    GO_RESULT_ASSIGNMENT
                        .captures(candidate)
                        .and_then(|assignment| {
                            (&assignment["resource"] == resource)
                                .then(|| (index, assignment["error"].to_owned()))
                        })
                })
            else {
                continue;
            };
            let error_check =
                Regex::new(&format!(r"^\s*if\s+{}\s*!=\s*nil\b", regex::escape(&error)))
                    .expect("Go error-check regex must compile");
            if lines[assignment_index + 1..defer_index]
                .iter()
                .any(|candidate| error_check.is_match(candidate))
                || !lines[defer_index + 1..]
                    .iter()
                    .take_while(|candidate| {
                        GO_RESULT_ASSIGNMENT
                            .captures(candidate)
                            .is_none_or(|assignment| assignment["error"] != error)
                    })
                    .any(|candidate| error_check.is_match(candidate))
            {
                continue;
            }
            findings.push(finding(
                "go-defer-close-before-error-check",
                &function.path,
                function.line + defer_index,
                format!("`{resource}.Close()` is deferred before `{error}` is checked"),
                Vec::new(),
            ));
        }
    }
    findings
}

pub(super) fn derived_context_cancel(functions: &[FunctionSource]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        for creation in DERIVED_CONTEXT.captures_iter(&function.source) {
            let complete = creation.get(0).unwrap();
            let cancel = creation.name("cancel").unwrap().as_str();
            let tail = &function.source[complete.end()..];
            if cancel != "_" {
                let use_pattern = Regex::new(&format!(r"\b{}\b", regex::escape(cancel))).unwrap();
                if use_pattern.is_match(tail) {
                    continue;
                }
            }
            let line = function.line + newline_count(&function.source[..complete.start()]);
            let message = if cancel == "_" {
                "derived context discards its cancel function".to_owned()
            } else {
                format!("derived context cancel function `{cancel}` is never called")
            };
            findings.push(finding(
                "go-derived-context-cancel-not-called",
                &function.path,
                line,
                message,
                Vec::new(),
            ));
        }
    }
    findings
}

pub(super) fn response_body_not_closed(
    sources: &BTreeMap<String, String>,
    functions: &[FunctionSource],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        let source = &sources[&function.path];
        let file_functions = functions
            .iter()
            .filter(|candidate| candidate.path == function.path)
            .collect::<Vec<_>>();
        for request in HTTP_RESPONSE.captures_iter(&function.source) {
            let complete = request.get(0).unwrap();
            let response = request.name("response").unwrap().as_str();
            if let Some(receiver) = request.name("receiver")
                && !is_http_client_receiver(receiver.as_str(), &function.source, source)
            {
                continue;
            }
            let close =
                Regex::new(&format!(r"\b{}\.Body\.Close\s*\(", regex::escape(response))).unwrap();
            if close.is_match(&function.source)
                || closed_by_local_helper(response, &function.source, &file_functions)
            {
                continue;
            }
            let line = function.line + newline_count(&function.source[..complete.start()]);
            findings.push(finding(
                "go-response-body-not-closed",
                &function.path,
                line,
                "HTTP response body is not closed in this function".to_owned(),
                Vec::new(),
            ));
        }
    }
    findings
}

fn closed_by_local_helper(response: &str, caller: &str, functions: &[&FunctionSource]) -> bool {
    let call = Regex::new(&format!(
        r"\b(?:[A-Za-z_]\w*\.)?(?P<name>[A-Za-z_]\w*)\s*\(\s*{}\s*\)",
        regex::escape(response)
    ))
    .unwrap();
    for matched in call.captures_iter(caller) {
        let Some(name) = matched.name("name").map(|capture| capture.as_str()) else {
            continue;
        };
        for helper in functions {
            if helper.name != name {
                continue;
            }
            let parameter = Regex::new(&format!(
                r"\b{}\s*\(\s*(?P<parameter>[A-Za-z_]\w*)\s+\*http\.Response\b",
                regex::escape(name)
            ))
            .unwrap();
            let Some(parameter) = parameter.captures(&helper.source) else {
                continue;
            };
            let Some(parameter) = parameter.name("parameter").map(|capture| capture.as_str())
            else {
                continue;
            };
            let close = Regex::new(&format!(
                r"\b{}\.Body\.Close\s*\(",
                regex::escape(parameter)
            ))
            .unwrap();
            if close.is_match(&helper.source) {
                return true;
            }
        }
    }
    false
}

fn is_http_client_receiver(receiver: &str, function_source: &str, source: &str) -> bool {
    if receiver == "http.DefaultClient" {
        return true;
    }
    let name = receiver.rsplit('.').next().unwrap_or(receiver);
    let escaped = regex::escape(name);
    let evidence = if receiver.contains('.') {
        source
    } else {
        function_source
    };
    let Ok(client_pattern) = Regex::new(&format!(
        r"(?:\b{escaped}\s+\*http\.Client\b|\b{escaped}\s*:?=\s*(?:&\s*)?http\.Client\s*\{{)"
    )) else {
        return false;
    };
    client_pattern.is_match(evidence)
}

pub(super) fn sql_rows_error(functions: &[FunctionSource]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        for query in SQL_QUERY.captures_iter(&function.source) {
            let complete = query.get(0).unwrap();
            let rows = query.name("rows").unwrap().as_str();
            let tail = &function.source[complete.end()..];
            let next = Regex::new(&format!(r"\b{}\.Next\s*\(\s*\)", regex::escape(rows))).unwrap();
            let Some(iteration) = next.find(tail) else {
                continue;
            };
            let error = Regex::new(&format!(r"\b{}\.Err\s*\(\s*\)", regex::escape(rows))).unwrap();
            if error.is_match(tail) {
                continue;
            }
            let line = function.line
                + newline_count(&function.source[..complete.end() + iteration.start()]);
            findings.push(finding(
                "go-sql-rows-error-not-checked",
                &function.path,
                line,
                format!("SQL row iteration does not check `{rows}.Err()`"),
                Vec::new(),
            ));
        }
    }
    findings
}

static GO_RESULT_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?P<resource>[A-Za-z_]\w*)\s*,\s*(?P<error>[A-Za-z_]\w*)\s*:=\s*.+").unwrap()
});
static DEFERRED_CLOSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*defer\s+(?P<resource>[A-Za-z_]\w*)(?:\.Body)?\.Close\s*\(\s*\)").unwrap()
});
static DERIVED_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z_]\w*\s*,\s*(?P<cancel>[A-Za-z_]\w*|_)\s*:=\s*context\.(?:WithCancel|WithCancelCause|WithTimeout|WithTimeoutCause|WithDeadline|WithDeadlineCause)\s*\(").unwrap()
});
static HTTP_RESPONSE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?P<response>[A-Za-z_]\w*)\s*,\s*(?:err|_)\s*:=\s*(?:http\.(?:Get|Post|PostForm)|(?P<receiver>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)\.Do)\s*\(").unwrap()
});
static SQL_QUERY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?P<rows>[A-Za-z_]\w*)\s*,\s*(?:[A-Za-z_]\w*|_)\s*:=\s*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*\.Query(?:Context)?\s*\(").unwrap()
});
