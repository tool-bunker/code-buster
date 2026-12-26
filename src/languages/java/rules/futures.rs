use super::finding;
use super::syntax::{
    is_java_identifier, java_linear_collection_type, java_source_without_comments,
    java_variable_type_before, mask_quoted_text, matching_delimiter,
};
use crate::findings::Finding;
use crate::languages::line_at;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn ignored_future_results(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let comments_masked = java_source_without_comments(raw_source);
        let code = mask_quoted_text(&comments_masked);
        for call in JAVA_IGNORED_FUTURE.captures_iter(&code) {
            let whole = call.get(0).unwrap();
            if call.name("receiver").is_some_and(|receiver| {
                !java_variable_type_before(&code, receiver.as_str(), whole.start())
                    .is_some_and(|(_, kind)| java_executor_type(kind))
            }) {
                continue;
            }
            if future_result_is_observed(&code, &whole) {
                continue;
            }
            findings.push(finding(
                "java-ignored-future",
                path,
                line_at(&code, whole.start()),
                "Future-returning asynchronous work is started without retaining its result",
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}
fn future_result_is_observed(code: &str, call: &regex::Match<'_>) -> bool {
    let Some(open) = call.end().checked_sub(1) else {
        return false;
    };
    let Some(close) = matching_delimiter(code, open, '(', ')') else {
        return false;
    };
    let argument = code[open + 1..close].trim();
    if is_java_identifier(argument)
        && (java_variable_type_before(code, argument, call.start())
            .is_some_and(|(_, kind)| java_future_task_type(kind))
            || java_future_task_declared_before(code, argument, call.start()))
    {
        return true;
    }
    let after = code[close + 1..].trim_start();
    let before = code[..call.start()].trim_end();
    if before.ends_with(['(', ',']) && after.starts_with([')', ',']) {
        return true;
    }
    if after.starts_with(')') && list_stream_returns_future(code, before, call.start()) {
        return true;
    }
    if after.starts_with('.') {
        return true;
    }
    code[..call.start()]
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .is_some_and(|line| {
            let line = line.trim_end();
            line.ends_with('=') || line == "return" || line.ends_with(" return")
        })
}

fn list_stream_returns_future(code: &str, before: &str, offset: usize) -> bool {
    let start = before.rfind([';', '{', '}']).map_or(0, |index| index + 1);
    let Some(receiver) = JAVA_LIST_STREAM_MAP
        .captures(&before[start..])
        .and_then(|capture| capture.name("receiver"))
    else {
        return false;
    };
    if before[..start + receiver.start()].trim_end().ends_with('.') {
        return false;
    }
    java_variable_type_before(code, receiver.as_str(), offset)
        .is_some_and(|(_, kind)| java_linear_collection_type(kind))
}

fn java_future_task_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        == Some("FutureTask")
}

fn java_future_task_declared_before(code: &str, variable: &str, offset: usize) -> bool {
    JAVA_FUTURE_TASK_DECLARATION
        .captures_iter(&code[..offset])
        .any(|capture| &capture[1] == variable)
}

static JAVA_FUTURE_TASK_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[A-Za-z_$][\w$]*\.)*FutureTask(?:\s*<[^;\n=]+>)?\s+([A-Za-z_$][\w$]*)\s*=")
        .unwrap()
});

static JAVA_IGNORED_FUTURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?P<receiver>[A-Za-z_$][\w$]*)\s*\.\s*(?:submit|schedule|scheduleAtFixedRate|scheduleWithFixedDelay)|CompletableFuture\s*\.\s*(?:runAsync|supplyAsync))\s*\(",
    )
    .unwrap()
});

static JAVA_LIST_STREAM_MAP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?P<receiver>[A-Za-z_$][\w$]*)\s*\.\s*(?:stream|parallelStream)\s*\(\s*\)\s*\.\s*map\s*\(\s*(?:[A-Za-z_$][\w$]*|\(\s*[A-Za-z_$][\w$]*\s*\))\s*->\s*$",
    )
    .unwrap()
});

fn java_executor_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        .is_some_and(|base| {
            matches!(
                base,
                "ExecutorService"
                    | "ScheduledExecutorService"
                    | "ListeningExecutorService"
                    | "ListeningScheduledExecutorService"
            )
        })
}
