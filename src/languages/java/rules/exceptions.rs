use super::finding;
use super::syntax::matching_delimiter;
use crate::findings::Finding;
use crate::languages::line_at;
use crate::trivial_wrappers::mask_comments_and_strings;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn catch_findings(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let source = mask_comments_and_strings(raw_source);
        for header in CATCH_EXCEPTION.captures_iter(&source) {
            let matched = header.get(0).unwrap();
            let open = matched.end() - 1;
            let preserves = matching_delimiter(&source, open, '{', '}').is_some_and(|close| {
                preserves_caught_exception(&source[open + 1..close], &header[1])
            });
            if !preserves {
                findings.push(finding(
                    "java-catch-exception",
                    path,
                    line_at(&source, matched.start()),
                    "broad Java exception handler",
                    "medium",
                    Vec::new(),
                ));
            }
        }
        for catch_match in EMPTY_CATCH.find_iter(&source) {
            let original = &raw_source[catch_match.start()..catch_match.end()];
            if original.contains("//")
                || original.contains("/*")
                || IGNORED_CATCH_PARAMETER.is_match(original)
            {
                continue;
            }
            findings.push(finding(
                "java-empty-catch",
                path,
                line_at(&source, catch_match.start()),
                "catch block is empty",
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}

fn preserves_caught_exception(body: &str, parameter: &str) -> bool {
    let Some(rethrow) = DIRECT_RETHROW.find(body) else {
        return false;
    };
    let thrown = rethrow
        .as_str()
        .split_whitespace()
        .nth(1)
        .map(|name| name.trim_end_matches(';'));
    if thrown != Some(parameter) {
        return false;
    }
    let mut prefix = body[..rethrow.start()].trim();
    if prefix.contains(['{', '}', '=']) || prefix.contains("->") {
        return false;
    }
    while !prefix.is_empty() {
        let Some(logging) = LOGGING_CALL.find(prefix) else {
            return false;
        };
        let Some(close) = matching_delimiter(prefix, logging.end() - 1, '(', ')') else {
            return false;
        };
        let Some(rest) = prefix[close + 1..].trim_start().strip_prefix(';') else {
            return false;
        };
        prefix = rest.trim_start();
    }
    true
}

static CATCH_EXCEPTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bcatch\s*\(\s*(?:Exception|Throwable)\b(?:\s*\|\s*[\w.]+)*\s+([A-Za-z_$][\w$]*)\s*\)\s*\{").unwrap()
});

static DIRECT_RETHROW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bthrow\s+[A-Za-z_$][\w$]*\s*;\s*$").unwrap());

static LOGGING_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:log|logger|LOG|LOGGER)\s*\.\s*(?:trace|debug|info|warn|error|fatal|log)\s*\(")
        .unwrap()
});

static EMPTY_CATCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)\bcatch\s*\([^()]*\)\s*\{\s*\}").unwrap());

static IGNORED_CATCH_PARAMETER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\bcatch\s*\([^()]*(?:\b(?:ignored?|unused)|_)\s*\)").unwrap()
});
