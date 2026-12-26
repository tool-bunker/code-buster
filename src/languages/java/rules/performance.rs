use super::finding;
use super::syntax::{
    java_linear_collection_type, java_source_without_comments, java_variable_type_before,
    mask_quoted_text, matching_delimiter,
};
use crate::findings::Finding;
use crate::languages::line_at;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn loop_performance_findings(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, raw_source) in sources {
        let comments_masked = java_source_without_comments(raw_source);
        let code = mask_quoted_text(&comments_masked);
        let mut reported = BTreeSet::new();
        for loop_match in LOOP.find_iter(&code) {
            let Some(relative_open) = code[loop_match.start()..].find('{') else {
                continue;
            };
            let open = loop_match.start() + relative_open;
            let Some(close) = matching_delimiter(&code, open, '{', '}') else {
                continue;
            };
            let body = &code[open + 1..close];
            let mut scan = JavaLoop {
                path,
                code: &code,
                open,
                reported: &mut reported,
                findings: &mut findings,
            };
            scan.concatenations(body);
            scan.patterns(&comments_masked[open + 1..close]);
            scan.membership(body);
            scan.indexed_access(body);
        }
    }
    findings
}

struct JavaLoop<'a> {
    path: &'a str,
    code: &'a str,
    open: usize,
    reported: &'a mut BTreeSet<(&'static str, usize)>,
    findings: &'a mut Vec<Finding>,
}

impl JavaLoop<'_> {
    fn report(&mut self, rule: &'static str, offset: usize, message: &str) {
        if self.reported.insert((rule, offset)) {
            self.findings.push(finding(
                rule,
                self.path,
                line_at(self.code, offset),
                message,
                "high",
                Vec::new(),
            ));
        }
    }

    fn concatenations(&mut self, body: &str) {
        let open = self.open;
        for concatenation in JAVA_STRING_CONCAT.captures_iter(body) {
            let whole = concatenation.get(0).unwrap();
            let variable = &concatenation[1];
            let offset = open + 1 + whole.start();
            if !java_variable_type_before(self.code, variable, offset)
                .is_some_and(|(declaration, kind)| declaration < open && java_string_type(kind))
                || concatenation.get(2).is_some_and(|rhs| {
                    rhs.as_str() != variable
                        && concatenation
                            .get(3)
                            .is_none_or(|suffix| suffix.as_str() != variable)
                })
            {
                continue;
            }
            self.report(
                "java-string-concat-in-loop",
                offset,
                &format!("String `{variable}` is concatenated inside a loop"),
            );
        }
    }

    fn patterns(&mut self, body: &str) {
        let open = self.open;
        for compiled in JAVA_CONSTANT_PATTERN.captures_iter(body) {
            let whole = compiled.get(0).unwrap();
            let offset = open + 1 + whole.start();
            self.report(
                "java-pattern-compile-in-loop",
                offset,
                "constant regular expression is compiled inside a loop",
            );
        }
    }

    fn membership(&mut self, body: &str) {
        let open = self.open;
        for membership in JAVA_LINEAR_MEMBERSHIP.captures_iter(body) {
            let whole = membership.get(0).unwrap();
            let variable = &membership[1];
            let offset = open + 1 + whole.start();
            if !java_variable_type_before(self.code, variable, offset).is_some_and(
                |(declaration, kind)| declaration < open && java_linear_collection_type(kind),
            ) {
                continue;
            }
            self.report(
                "java-linear-membership-in-loop",
                offset,
                &format!("List `{variable}` performs linear membership inside a loop"),
            );
        }
    }

    fn indexed_access(&mut self, body: &str) {
        let open = self.open;
        for access in JAVA_INDEXED_ACCESS.captures_iter(body) {
            let whole = access.get(0).unwrap();
            let variable = &access[1];
            let offset = open + 1 + whole.start();
            if !java_variable_type_before(self.code, variable, offset).is_some_and(
                |(declaration, kind)| declaration < open && java_linked_list_type(kind),
            ) {
                continue;
            }
            self.report(
                "java-linked-list-indexed-loop",
                offset,
                &format!("LinkedList `{variable}` is accessed by index inside a loop"),
            );
        }
    }
}

fn java_string_type(variable_type: &str) -> bool {
    variable_type == "String" || variable_type.ends_with(".String")
}

fn java_linked_list_type(variable_type: &str) -> bool {
    variable_type
        .split('<')
        .next()
        .and_then(|base| base.trim().rsplit('.').next())
        == Some("LinkedList")
}

static JAVA_LINEAR_MEMBERSHIP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*contains\s*\(").unwrap());

static JAVA_CONSTANT_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\bPattern\s*\.\s*compile\s*\(\s*\"(?:\\.|[^\"\\])*\""#).unwrap()
});

static JAVA_STRING_CONCAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*(?:\+=|=\s*([A-Za-z_]\w*)\s*\+(?:\s*([A-Za-z_]\w*)\s*;)?)")
        .unwrap()
});

static LOOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:(?:for|while)\s*\([^{}]*\)|do)\s*\{").unwrap());

static JAVA_INDEXED_ACCESS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\.\s*get\s*\(").unwrap());
