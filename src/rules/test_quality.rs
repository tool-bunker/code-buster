mod assertions;
mod cases;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::dependency_graph::mask_python_strings_and_comments;
use crate::findings::{Finding, Severity};
use crate::function_sources::mask_javascript_strings_and_comments;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use crate::trivial_wrappers::{mask_comments_and_strings, matching_delimiter, source_language};

pub(crate) fn analyze(
    context: &SourceAnalysisContext<'_>,
    include_tests: bool,
    tests: &BTreeSet<String>,
) -> Vec<Finding> {
    if !include_tests {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for (path, source) in context.raw_sources() {
        let rust = path.ends_with(".rs") && source.contains("test");
        if !rust && !tests.contains(path) {
            continue;
        }
        let base = context
            .raw_base_sources
            .get(path)
            .filter(|_| context.has_changed_base() && context.changed_paths().contains(path))
            .map(String::as_str);
        let mut file = TestFile {
            path,
            source,
            hits: BTreeMap::new(),
        };
        file.scan(base);
        if fixture_input(path) {
            file.hits.retain(|_, id| {
                !matches!(
                    *id,
                    "test-constant-assertion"
                        | "test-self-comparison"
                        | "test-without-verification"
                )
            });
        }
        findings.extend(file.into_findings());
    }
    findings
}

fn mask_for(language: &str) -> Option<fn(&str) -> String> {
    match language {
        "rust" => Some(crate::rust_rules::source_lexical_mask),
        "go" => Some(crate::languages::go::rules::go_structure),
        "java" => Some(crate::languages::java::rules::java_structure),
        "python" => Some(mask_python_strings_and_comments),
        "typescript" | "javascript" => Some(mask_javascript_strings_and_comments),
        _ => None,
    }
}

struct TestFile<'a> {
    path: &'a str,
    source: &'a str,
    hits: BTreeMap<usize, &'static str>,
}

impl TestFile<'_> {
    fn scan(&mut self, base: Option<&str>) {
        let Some(language) = source_language(self.path) else {
            return;
        };
        if language == "dart" {
            self.dart();
        } else {
            let Some(mask) = mask_for(language) else {
                return;
            };
            let code = mask(self.source);
            match language {
                "python" => self.python(&code),
                "javascript" | "typescript" => self.javascript(&code),
                "java" => self.java(&code),
                "go" => self.go(&code),
                _ => {}
            }
            let old = base.map(mask);
            self.cases(language, &code, base.zip(old.as_deref()));
        }
    }

    // Advance once through each file. Repeated evidence on one line is one decision per rule.
    fn into_findings(self) -> Vec<Finding> {
        let mut findings = Vec::new();
        let mut seen = BTreeSet::new();
        let (mut offset, mut line) = (0, 1);
        for (start, id) in self.hits {
            line += self.source.as_bytes()[offset..start]
                .iter()
                .filter(|&&b| b == b'\n')
                .count();
            offset = start;
            if !seen.insert((line, id)) {
                continue;
            }
            let metadata =
                rule_catalog::metadata(id).expect("test quality rule metadata must exist");
            findings.push(Finding {
                code: id.to_owned(),
                severity: Severity::parse(metadata.default_severity)
                    .expect("test quality severity"),
                path: self.path.to_owned(),
                line,
                end_line: 0,
                message: metadata.title.to_owned(),
                confidence: "high".to_owned(),
                why: metadata.why.to_owned(),
                suggestion: metadata.suggestion.to_owned(),
                related_files: Vec::new(),
                snippet: String::new(),
                code_flow: Vec::new(),
            });
        }
        findings
    }

    fn python(&mut self, code: &str) {
        static TRUE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(assert[ \t]+True)[ \t]*\r?$").unwrap());
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(self\.assertEqual)\s*\(\s*(\w+)\s*,\s*(\w+)\s*,?\s*\)").unwrap()
        });
        self.python_assertions(code);
        for hit in TRUE.find_iter(code) {
            self.hits.insert(hit.start(), "test-constant-assertion");
        }
        self.equalities(code, &EQUAL);
    }

    fn dart(&mut self) {
        static BOOLEAN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(expect)\s*\(\s*(true|false)\s*,\s*(isTrue|isFalse)\s*,?\s*\)").unwrap()
        });
        static EQUAL: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\b(expect)\s*\(\s*(\w+)\s*,\s*(\w+)\s*,?\s*\)").unwrap());
        let code = mask_comments_and_strings(self.source);
        for hit in BOOLEAN.captures_iter(&code) {
            let Some(anchor) = hit.get(1) else { continue };
            let start = anchor.start();
            if direct(&code, start)
                && matches!(
                    (&hit[2], &hit[3]),
                    ("true", "isTrue") | ("false", "isFalse")
                )
            {
                self.hits.insert(start, "test-constant-assertion");
            }
        }
        self.equalities(&code, &EQUAL);
        self.swallowed(&code, false);
    }

    fn javascript(&mut self, code: &str) {
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(expect)\s*\(\s*(\w+)\s*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*(\w+)\s*\)").unwrap()
        });
        self.node_assertions(code);
        self.equalities(code, &EQUAL);
        self.swallowed(code, true);
        self.mock_echo(code);
    }

    fn equalities(&mut self, code: &str, pattern: &Regex) {
        self.equalities_at(code, pattern, 0)
    }

    fn equalities_at(&mut self, code: &str, pattern: &Regex, offset: usize) {
        for hit in pattern.captures_iter(code) {
            let Some(anchor) = hit.get(1) else { continue };
            let start = anchor.start();
            if hit[2] != hit[3] || !direct(code, start) {
                continue;
            }
            let start = start + offset;
            let value = &hit[2];
            let literal = if self.path.ends_with(".py") {
                matches!(value, "True" | "False" | "None")
            } else {
                matches!(value, "true" | "false" | "null")
            };
            if literal || value.bytes().all(|b| b.is_ascii_digit()) {
                self.hits.insert(start, "test-constant-assertion");
            } else if value.starts_with(|c: char| c == '_' || c.is_alphabetic()) {
                self.hits.insert(start, "test-self-comparison");
            }
        }
    }

    fn swallowed(&mut self, code: &str, javascript: bool) {
        static TRY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\btry\s*(\{)\s*(expect)\s*\(").unwrap());
        static EMPTY: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*catch\s*(?:\(\s*\w+\s*\)\s*)?\{\s*\}").unwrap());
        for hit in TRY.captures_iter(code) {
            let Some(brace) = hit.get(1) else { continue };
            let Some(call) = hit.get(2) else { continue };
            let Some(end) = matching_delimiter(code, brace.start(), b'{', b'}') else {
                continue;
            };
            if !EMPTY.is_match(&code[end + 1..]) {
                continue;
            }
            if javascript {
                let Some(args) = hit.get(0) else { continue };
                let Some(close) = matching_delimiter(code, args.end() - 1, b'(', b')') else {
                    continue;
                };
                if close >= end || !code[close + 1..end].trim_start().starts_with(".to") {
                    continue;
                }
            }
            self.hits.insert(call.start(), "test-swallowed-failure");
        }
    }

    fn mock_echo(&mut self, code: &str) {
        static ECHO: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"\bconst\s+(\w+)\s*=\s*(?:vi|jest)\.fn\(\)\.mockReturnValue\(\s*(true|false|\d+)\s*\)(?:\s*;|[ \t]*\r?\n)\s*",
                r"(expect)\s*\(\s*(\w+)\(\)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*(true|false|\d+)\s*\)"
            )).unwrap()
        });
        for hit in ECHO.captures_iter(code) {
            if hit[1] == hit[4] && hit[2] == hit[5] {
                if let Some(call) = hit.get(3) {
                    self.hits.insert(call.start(), "test-mocks-subject");
                }
            }
        }
    }
}

fn direct(code: &str, start: usize) -> bool {
    !code[..start].trim_end().ends_with(['.', '$'])
}

// A runner can execute fixture suites to test reporting, collection or failure handling.
fn fixture_input(path: &str) -> bool {
    let mut parts = path.split('/');
    parts.any(|part| matches!(part, "test" | "tests" | "__tests__" | "testing"))
        && (parts.any(|part| matches!(part, "fixtures" | "__fixtures__"))
            || path.ends_with(".test-d.ts")
            || path.ends_with(".spec-d.ts"))
}
