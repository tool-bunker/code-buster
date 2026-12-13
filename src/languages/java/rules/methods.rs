use super::finding;
use super::syntax::{java_source_without_comments, mask_quoted_text, matching_delimiter};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Debug)]
struct JavaFunction<'a> {
    path: &'a str,
    name: String,
    line: usize,
    source: String,
}

fn java_functions<'a>(sources: &'a BTreeMap<&str, &str>) -> Vec<JavaFunction<'a>> {
    let mut functions = Vec::new();
    for (path, raw_source) in sources {
        let commentless = java_source_without_comments(raw_source);
        let source = mask_quoted_text(&commentless);
        let lines = source.split('\n').collect::<Vec<_>>();
        let mut index = 0;
        while index < lines.len() {
            let declaration_line = LEADING_CLOSERS.replace(lines[index].trim_start(), "");
            let Some(method) = JAVA_METHOD.captures(&declaration_line) else {
                index += 1;
                continue;
            };
            if JAVA_CONTROL.is_match(&declaration_line) {
                index += 1;
                continue;
            }
            let mut depth = 0isize;
            let mut started = false;
            let mut end = index;
            while end < lines.len() {
                depth += lines[end].matches('{').count() as isize;
                depth -= lines[end].matches('}').count() as isize;
                started |= lines[end].contains('{');
                if started && depth <= 0 {
                    break;
                }
                end += 1;
            }
            let exclusive_end = (end + 1).min(lines.len());
            functions.push(JavaFunction {
                path,
                name: method[1].to_owned(),
                line: index + 1,
                source: lines[index..exclusive_end].join("\n"),
            });
            index = exclusive_end;
        }
    }
    functions
}

pub(super) fn method_findings(sources: &BTreeMap<&str, &str>) -> (Vec<Finding>, Vec<Finding>) {
    let functions = java_functions(sources);
    (
        resources_not_closed(&functions),
        too_many_parameters(sources, &functions),
    )
}

fn resources_not_closed(functions: &[JavaFunction<'_>]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        for allocation in CLOSEABLE_ALLOCATION.captures_iter(&function.source) {
            let (Some(allocation_match), Some(variable)) = (allocation.get(0), allocation.get(1))
            else {
                continue;
            };
            let variable = variable.as_str();
            let escaped = regex::escape(variable);
            let Ok(close) = Regex::new(&format!(r"\b{escaped}\.close\s*\(")) else {
                continue;
            };
            let Ok(returned) = Regex::new(&format!(r"\breturn\s+{escaped}\s*;")) else {
                continue;
            };
            let Ok(escaped_to_callee) = Regex::new(&format!(r"(?:\(|,)\s*{escaped}\s*(?:,|\))"))
            else {
                continue;
            };
            if close.is_match(&function.source)
                || TRY_WITH_RESOURCES.is_match(&function.source)
                || returned.is_match(&function.source)
                || escaped_to_callee.is_match(&function.source[allocation_match.end()..])
            {
                continue;
            }
            findings.push(finding(
                "java-resource-not-closed",
                function.path,
                function.line
                    + function.source[..allocation_match.start()]
                        .matches('\n')
                        .count(),
                &format!("locally-created resource `{variable}` is not closed"),
                "high",
                Vec::new(),
            ));
        }
    }
    findings
}

fn too_many_parameters(
    sources: &BTreeMap<&str, &str>,
    functions: &[JavaFunction<'_>],
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for function in functions {
        let Some(open) = function.source.find('(') else {
            continue;
        };
        if has_externally_defined_signature(sources[function.path], function.line)
            || is_forwarding_constructor(&function.source)
        {
            continue;
        }
        let Some(close) = matching_delimiter(&function.source, open, '(', ')') else {
            continue;
        };
        let count = parameter_count(&function.source[open + 1..close]);
        if count <= 7 {
            continue;
        }
        findings.push(finding(
            "java-too-many-parameters",
            function.path,
            function.line,
            &format!("`{}` has {count} parameters", function.name),
            "high",
            Vec::new(),
        ));
    }
    findings
}

fn has_externally_defined_signature(source: &str, declaration_line: usize) -> bool {
    let lines = source.split('\n').collect::<Vec<_>>();
    if declaration_line < 2 {
        return false;
    }
    let first = declaration_line.saturating_sub(12);
    for index in (first..declaration_line - 1).rev() {
        let line = lines[index].trim();
        if line.is_empty() {
            continue;
        }
        if let Some(annotation) = ANNOTATION.captures(line) {
            if EXTERNAL_SIGNATURE_ANNOTATIONS.contains(&&annotation[1]) {
                return true;
            }
            continue;
        }
        if line.contains(';') || line.contains('{') || line.contains('}') {
            break;
        }
    }
    false
}

fn is_forwarding_constructor(source: &str) -> bool {
    FORWARDING_CONSTRUCTOR.is_match(source)
}

fn parameter_count(parameters: &str) -> usize {
    let mut counter = ParameterCounter::default();
    for character in parameters.chars() {
        counter.consume(character);
    }
    counter.finish()
}

#[derive(Default)]
struct ParameterCounter {
    scan: ParameterScanState,
    separators: usize,
    has_content: bool,
}

impl ParameterCounter {
    fn consume(&mut self, character: char) {
        self.has_content |= !character.is_whitespace();
        if self.scan.consume(character) {
            self.separators += 1;
        }
    }

    fn finish(self) -> usize {
        if self.has_content {
            self.separators + 1
        } else {
            0
        }
    }
}

#[derive(Default)]
struct ParameterScanState {
    generic_depth: usize,
    annotation_depth: usize,
    delimiter_depth: usize,
}

impl ParameterScanState {
    fn consume(&mut self, character: char) -> bool {
        match character {
            '<' => self.generic_depth += 1,
            '>' => self.generic_depth = self.generic_depth.saturating_sub(1),
            '(' => self.annotation_depth += 1,
            ')' => self.annotation_depth = self.annotation_depth.saturating_sub(1),
            '[' => self.delimiter_depth += 1,
            ']' => self.delimiter_depth = self.delimiter_depth.saturating_sub(1),
            ',' => return self.at_parameter_boundary(),
            _ => {}
        }
        false
    }

    fn at_parameter_boundary(&self) -> bool {
        self.generic_depth == 0 && self.annotation_depth == 0 && self.delimiter_depth == 0
    }
}

const EXTERNAL_SIGNATURE_ANNOTATIONS: &[&str] = &[
    "Inject",
    "ModifyArg",
    "ModifyArgs",
    "ModifyConstant",
    "ModifyExpressionValue",
    "ModifyVariable",
    "Override",
    "Redirect",
    "WrapOperation",
    "WrapWithCondition",
];

static LEADING_CLOSERS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:}\s*)+(?:else\s+)?").unwrap());

static JAVA_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|\s)([A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?:throws[^{}]+)?\{").unwrap()
});

static JAVA_CONTROL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:if|for|while|switch|catch|try|synchronized)\b").unwrap());

static CLOSEABLE_ALLOCATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:FileInputStream|FileOutputStream|FileReader|FileWriter|Connection|Statement|ResultSet)\s+([A-Za-z_]\w*)\s*=\s*new\s+").unwrap()
});

static TRY_WITH_RESOURCES: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\btry\s*\(").unwrap());

static ANNOTATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^@(?:[A-Za-z_]\w*\.)*([A-Za-z_]\w*)\b").unwrap());

static FORWARDING_CONSTRUCTOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)\{\s*super\s*\([^;]*\);\s*}\s*$").unwrap());
