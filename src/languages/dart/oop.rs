use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
#[cfg(test)]
use crate::languages::dart::comments::mask_comments_preserving_strings;
use crate::languages::line_at;
use crate::rule_catalog;

use super::{
    attached_documentation_line, index::DartSourceIndex, quote_aware_split_top_level_with_angles,
    top_level_arrow,
};

mod abstractions;
mod boundaries;
mod lexical;
mod member_access;
mod observers;
mod signatures;
mod smells;

use abstractions::{middle_men, single_use_abstractions};
use lexical::{
    direct_body, mask_non_newline_bytes, mask_strings, matching_delimiter, next_non_whitespace,
};
use signatures::{looks_like_callable, parse_fields, parse_method};

#[derive(Clone)]
struct Parameter {
    type_name: String,
    name: String,
}

#[derive(Clone)]
struct Method {
    name: String,
    line: usize,
    return_type: Option<String>,
    parameters: Option<Vec<Parameter>>,
    body: String,
    is_empty: bool,
    is_static: bool,
    is_override: bool,
    is_constructor: bool,
}

#[derive(Clone)]
struct Field {
    type_name: String,
    name: String,
    is_static: bool,
    is_final: bool,
    is_const: bool,
}

#[derive(Clone)]
struct Class {
    path: String,
    line: usize,
    name: String,
    parent: Option<String>,
    interfaces: Vec<String>,
    has_mixin: bool,
    fields: Vec<Field>,
    methods: Vec<Method>,
}

struct Project {
    sources: BTreeMap<String, String>,
    classes: Vec<Class>,
    functions: Vec<(String, Method)>,
}

#[cfg(test)]
pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let originals = sources
        .iter()
        .filter(|(path, _)| path.ends_with(".dart"))
        .map(|(path, source)| (path.clone(), source.clone()))
        .collect::<BTreeMap<_, _>>();
    let dart_sources = originals
        .iter()
        .map(|(path, source)| (path.clone(), mask_comments_preserving_strings(source)))
        .collect::<BTreeMap<_, _>>();
    analyze_project(originals, dart_sources)
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let originals = index
        .paths()
        .map(|path| (path.to_owned(), index.source(path).to_owned()))
        .collect::<BTreeMap<_, _>>();
    let dart_sources = index
        .paths()
        .map(|path| (path.to_owned(), index.comments_masked(path).to_owned()))
        .collect::<BTreeMap<_, _>>();
    analyze_project(originals, dart_sources)
}

fn analyze_project(
    originals: BTreeMap<String, String>,
    dart_sources: BTreeMap<String, String>,
) -> Vec<Finding> {
    if dart_sources.is_empty() {
        return Vec::new();
    }
    let mut project = parse_project(dart_sources);
    for class in &mut project.classes {
        if let Some(source) = originals.get(&class.path) {
            class.line = attached_documentation_line(source, class.line);
            for method in &mut class.methods {
                method.line = attached_documentation_line(source, method.line);
            }
        }
    }
    for (path, method) in &mut project.functions {
        if let Some(source) = originals.get(path) {
            method.line = attached_documentation_line(source, method.line);
        }
    }
    let mut findings = Vec::new();
    findings.extend(smells::data_clumps(&project));
    findings.extend(smells::strategy_dispatch(&project));
    findings.extend(smells::interface_pressure(&project));
    findings.extend(smells::state_behavior(&project));
    findings.extend(single_use_abstractions(&project));
    findings.extend(smells::refused_bequests(&project));
    findings.extend(middle_men(&project));
    findings.extend(observers::observer_notifications(&project));
    findings.extend(member_access::message_chains(&project));
    findings.extend(member_access::feature_envy(&project));
    findings.extend(boundaries::service_locators(&project));
    findings.extend(boundaries::boundary_bypasses(&project));
    findings.extend(smells::repeated_adapter_mappings(&project));
    findings.extend(smells::template_workflows(&project));
    findings
}

fn parse_project(sources: BTreeMap<String, String>) -> Project {
    let mut collector = ProjectCollector::default();
    for (path, source) in &sources {
        collector.collect_source(path, source);
    }
    Project {
        sources,
        classes: collector.classes,
        functions: collector.functions,
    }
}

#[derive(Default)]
struct ProjectCollector {
    classes: Vec<Class>,
    functions: Vec<(String, Method)>,
}

impl ProjectCollector {
    fn collect_source(&mut self, path: &str, source: &str) {
        SourceCollector::new(path, source, &mut self.classes, &mut self.functions).collect();
    }
}

struct SourceCollector<'source, 'output> {
    path: &'source str,
    source: &'source str,
    structure: String,
    class_ranges: Vec<(usize, usize)>,
    classes: &'output mut Vec<Class>,
    functions: &'output mut Vec<(String, Method)>,
}

impl<'source, 'output> SourceCollector<'source, 'output> {
    fn new(
        path: &'source str,
        source: &'source str,
        classes: &'output mut Vec<Class>,
        functions: &'output mut Vec<(String, Method)>,
    ) -> Self {
        Self {
            path,
            source,
            structure: mask_strings(source),
            class_ranges: Vec::new(),
            classes,
            functions,
        }
    }

    fn collect(mut self) {
        self.collect_standard_classes();
        self.collect_broad_classes();
        self.collect_mixin_functions();
        self.collect_top_level_functions();
    }

    fn collect_standard_classes(&mut self) {
        for declaration in CLASS_DECLARATION.captures_iter(&self.structure) {
            let Some((class, range)) =
                standard_class(self.path, self.source, &self.structure, &declaration)
            else {
                continue;
            };
            self.classes.push(class);
            self.class_ranges.push(range);
        }
    }

    fn collect_broad_classes(&mut self) {
        for declaration in BROAD_CLASS_DECLARATION.captures_iter(&self.structure) {
            let Some(whole) = declaration.get(0) else {
                continue;
            };
            if self.range_contains(whole.start()) {
                continue;
            }
            let Some((class, range)) =
                broad_class(self.path, self.source, &self.structure, &declaration)
            else {
                continue;
            };
            self.classes.push(class);
            self.class_ranges.push(range);
        }
    }

    fn collect_mixin_functions(&mut self) {
        for declaration in MIXIN_DECLARATION.captures_iter(&self.structure) {
            let Some(whole) = declaration.get(0) else {
                continue;
            };
            let Some(name) = declaration.get(1).map(|capture| capture.as_str()) else {
                continue;
            };
            if name == "class" || self.range_contains(whole.start()) {
                continue;
            }
            let open = whole.end() - 1;
            let Some(close) = matching_delimiter(&self.structure, open, b'{', b'}') else {
                continue;
            };
            let (_, methods) =
                parse_scope(self.source, &self.structure, open + 1, close, Some(name));
            self.functions.extend(
                methods
                    .into_iter()
                    .map(|method| (self.path.to_owned(), method)),
            );
            self.class_ranges.push((whole.start(), close + 1));
        }
    }

    fn collect_top_level_functions(self) {
        let mut top_level = self.source.as_bytes().to_vec();
        let mut top_level_structure = self.structure.into_bytes();
        for (start, end) in self.class_ranges {
            for bytes in [&mut top_level, &mut top_level_structure] {
                mask_non_newline_bytes(&mut bytes[start..end]);
            }
        }
        let top_level = String::from_utf8(top_level).expect("masked Dart source remains UTF-8");
        let top_level_structure =
            String::from_utf8(top_level_structure).expect("structural Dart source remains UTF-8");
        let (_, methods) = parse_scope(&top_level, &top_level_structure, 0, top_level.len(), None);
        self.functions.extend(
            methods
                .into_iter()
                .map(|method| (self.path.to_owned(), method)),
        );
    }

    fn range_contains(&self, index: usize) -> bool {
        self.class_ranges
            .iter()
            .any(|(start, end)| *start <= index && index < *end)
    }
}

fn standard_class(
    path: &str,
    source: &str,
    structure: &str,
    declaration: &regex::Captures<'_>,
) -> Option<(Class, (usize, usize))> {
    let whole = declaration.get(0)?;
    let open = whole.end() - 1;
    let close = matching_delimiter(structure, open, b'{', b'}')?;
    let name = declaration.get(1)?.as_str().to_owned();
    let (fields, methods) = parse_scope(source, structure, open + 1, close, Some(&name));
    let class = Class {
        path: path.to_owned(),
        line: line_at(source, whole.start()),
        name,
        parent: declaration
            .get(2)
            .map(|capture| base_type(capture.as_str())),
        interfaces: declaration
            .get(4)
            .map(|capture| parse_interfaces(capture.as_str()))
            .unwrap_or_default(),
        has_mixin: declaration.get(3).is_some(),
        fields,
        methods,
    };
    Some((class, (whole.start(), close + 1)))
}

fn broad_class(
    path: &str,
    source: &str,
    structure: &str,
    declaration: &regex::Captures<'_>,
) -> Option<(Class, (usize, usize))> {
    let whole = declaration.get(0)?;
    let open = whole.end() - 1;
    let close = matching_delimiter(structure, open, b'{', b'}')?;
    let name = declaration.get(1)?.as_str().to_owned();
    let header = &source[whole.start()..open];
    let (fields, methods) = parse_scope(source, structure, open + 1, close, Some(&name));
    let class = Class {
        path: path.to_owned(),
        line: line_at(source, whole.start()),
        name,
        parent: EXTENDS_CLAUSE
            .captures(header)
            .and_then(|capture| capture.get(1))
            .map(|capture| base_type(capture.as_str())),
        interfaces: IMPLEMENTS_CLAUSE
            .captures(header)
            .and_then(|capture| capture.get(1))
            .map(|capture| parse_interfaces(capture.as_str()))
            .unwrap_or_default(),
        has_mixin: header.contains(" with "),
        fields,
        methods,
    };
    Some((class, (whole.start(), close + 1)))
}

fn parse_interfaces(source: &str) -> Vec<String> {
    quote_aware_split_top_level_with_angles(source, b',')
        .into_iter()
        .map(base_type)
        .filter(|value| !value.is_empty())
        .collect()
}

fn parse_scope(
    source: &str,
    structure: &str,
    start: usize,
    end: usize,
    class_name: Option<&str>,
) -> (Vec<Field>, Vec<Method>) {
    ScopeParser::new(source, structure, start, end, class_name).parse()
}

struct ScopeParser<'a> {
    source: &'a str,
    structure: &'a str,
    bytes: &'a [u8],
    end: usize,
    class_name: Option<&'a str>,
    fields: Vec<Field>,
    methods: Vec<Method>,
    member_start: usize,
    index: usize,
    depth: super::DelimiterDepth,
    quote: Option<(u8, usize)>,
}

impl<'a> ScopeParser<'a> {
    fn new(
        source: &'a str,
        structure: &'a str,
        start: usize,
        end: usize,
        class_name: Option<&'a str>,
    ) -> Self {
        Self {
            source,
            structure,
            bytes: structure.as_bytes(),
            end,
            class_name,
            fields: Vec::new(),
            methods: Vec::new(),
            member_start: start,
            index: start,
            depth: super::DelimiterDepth::default(),
            quote: None,
        }
    }

    fn parse(mut self) -> (Vec<Field>, Vec<Method>) {
        while self.index < self.end {
            if self.consume_quoted_byte() || self.start_quote() {
                continue;
            }
            self.consume_code_byte();
        }
        (self.fields, self.methods)
    }

    fn consume_quoted_byte(&mut self) -> bool {
        let Some((delimiter, width)) = self.quote else {
            return false;
        };
        let byte = self.bytes[self.index];
        if width == 1 && byte == b'\\' && self.index + 1 < self.end {
            self.index += 2;
            return true;
        }
        if self.quote_closes(delimiter, width) {
            self.index += width;
            self.quote = None;
            return true;
        }
        self.index += 1;
        true
    }

    fn quote_closes(&self, delimiter: u8, width: usize) -> bool {
        self.bytes[self.index] == delimiter
            && (width == 1
                || self
                    .bytes
                    .get(self.index..self.index + width)
                    .is_some_and(|slice| slice.iter().all(|candidate| *candidate == delimiter)))
    }

    fn start_quote(&mut self) -> bool {
        let byte = self.bytes[self.index];
        if !matches!(byte, b'\'' | b'"') {
            return false;
        }
        let width = if self.bytes.get(self.index + 1) == Some(&byte)
            && self.bytes.get(self.index + 2) == Some(&byte)
        {
            3
        } else {
            1
        };
        self.quote = Some((byte, width));
        self.index += width;
        true
    }

    fn consume_code_byte(&mut self) {
        let byte = self.bytes[self.index];
        if self.at_top_level() {
            if byte == b'{' && self.consume_callable_block() {
                return;
            }
            if byte == b';' {
                self.finish_semicolon_member();
            }
        }
        self.depth.consume(byte);
        self.index += 1;
    }

    fn at_top_level(&self) -> bool {
        self.depth.is_top_level()
    }

    fn consume_callable_block(&mut self) -> bool {
        let prefix = &self.source[self.member_start..self.index];
        if !looks_like_callable(prefix) {
            return false;
        }
        let close =
            matching_delimiter(self.structure, self.index, b'{', b'}').unwrap_or(self.end - 1);
        if let Some(method) = parse_method(
            self.source,
            self.class_name,
            self.member_start,
            self.index,
            close + 1,
            false,
        ) {
            self.methods.push(method);
        }
        self.index = close + 1;
        self.member_start = self.index;
        true
    }

    fn finish_semicolon_member(&mut self) {
        let segment = &self.source[self.member_start..=self.index];
        if let Some(arrow) = top_level_arrow(segment) {
            self.push_arrow_method(segment, arrow);
        } else if looks_like_callable(&segment[..segment.len() - 1]) {
            if let Some(method) = parse_method(
                self.source,
                self.class_name,
                self.member_start,
                self.index,
                self.index + 1,
                true,
            ) {
                self.methods.push(method);
            }
        } else if self.class_name.is_some() {
            self.fields.extend(parse_fields(segment));
        }
        self.member_start = self.index + 1;
    }

    fn push_arrow_method(&mut self, segment: &str, arrow: usize) {
        if !looks_like_callable(&segment[..arrow]) {
            return;
        }
        if let Some(method) = parse_method(
            self.source,
            self.class_name,
            self.member_start,
            self.member_start + arrow,
            self.index + 1,
            false,
        ) {
            self.methods.push(method);
        }
    }
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
    related_files: Vec<String>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Dart OOP metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files,
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

fn base_type(source: &str) -> String {
    let source = source.trim().trim_end_matches('?');
    source
        .find('<')
        .map_or(source, |index| &source[..index])
        .trim()
        .to_owned()
}

static CLASS_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)\b(?:(?:abstract|base|final|interface|sealed|mixin)\s+)*class\s+([A-Za-z_$][\w$]*)(?:\s*<[^>{}]+>)?\s*(?:extends\s+([A-Za-z_$][\w$]*(?:<[^>{}]+>)?))?\s*(?:(with\s+[^\n{]+))?\s*(?:implements\s+([^\n{]+))?\s*\{").unwrap()
});
static BROAD_CLASS_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)\bclass\s+([A-Za-z_$][\w$]*)[^{};]*\{").unwrap());
static EXTENDS_CLAUSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bextends\s+([A-Za-z_$][\w$]*(?:<[^{}]+>)?)").unwrap());
static IMPLEMENTS_CLAUSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bimplements\s+([^{}]+)$").unwrap());
static MIXIN_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)\bmixin\s+([A-Za-z_$][\w$]*)[^{}]*\{").unwrap());
static WHITESPACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s+").unwrap());
static DIRECT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:this\.)?([A-Za-z_$][\w$]*)\.([A-Za-z_$][\w$]*)\s*\((.*)\)$").unwrap()
});
static COMPLEX_BEHAVIOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:await|for|if|switch|try|while)\b").unwrap());
static TYPE_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Z][A-Za-z_$\d]*)\s*(?:<[^;(){}]+>)?\s*\(").unwrap());
fn excluded_analysis_class(class: &Class) -> bool {
    class
        .parent
        .as_deref()
        .is_some_and(|parent| parent.ends_with("AstVisitor"))
        || class.name.ends_with("Analysis")
        || class.name.ends_with("RulePack")
}

include!("oop/tests.rs");
