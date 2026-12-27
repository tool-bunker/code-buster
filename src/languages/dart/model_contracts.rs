mod json_casts;

use json_casts::json_cast_findings;
use std::collections::{BTreeSet, HashMap};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::line_at;
use crate::rule_catalog;
#[cfg(test)]
use crate::source_analysis_context::SourceAnalysisContext;

use super::{
    attached_declaration_line, index::DartSourceIndex, matching_open_backward,
    quote_aware_matching_delimiter, quote_aware_split_top_level, top_level_arrow,
};

#[cfg(test)]
pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    analyze_index(&DartSourceIndex::new(context))
}

pub fn analyze_index(index: &DartSourceIndex<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in index.paths() {
        let original = index.source(path);
        let source = index.comments_masked(path);
        let classes = classes(source);
        findings.extend(json_cast_findings(path, source, &classes));
        let enum_names = enum_names(source);
        for class in &classes {
            findings.extend(class_findings(path, source, original, class, &enum_names));
        }
    }
    findings
}

#[derive(Debug)]
struct Class {
    start: usize,
    fields: Vec<Field>,
    methods: Vec<Method>,
}

#[derive(Debug)]
struct Field {
    type_name: String,
    name: String,
    is_static: bool,
    is_late_final: bool,
    has_initializer: bool,
}

#[derive(Debug)]
struct Method {
    name: String,
    start: usize,
    body_start: usize,
    end: usize,
    header: String,
    parameters: String,
    is_constructor: bool,
}

fn classes(source: &str) -> Vec<Class> {
    CLASS_START
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            let open = whole.end() - 1;
            let close = quote_aware_matching_delimiter(source, open, b'{', b'}')?;
            let name = captures.get(1)?.as_str().to_owned();
            let (fields, methods) = class_members(source, &name, open + 1, close);
            Some(Class {
                start: whole.start(),
                fields,
                methods,
            })
        })
        .collect()
}

fn class_members(
    source: &str,
    class_name: &str,
    start: usize,
    end: usize,
) -> (Vec<Field>, Vec<Method>) {
    let mut fields = Vec::new();
    let mut methods = Vec::new();
    let mut scanner = ClassMemberScanner::new(source, start, end);
    while let Some(candidate) = scanner.next_candidate() {
        match parse_class_member(source, class_name, candidate) {
            ParsedClassMember::Fields(parsed) => fields.extend(parsed),
            ParsedClassMember::Method(method) => methods.push(method),
            ParsedClassMember::None => {}
        }
    }
    (fields, methods)
}

#[derive(Clone, Copy)]
enum ClassMemberCandidate {
    Block {
        start: usize,
        open: usize,
        end: usize,
    },
    Statement {
        start: usize,
        end: usize,
    },
}

enum ParsedClassMember {
    Fields(Vec<Field>),
    Method(Method),
    None,
}

struct ClassMemberScanner<'a> {
    source: &'a str,
    end: usize,
    member_start: usize,
    index: usize,
    paren_depth: usize,
    bracket_depth: usize,
    curly_depth: usize,
    quote: Option<u8>,
}

impl<'a> ClassMemberScanner<'a> {
    fn new(source: &'a str, start: usize, end: usize) -> Self {
        Self {
            source,
            end,
            member_start: start,
            index: start,
            paren_depth: 0,
            bracket_depth: 0,
            curly_depth: 0,
            quote: None,
        }
    }

    fn next_candidate(&mut self) -> Option<ClassMemberCandidate> {
        while self.index < self.end {
            if let Some(candidate) = self.advance_lexical_transition() {
                return Some(candidate);
            }
        }
        None
    }

    fn advance_lexical_transition(&mut self) -> Option<ClassMemberCandidate> {
        let byte = self.source.as_bytes()[self.index];
        if self.advance_quoted(byte) {
            return None;
        }
        let candidate = match byte {
            b'\'' | b'"' => {
                self.quote = Some(byte);
                None
            }
            b'{' if self.at_top_level() => self.method_block_candidate(),
            b';' if self.at_top_level() => Some(self.statement_candidate()),
            _ => {
                self.update_depth(byte);
                None
            }
        };
        if candidate.is_none() {
            self.index += 1;
        }
        candidate
    }

    fn statement_candidate(&mut self) -> ClassMemberCandidate {
        let candidate = ClassMemberCandidate::Statement {
            start: self.member_start,
            end: self.index + 1,
        };
        self.advance_to(self.index + 1);
        candidate
    }

    fn advance_quoted(&mut self, byte: u8) -> bool {
        let Some(quote) = self.quote else {
            return false;
        };
        if byte == b'\\' && self.index + 1 < self.end {
            self.index += 2;
            return true;
        }
        if byte == quote {
            self.quote = None;
        }
        self.index += 1;
        true
    }

    fn method_block_candidate(&mut self) -> Option<ClassMemberCandidate> {
        let prefix = &self.source[self.member_start..self.index];
        if !looks_like_method_header(prefix) {
            self.curly_depth += 1;
            return None;
        }
        let close =
            quote_aware_matching_delimiter(self.source, self.index, b'{', b'}').unwrap_or(self.end);
        let candidate = ClassMemberCandidate::Block {
            start: self.member_start,
            open: self.index,
            end: close + 1,
        };
        self.advance_to(close + 1);
        Some(candidate)
    }

    fn advance_to(&mut self, index: usize) {
        self.index = index;
        self.member_start = index;
    }

    fn at_top_level(&self) -> bool {
        self.paren_depth == 0 && self.bracket_depth == 0 && self.curly_depth == 0
    }

    fn update_depth(&mut self, byte: u8) {
        match byte {
            b'(' => self.paren_depth += 1,
            b')' => self.paren_depth = self.paren_depth.saturating_sub(1),
            b'[' => self.bracket_depth += 1,
            b']' => self.bracket_depth = self.bracket_depth.saturating_sub(1),
            b'{' => self.curly_depth += 1,
            b'}' => self.curly_depth = self.curly_depth.saturating_sub(1),
            _ => {}
        }
    }
}

fn parse_class_member(
    source: &str,
    class_name: &str,
    candidate: ClassMemberCandidate,
) -> ParsedClassMember {
    match candidate {
        ClassMemberCandidate::Block { start, open, end } => {
            parse_method(source, class_name, start, open, end)
                .map_or(ParsedClassMember::None, ParsedClassMember::Method)
        }
        ClassMemberCandidate::Statement { start, end } => {
            parse_class_statement(source, class_name, start, end)
        }
    }
}

fn parse_class_statement(
    source: &str,
    class_name: &str,
    start: usize,
    end: usize,
) -> ParsedClassMember {
    let segment = &source[start..end];
    if let Some(arrow) = top_level_arrow(segment)
        && looks_like_method_header(segment)
        && let Some(method) = parse_method(source, class_name, start, start + arrow, end)
    {
        ParsedClassMember::Method(method)
    } else {
        ParsedClassMember::Fields(parse_fields(segment))
    }
}

fn looks_like_method_header(prefix: &str) -> bool {
    let signature = prefix.split("=>").next().unwrap_or(prefix).trim();
    signature.ends_with(')') || METHOD_BLOCK_SUFFIX.is_match(signature)
}

fn parse_method(
    source: &str,
    class_name: &str,
    start: usize,
    marker: usize,
    end: usize,
) -> Option<Method> {
    let header = source[start..marker].trim();
    let (name, parameters, is_constructor) = if let Some(close) = header.rfind(')') {
        let open = matching_open_backward(header.as_bytes(), close, b'(', b')')?;
        let before = header[..open].trim_end();
        let name_match = IDENTIFIER.find_iter(before).last()?;
        let name = name_match.as_str().to_owned();
        let constructor_prefix = before[..name_match.start()].trim_end();
        let is_constructor = name == class_name
            || constructor_prefix.ends_with(&format!("{class_name}."))
            || constructor_prefix
                .split_whitespace()
                .last()
                .is_some_and(|value| value.ends_with(&format!("{class_name}.")));
        (name, header[open + 1..close].to_owned(), is_constructor)
    } else {
        let captures = GETTER_HEADER.captures(header)?;
        let name = captures.name("name")?.as_str().to_owned();
        (name, String::new(), false)
    };
    Some(Method {
        name,
        start: start + source[start..marker].find(|character: char| !character.is_whitespace())?,
        body_start: marker
            + if source.as_bytes()[marker] == b'{' {
                1
            } else {
                2
            },
        end,
        header: header.to_owned(),
        parameters,
        is_constructor,
    })
}

fn parse_fields(segment: &str) -> Vec<Field> {
    let Some(captures) = FIELD_DECLARATION.captures(segment) else {
        return Vec::new();
    };
    let modifiers = captures
        .name("modifiers")
        .map_or("", |value| value.as_str());
    let type_name = captures.name("type").unwrap().as_str().to_owned();
    quote_aware_split_top_level(captures.name("variables").unwrap().as_str(), b',')
        .into_iter()
        .filter_map(|variable| {
            let captures = FIELD_VARIABLE.captures(variable.trim())?;
            let name = captures.get(1)?.as_str().to_owned();
            Some(Field {
                type_name: type_name.clone(),
                name,
                is_static: modifiers.split_whitespace().any(|value| value == "static"),
                is_late_final: modifiers.split_whitespace().any(|value| value == "late")
                    && modifiers.split_whitespace().any(|value| value == "final"),
                has_initializer: captures.get(2).is_some(),
            })
        })
        .collect()
}

fn enum_names(source: &str) -> BTreeSet<String> {
    ENUM_START
        .captures_iter(source)
        .filter_map(|captures| captures.get(1).map(|name| name.as_str().to_owned()))
        .collect()
}

fn class_findings(
    path: &str,
    source: &str,
    original: &str,
    class: &Class,
    enum_names: &BTreeSet<String>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let methods = class
        .methods
        .iter()
        .map(|method| (method.name.as_str(), method))
        .collect::<HashMap<_, _>>();

    add_public_boundary_findings(path, source, original, class, &mut findings);
    add_copy_with_finding(path, source, class, &methods, &mut findings);
    add_json_contract_findings(path, source, class, enum_names, &methods, &mut findings);
    findings
}

fn add_public_boundary_findings(
    path: &str,
    source: &str,
    original: &str,
    class: &Class,
    findings: &mut Vec<Finding>,
) {
    for method in class.methods.iter().filter(|method| {
        !method.is_constructor
            && !method.name.starts_with('_')
            && !method.name.starts_with("toJson")
    }) {
        if MAP_STRING_DYNAMIC.is_match(&method.header) {
            findings.push(finding_range(
                "dart-map-string-dynamic-boundary",
                path,
                attached_declaration_line(original, line_at(source, method.start)),
                line_at(source, method.end.saturating_sub(1)),
                &format!(
                    "public method `{}` exposes Map<String, dynamic>",
                    method.name
                ),
            ));
        }
    }
}

fn add_copy_with_finding(
    path: &str,
    source: &str,
    class: &Class,
    methods: &HashMap<&str, &Method>,
    findings: &mut Vec<Finding>,
) {
    let Some(copy_with) = methods.get("copyWith") else {
        return;
    };
    let fields = class
        .fields
        .iter()
        .filter(|field| !field.is_static && !field.name.starts_with('_'))
        .map(|field| field.name.clone())
        .collect::<BTreeSet<_>>();
    let mut represented = parameter_names(&copy_with.parameters);
    represented.extend(preserved_copy_fields(
        &source[copy_with.body_start.min(copy_with.end)..copy_with.end],
        &fields,
    ));
    let missing = fields.difference(&represented).cloned().collect::<Vec<_>>();
    if fields.len() > 1 && !missing.is_empty() {
        findings.push(finding_range(
            "dart-copy-with-missing-field",
            path,
            line_at(source, copy_with.start),
            line_at(source, copy_with.end.saturating_sub(1)),
            &format!("copyWith omits instance fields: [{}]", missing.join(", ")),
        ));
    }
}

fn add_json_contract_findings(
    path: &str,
    source: &str,
    class: &Class,
    enum_names: &BTreeSet<String>,
    methods: &HashMap<&str, &Method>,
    findings: &mut Vec<Finding>,
) {
    let Some(to_json) = methods.get("toJson") else {
        return;
    };
    let to_json_text = &source[to_json.start..to_json.end];
    if let Some(from_json) = methods.get("fromJson") {
        let decoder_text = &source[from_json.start..from_json.end];
        add_serialization_asymmetry_finding(
            path,
            source,
            class,
            to_json_text,
            decoder_text,
            findings,
        );
        add_late_final_findings(path, source, class, to_json_text, decoder_text, findings);
    }
    add_enum_persistence_finding(
        path,
        source,
        class,
        enum_names,
        to_json,
        to_json_text,
        findings,
    );
}

fn add_serialization_asymmetry_finding(
    path: &str,
    source: &str,
    class: &Class,
    to_json_text: &str,
    decoder_text: &str,
    findings: &mut Vec<Finding>,
) {
    let written = ordered_captures(&JSON_KEY, to_json_text);
    let mut read = ordered_captures(&JSON_ACCESS_KEY, decoder_text);
    for key in ordered_captures(&JSON_READER_KEY, decoder_text) {
        if !read.contains(&key) {
            read.push(key);
        }
    }
    let written_set = written.iter().collect::<BTreeSet<_>>();
    let read_set = read.iter().collect::<BTreeSet<_>>();
    if !written.is_empty() && !read.is_empty() && written_set != read_set {
        let only_written = written
            .iter()
            .filter(|key| !read.contains(key))
            .cloned()
            .collect::<Vec<_>>();
        let only_read = read
            .iter()
            .filter(|key| !written.contains(key))
            .cloned()
            .collect::<Vec<_>>();
        findings.push(finding(
            "dart-json-serialization-asymmetry",
            path,
            line_at(source, class.start),
            &format!(
                "toJson/fromJson fields differ: write-only={} read-only={}",
                dart_set(&only_written),
                dart_set(&only_read)
            ),
        ));
    }
}

fn add_late_final_findings(
    path: &str,
    source: &str,
    class: &Class,
    to_json_text: &str,
    decoder_text: &str,
    findings: &mut Vec<Finding>,
) {
    for field in class.fields.iter().filter(|field| {
        field.is_late_final
            && !field.has_initializer
            && contains_identifier(to_json_text, &field.name)
    }) {
        let restored = Regex::new(&format!(
            r"\b{}\s*=\s*(?:json|map|data)\s*\[",
            regex::escape(&field.name)
        ))
        .unwrap()
        .is_match(decoder_text);
        if !restored {
            findings.push(finding(
                "dart-late-final-persistence",
                path,
                line_at(source, class.start),
                &format!(
                    "persisted late final field `{}` is not restored explicitly",
                    field.name
                ),
            ));
        }
    }
}

fn add_enum_persistence_finding(
    path: &str,
    source: &str,
    class: &Class,
    enum_names: &BTreeSet<String>,
    to_json: &Method,
    to_json_text: &str,
    findings: &mut Vec<Finding>,
) {
    let enum_fields = class
        .fields
        .iter()
        .filter(|field| enum_names.contains(field.type_name.trim_end_matches('?')))
        .map(|field| field.name.as_str());
    if enum_fields.into_iter().any(|field| {
        Regex::new(&format!(
            r#"['\"][^'\"]+['\"]\s*:\s*(?:this\.)?{}\.name\b"#,
            regex::escape(field)
        ))
        .unwrap()
        .is_match(to_json_text)
    }) {
        findings.push(finding(
            "dart-enum-name-persistence",
            path,
            line_at(source, to_json.start),
            "enum name is used as a persisted representation",
        ));
    }
}

fn parameter_names(parameters: &str) -> BTreeSet<String> {
    let parameters = strip_parameter_delimiters(parameters);
    quote_aware_split_top_level(parameters, b',')
        .into_iter()
        .filter_map(|parameter| {
            IDENTIFIER
                .find_iter(parameter.split('=').next().unwrap_or(parameter))
                .map(|matched| matched.as_str())
                .filter(|identifier| {
                    !matches!(
                        *identifier,
                        "required" | "final" | "const" | "covariant" | "this" | "super"
                    )
                })
                .last()
                .map(str::to_owned)
        })
        .collect()
}

fn strip_parameter_delimiters(parameters: &str) -> &str {
    let trimmed = parameters.trim();
    if (trimmed.starts_with('{') && trimmed.ends_with('}'))
        || (trimmed.starts_with('[') && trimmed.ends_with(']'))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn preserved_copy_fields(body: &str, candidates: &BTreeSet<String>) -> BTreeSet<String> {
    let mut preserved = BTreeSet::new();
    for field in candidates {
        let named = Regex::new(&format!(
            r"\b{}\s*:\s*[^,\n)]*\b(?:this\s*\.\s*)?{}\b",
            regex::escape(field),
            regex::escape(field)
        ))
        .unwrap();
        if named.is_match(body) {
            preserved.insert(field.clone());
        }
    }
    for fresh in FRESH_CASCADE.find_iter(body) {
        let tail = &body[fresh.end() - 2..];
        for assignment in CASCADE_ASSIGNMENT.captures_iter(tail) {
            let target = assignment.get(1).unwrap().as_str();
            let value = assignment.get(2).unwrap().as_str();
            if target == value && candidates.contains(target) {
                preserved.insert(target.to_owned());
            }
        }
    }
    preserved
}

fn compact(value: &str) -> String {
    value
        .chars()
        .filter(|character| !character.is_whitespace())
        .collect()
}

fn contains_identifier(source: &str, identifier: &str) -> bool {
    Regex::new(&format!(r"\b{}\b", regex::escape(identifier)))
        .unwrap()
        .is_match(source)
}

fn ordered_captures(pattern: &Regex, source: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut seen = BTreeSet::new();
    for captures in pattern.captures_iter(source) {
        let Some(value) = captures.get(1).map(|value| value.as_str().to_owned()) else {
            continue;
        };
        if seen.insert(value.clone()) {
            values.push(value);
        }
    }
    values
}

fn dart_set(values: &[String]) -> String {
    format!("{{{}}}", values.join(", "))
}

fn expression_end(source: &str, start: usize) -> usize {
    let mut depth = super::DelimiterDepth::default();
    for (index, byte) in source.as_bytes().iter().enumerate().skip(start) {
        if *byte == b';' && depth.is_top_level() {
            return index + 1;
        }
        depth.consume(*byte);
    }
    source.len()
}

fn finding_range(code: &str, path: &str, line: usize, end_line: usize, message: &str) -> Finding {
    let mut result = finding(code, path, line, message);
    result.end_line = end_line;
    result
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Dart model contract metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Dart model contract severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: if matches!(
            code,
            "dart-json-cast-without-validation"
                | "dart-map-string-dynamic-boundary"
                | "dart-copy-with-missing-field"
        ) {
            "high"
        } else {
            "medium"
        }
        .to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static CLASS_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bclass\s+([A-Za-z_]\w*)[^\{;]*\{").unwrap());
static ENUM_START: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\benum\s+([A-Za-z_]\w*)\s*\{").unwrap());
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z_]\w*").unwrap());
static METHOD_BLOCK_SUFFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\)\s*(?:async\s*)?(?:sync\s*\*)?$|\b(?:get|set)\s+\w+$").unwrap()
});
static GETTER_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bget\s+(?P<name>[A-Za-z_]\w*)\s*$").unwrap());
static FIELD_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)^\s*(?P<modifiers>(?:(?:static|late|final|const|covariant)\s+)*)(?P<type>[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)?(?:<[^;=]+>)?\??)\s+(?P<variables>[^;]+);\s*$").unwrap()
});
static FIELD_VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)^([A-Za-z_]\w*)\s*(?:=\s*(.+))?$").unwrap());
static MAP_STRING_DYNAMIC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bMap\s*<\s*String\s*,\s*dynamic\s*>").unwrap());
static JSON_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['\"]([^'\"]+)['\"]\s*:"#).unwrap());
static JSON_ACCESS_KEY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:json|map|data)\s*\[\s*['\"]([^'\"]+)['\"]\s*\]"#).unwrap());
static JSON_READER_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:reader\s*\.\s*\w+|required\w*)\s*\(\s*['\"]([^'\"]+)['\"]"#).unwrap()
});
static FRESH_CASCADE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:^\s*|\breturn\s+|=>\s+)(?:const\s+|new\s+)?[A-Z]\w*(?:<[^>]+>)?\s*\([^;]*?\)\s*\.\.",
    )
    .unwrap()
});
static CASCADE_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.\.([A-Za-z_]\w*)\s*=\s*(?:this\.)?([A-Za-z_]\w*)").unwrap());

#[cfg(test)]
mod tests;
