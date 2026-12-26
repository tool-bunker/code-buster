use super::finding;
use super::lexical::brace_delta;
use crate::findings::Finding;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) fn raw_owning_new(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let qt_owned_types = qt_owned_types(sources);
    let mut findings = Vec::new();
    for (path, source) in sources {
        let lines = source.split('\n').collect::<Vec<_>>();
        let mut emscripten_brace_depth = 0isize;
        for (index, line) in lines.iter().enumerate() {
            if emscripten_brace_depth > 0 {
                emscripten_brace_depth += brace_delta(line);
                emscripten_brace_depth = emscripten_brace_depth.max(0);
                continue;
            }
            if let Some(emscripten) = EMSCRIPTEN_MACRO.find(line) {
                emscripten_brace_depth = brace_delta(&line[emscripten.start()..]);
                continue;
            }
            if !RAW_NEW_ALLOCATION.is_match(line)
                || PLACEMENT_OR_PARENTHESIZED_NEW.is_match(line)
                || has_explicit_qt_parent(line, &qt_owned_types)
                || is_immediately_transferred(&lines, index)
            {
                continue;
            }
            findings.push(finding(
                "cpp-raw-owning-new",
                path,
                index + 1,
                "raw new expression used",
            ));
        }
    }
    findings
}

#[derive(Default)]
struct InheritedClassQualifications {
    bases_by_class: BTreeMap<String, BTreeSet<String>>,
    qualified: BTreeSet<String>,
}

impl InheritedClassQualifications {
    fn record(&mut self, name: String, bases: BTreeSet<String>, qualified: bool) {
        if qualified {
            self.qualified.insert(name.clone());
        }
        self.bases_by_class.insert(name, bases);
    }

    fn qualify_classes_with_external_bases(&mut self) {
        for (name, bases) in &self.bases_by_class {
            if bases
                .iter()
                .any(|base| !self.bases_by_class.contains_key(base))
            {
                self.qualified.insert(name.clone());
            }
        }
    }

    fn resolve_inherited(mut self) -> BTreeSet<String> {
        let mut changed = true;
        while changed {
            changed = false;
            for (name, bases) in &self.bases_by_class {
                if !self.qualified.contains(name)
                    && bases.iter().any(|base| self.qualified.contains(base))
                {
                    changed |= self.qualified.insert(name.clone());
                }
            }
        }
        self.qualified
    }
}

fn qt_owned_types(sources: &BTreeMap<&str, &str>) -> BTreeSet<String> {
    let mut qualifications = InheritedClassQualifications::default();
    for source in sources.values() {
        let lines = source.split('\n').collect::<Vec<_>>();
        for index in 0..lines.len() {
            if is_class_declaration_start(lines[index]) {
                record_qt_owned_class(&lines, index, &mut qualifications);
            }
        }
    }
    qualifications.resolve_inherited()
}

fn record_qt_owned_class(
    lines: &[&str],
    index: usize,
    qualifications: &mut InheritedClassQualifications,
) {
    let declaration = class_declaration(lines, index);
    let Some(name) = CLASS_DECLARATION_NAME
        .captures(&declaration)
        .map(|capture| capture[1].to_owned())
    else {
        return;
    };
    let bases = base_names_from_declaration(&declaration);
    let is_qt_owned = bases.iter().any(|base| starts_with_qt_type(base))
        || class_contains_qobject_macro(lines, index);
    qualifications.record(name, bases, is_qt_owned);
}

fn is_class_declaration_start(line: &str) -> bool {
    let line = line.trim_start();
    line.starts_with("class ") || line.starts_with("struct ")
}

fn starts_with_qt_type(name: &str) -> bool {
    let mut characters = name.chars();
    characters.next() == Some('Q')
        && characters
            .next()
            .is_some_and(|value| value.is_ascii_uppercase())
}

fn class_contains_qobject_macro(lines: &[&str], start: usize) -> bool {
    let mut depth = 0isize;
    let mut opened = false;
    for line in lines.iter().skip(start) {
        if line.contains("Q_OBJECT") {
            return true;
        }
        let delta = brace_delta(line);
        if line.contains('{') {
            opened = true;
        }
        depth += delta;
        if opened && depth <= 0 {
            break;
        }
        if !opened && line.contains(';') {
            break;
        }
    }
    false
}

fn has_explicit_qt_parent(line: &str, qt_owned_types: &BTreeSet<String>) -> bool {
    let Some(construction) = NEW_CONSTRUCTION.captures(line) else {
        return false;
    };
    if !PARENT_ARGUMENT.is_match(&construction[2]) {
        return false;
    }
    let type_name = construction[1].rsplit("::").next().unwrap();
    starts_with_qt_type(type_name) || qt_owned_types.contains(type_name)
}

fn is_immediately_transferred(lines: &[&str], index: usize) -> bool {
    let Some(assignment) = ASSIGNED_QT_NAME.captures(lines[index]) else {
        return false;
    };
    let name = &assignment[1];
    for candidate in lines
        .iter()
        .take((index + 4).min(lines.len()))
        .skip(index + 1)
        .map(|line| line.trim())
    {
        if candidate.is_empty() || candidate.starts_with("//") {
            continue;
        }
        let Some(call) = OWNING_SETTER.captures(candidate) else {
            return false;
        };
        return call[1].trim() == name;
    }
    false
}

pub(super) fn virtual_without_destructor(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let safe_or_unknown = classes_with_safe_or_unknown_destructors(sources);
    let mut findings = Vec::new();
    for (path, source) in sources {
        let lines = source.split('\n').collect::<Vec<_>>();
        for index in 0..lines.len() {
            let line = lines[index].trim();
            if !line.starts_with("class ") && !line.starts_with("struct ") {
                continue;
            }
            let body = class_body(&lines, index);
            let name = class_name(&lines, index);
            if body
                .iter()
                .any(|value| value.trim().starts_with("virtual "))
                && !body.iter().any(|line| declares_virtual_destructor(line))
                && name
                    .as_ref()
                    .is_none_or(|name| !safe_or_unknown.contains(name))
            {
                findings.push(finding(
                    "cpp-virtual-no-destructor",
                    path,
                    index + 1,
                    "class has virtual methods but no virtual destructor",
                ));
            }
        }
    }
    findings
}

fn classes_with_safe_or_unknown_destructors(sources: &BTreeMap<&str, &str>) -> BTreeSet<String> {
    let mut qualifications = InheritedClassQualifications::default();
    for source in sources.values() {
        let lines = source.split('\n').collect::<Vec<_>>();
        for index in 0..lines.len() {
            if is_class_declaration_start(lines[index]) {
                record_destructor_qualification(&lines, index, &mut qualifications);
            }
        }
    }
    qualifications.qualify_classes_with_external_bases();
    qualifications.resolve_inherited()
}

fn record_destructor_qualification(
    lines: &[&str],
    index: usize,
    qualifications: &mut InheritedClassQualifications,
) {
    let declaration = class_declaration(lines, index);
    let Some(name) = class_name_from_declaration(&declaration) else {
        return;
    };
    let has_virtual_destructor = class_body(lines, index)
        .iter()
        .any(|line| declares_virtual_destructor(line));
    let bases = base_names_from_declaration(&declaration);
    qualifications.record(name, bases, has_virtual_destructor);
}

fn declares_virtual_destructor(line: &str) -> bool {
    line.contains("virtual ~") || (line.contains('~') && line.contains("override"))
}

fn class_name(lines: &[&str], start: usize) -> Option<String> {
    class_name_from_declaration(&class_declaration(lines, start))
}

fn class_name_from_declaration(declaration: &str) -> Option<String> {
    let captures = CLASS_NAME.captures(declaration)?;
    let tokens = captures[1].split_whitespace().collect::<Vec<_>>();
    let index = if tokens.last() == Some(&"final") {
        tokens.len().checked_sub(2)?
    } else {
        tokens.len().checked_sub(1)?
    };
    Some(tokens[index].to_owned())
}

fn base_names_from_declaration(declaration: &str) -> BTreeSet<String> {
    let Some(colon) = declaration.find(':') else {
        return BTreeSet::new();
    };
    let Some(brace) = declaration.find('{') else {
        return BTreeSet::new();
    };
    if brace < colon {
        return BTreeSet::new();
    }
    declaration[colon + 1..brace]
        .split(',')
        .map(|base| ACCESS_SPECIFIER.replace_all(base, "").trim().to_owned())
        .map(|base| base.rsplit("::").next().unwrap_or("").to_owned())
        .map(|base| base.split('<').next().unwrap_or("").trim().to_owned())
        .filter(|base| !base.is_empty())
        .collect()
}

fn class_declaration(lines: &[&str], start: usize) -> String {
    let mut declaration = String::new();
    for line in lines.iter().skip(start).take(8) {
        if !declaration.is_empty() {
            declaration.push(' ');
        }
        declaration.push_str(line.trim());
        if line.contains('{') || line.contains(';') {
            break;
        }
    }
    declaration
}

#[derive(Default)]
struct ClassBoundaryParser {
    body_start: Option<usize>,
    depth: isize,
}

enum ClassBoundaryEvent {
    Continue,
    Closed,
    NoBody,
}

impl ClassBoundaryParser {
    fn find(lines: &[&str], start: usize) -> Option<std::ops::Range<usize>> {
        let remaining = lines.get(start..)?;
        let mut parser = Self::default();
        for (offset, line) in remaining.iter().enumerate() {
            let line_index = start + offset;
            match parser.advance(line, line_index) {
                ClassBoundaryEvent::Continue => {}
                ClassBoundaryEvent::Closed => return parser.body_range(line_index + 1),
                ClassBoundaryEvent::NoBody => return None,
            }
        }
        parser.body_range(lines.len())
    }

    fn advance(&mut self, line: &str, line_index: usize) -> ClassBoundaryEvent {
        if self.body_start.is_none() && line.contains(';') && !line.contains('{') {
            return ClassBoundaryEvent::NoBody;
        }
        for character in line.chars() {
            self.consume_brace(character, line_index);
        }
        if self.body_start.is_some() && self.depth == 0 {
            ClassBoundaryEvent::Closed
        } else {
            ClassBoundaryEvent::Continue
        }
    }

    fn consume_brace(&mut self, character: char, line_index: usize) {
        match character {
            '{' => {
                self.body_start.get_or_insert(line_index);
                self.depth += 1;
            }
            '}' if self.body_start.is_some() => self.depth -= 1,
            _ => {}
        }
    }

    fn body_range(&self, end: usize) -> Option<std::ops::Range<usize>> {
        self.body_start.map(|start| start..end)
    }
}

fn class_body<'lines, 'source>(
    lines: &'lines [&'source str],
    start: usize,
) -> &'lines [&'source str] {
    let Some(range) = ClassBoundaryParser::find(lines, start) else {
        return &[];
    };
    &lines[range]
}

static RAW_NEW_ALLOCATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:=\s*new\s|^\s*new\s)").unwrap());
static PLACEMENT_OR_PARENTHESIZED_NEW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bnew\s*\(").unwrap());
static NEW_CONSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnew\s+([A-Za-z_]\w*(?:::[A-Za-z_]\w*)*)(?:\s*<[^;{}()]*>)?\s*\(([^;{}]*)\)")
        .unwrap()
});
static PARENT_ARGUMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|,)\s*(?:this|parent\w*)\s*(?:,|$)").unwrap());
static ASSIGNED_QT_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*=\s*new\s+Q[A-Z]\w*").unwrap());
static OWNING_SETTER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:setCentralWidget|setCheckBox|setLayout|setMenuBar|setStatusBar|setViewport|setWidget)\s*\(\s*([^)]*?)\s*\)").unwrap()
});
static EMSCRIPTEN_MACRO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:[A-Z_]*EM_ASM[A-Z_]*|EM_JS)\s*\(").unwrap());
static CLASS_DECLARATION_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:class|struct)\s+([A-Za-z_]\w*)").unwrap());
static CLASS_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:class|struct)\s+(.+?)(?:\s*:\s*|\s*\{)").unwrap());
static ACCESS_SPECIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:public|protected|private|virtual)\b").unwrap());
