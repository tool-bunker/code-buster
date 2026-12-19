use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let cpp_sources = sources_compiled_as_cpp(context.sources());
    let mut findings = Vec::new();
    if !cpp_sources.is_empty() {
        findings.extend(source_pattern_findings(&cpp_sources));
        findings.extend(macro_constants(&cpp_sources));
        findings.extend(endl_in_loops(&cpp_sources));
        findings.extend(raw_owning_new(&cpp_sources));
        findings.extend(virtual_without_destructor(&cpp_sources));
    }
    let c_family_sources = sources_compiled_as_c_family(context.sources());
    if !c_family_sources.is_empty() {
        findings.extend(c_family_security_findings(&c_family_sources, &cpp_sources));
    }
    findings
}

fn sources_compiled_as_c_family(sources: &BTreeMap<String, String>) -> BTreeMap<&str, &str> {
    sources
        .iter()
        .filter(|(path, _)| {
            has_explicit_cpp_extension(path) || has_extension(path, &[".c", ".h", ".m"])
        })
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect()
}

fn sources_compiled_as_cpp(sources: &BTreeMap<String, String>) -> BTreeMap<&str, &str> {
    let explicit = sources
        .keys()
        .filter(|path| has_explicit_cpp_extension(path))
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    if explicit.is_empty() {
        return BTreeMap::new();
    }
    let has_c_or_objective_c = sources
        .keys()
        .any(|path| has_extension(path, &[".c", ".m"]));
    sources
        .iter()
        .filter(|(path, _)| {
            explicit.contains(path.as_str())
                || (!has_c_or_objective_c && path.to_ascii_lowercase().ends_with(".h"))
        })
        .map(|(path, source)| (path.as_str(), source.as_str()))
        .collect()
}

fn has_explicit_cpp_extension(path: &str) -> bool {
    path.ends_with(".C")
        || has_extension(
            path,
            &[
                ".cc", ".cpp", ".cxx", ".c++", ".cp", ".hh", ".hpp", ".hxx", ".h++", ".ipp",
                ".inl", ".tpp", ".mm",
            ],
        )
}

fn has_extension(path: &str, extensions: &[&str]) -> bool {
    let lower = path.to_ascii_lowercase();
    extensions
        .iter()
        .any(|extension| lower.ends_with(extension))
}

#[derive(Default)]
struct SourcePatternMatches {
    using_namespace_std: bool,
    manual_delete: bool,
    c_style_cast: bool,
    null: bool,
    goto: bool,
    allocation_api: bool,
    unsafe_c_string: bool,
    rand: bool,
}

impl SourcePatternMatches {
    fn for_line(line: &str) -> Self {
        let mut matches = Self::default();
        matches.match_interface_patterns(line);
        matches.match_memory_patterns(line);
        matches.match_cast_patterns(line);
        matches.match_legacy_language_patterns(line);
        matches
    }

    fn match_interface_patterns(&mut self, line: &str) {
        self.using_namespace_std = USING_NAMESPACE_STD.is_match(line);
    }

    fn match_memory_patterns(&mut self, line: &str) {
        self.manual_delete = MANUAL_DELETE.is_match(line);
        self.allocation_api = CPP_ALLOCATION_API.is_match(line);
        self.unsafe_c_string = has_unsafe_c_string_call(line);
    }

    fn match_cast_patterns(&mut self, line: &str) {
        self.c_style_cast = has_c_style_cast(line);
    }

    fn match_legacy_language_patterns(&mut self, line: &str) {
        self.null = CPP_NULL.is_match(line);
        self.goto = CPP_GOTO.is_match(line);
        self.rand = CPP_RAND.is_match(line);
    }
}

fn source_pattern_findings(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let code = mask_cpp_source_non_code(source);
        for (index, line) in code.split('\n').enumerate() {
            let matches = SourcePatternMatches::for_line(line);
            emit_source_pattern_findings(&mut findings, &matches, path, index + 1);
        }
        contextual_advisories(&mut findings, path, &code);
        whole_object_zeroing(&mut findings, path, &code);
    }
    findings
}

fn emit_source_pattern_findings(
    findings: &mut Vec<Finding>,
    matches: &SourcePatternMatches,
    path: &str,
    line_number: usize,
) {
    emit_pattern_finding(
        findings,
        matches.using_namespace_std,
        "cpp-using-namespace-std",
        path,
        line_number,
        "using namespace std used",
    );
    emit_pattern_finding(
        findings,
        matches.manual_delete,
        "cpp-manual-delete",
        path,
        line_number,
        "manual delete used",
    );
    emit_pattern_finding(
        findings,
        matches.c_style_cast,
        "cpp-cast",
        path,
        line_number,
        "C-style cast used",
    );
    emit_pattern_finding(
        findings,
        matches.null,
        "cpp-null",
        path,
        line_number,
        "NULL used instead of nullptr",
    );
    emit_pattern_finding(
        findings,
        matches.goto,
        "cpp-goto",
        path,
        line_number,
        "goto statement used",
    );
    emit_pattern_finding(
        findings,
        matches.allocation_api,
        "cpp-malloc-free",
        path,
        line_number,
        "C allocation API used in C++ code",
    );
    emit_pattern_finding(
        findings,
        matches.unsafe_c_string,
        "cpp-unsafe-c-string",
        path,
        line_number,
        "unsafe C string/buffer API used",
    );
    emit_pattern_finding(
        findings,
        matches.rand,
        "cpp-rand",
        path,
        line_number,
        "C rand/srand used",
    );
}

#[inline]
fn emit_pattern_finding(
    findings: &mut Vec<Finding>,
    matched: bool,
    code: &str,
    path: &str,
    line_number: usize,
    message: &str,
) {
    if matched {
        findings.push(finding(code, path, line_number, message));
    }
}

fn contextual_advisories(findings: &mut Vec<Finding>, path: &str, code: &str) {
    for (rule, description, lines) in [
        (
            "cpp-non-const-ref-param",
            "mutable-reference parameter",
            mutable_reference_lines(code),
        ),
        (
            "cpp-const-cast",
            "const_cast",
            CONST_CAST
                .find_iter(code)
                .map(|matched| line_at_offset(code, matched.start()))
                .collect(),
        ),
        (
            "cpp-reinterpret-cast",
            "reinterpret_cast",
            REINTERPRET_CAST
                .find_iter(code)
                .map(|matched| line_at_offset(code, matched.start()))
                .collect(),
        ),
    ] {
        let mut lines = lines.into_iter();
        let Some(first_line) = lines.next() else {
            continue;
        };
        let related_files = lines
            .map(|line| format!("{path}:{line}"))
            .collect::<Vec<_>>();
        let count = related_files.len() + 1;
        let message =
            format!("Review {description} usage on {count} distinct source line(s) in this file");
        let mut advisory = finding(rule, path, first_line, &message);
        advisory.related_files = related_files;
        findings.push(advisory);
    }
}

fn mutable_reference_lines(code: &str) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    for capture in REFERENCE_FUNCTION.captures_iter(code) {
        let parameters = capture.name("parameters").expect("function parameters");
        let mut depth = 0usize;
        let mut start = 0;
        for (offset, character) in parameters.as_str().char_indices() {
            match character {
                '<' | '[' => depth += 1,
                '>' | ']' => depth = depth.saturating_sub(1),
                ',' if depth == 0 => {
                    record_mutable_reference(
                        code,
                        parameters.start() + start,
                        &parameters.as_str()[start..offset],
                        &mut lines,
                    );
                    start = offset + 1;
                }
                _ => {}
            }
        }
        record_mutable_reference(
            code,
            parameters.start() + start,
            &parameters.as_str()[start..],
            &mut lines,
        );
    }
    lines
}

fn record_mutable_reference(
    code: &str,
    offset: usize,
    parameter: &str,
    lines: &mut BTreeSet<usize>,
) {
    let declaration = parameter.split('=').next().unwrap_or(parameter);
    let Some(reference) = declaration.rfind('&') else {
        return;
    };
    if declaration[..reference].trim_end().ends_with('&')
        || !PARAMETER_NAME.is_match(declaration[reference + 1..].trim())
    {
        return;
    }
    if !reference_target_is_const(&declaration[..reference]) {
        lines.insert(line_at_offset(code, offset + reference));
    }
}

fn reference_target_is_const(declaration: &str) -> bool {
    let mut depth = 0usize;
    let mut qualifier_start = 0;
    let mut is_const = false;
    for (index, character) in declaration.char_indices() {
        match character {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            '*' if depth == 0 => {
                qualifier_start = index + 1;
                is_const = false;
            }
            _ if depth == 0 && character.is_whitespace() => {
                is_const |= declaration[qualifier_start..index].trim() == "const";
                qualifier_start = index + character.len_utf8();
            }
            _ => {}
        }
    }
    is_const || declaration[qualifier_start..].trim() == "const"
}

fn has_c_style_cast(line: &str) -> bool {
    if OBJECTIVE_C_PARAMETER_CAST.is_match(line) {
        return false;
    }
    C_STYLE_CAST.captures_iter(line).any(|capture| {
        let Some(matched_cast) = capture.get(0) else {
            return false;
        };
        let tail = line[matched_cast.end()..].trim_start();
        let Some(first) = tail.chars().next() else {
            return false;
        };
        (first.is_ascii_alphanumeric() || first == '_' || first == '(')
            && !["const", "override", "noexcept", "final"]
                .iter()
                .any(|word| starts_with_word(tail, word))
    })
}

fn starts_with_word(text: &str, word: &str) -> bool {
    text.strip_prefix(word).is_some_and(|tail| {
        tail.chars()
            .next()
            .is_none_or(|character| !is_identifier(character))
    })
}

fn is_identifier(character: char) -> bool {
    character.is_ascii_alphanumeric() || character == '_'
}

fn has_unsafe_c_string_call(line: &str) -> bool {
    if UNSAFE_C_STRING.captures_iter(line).any(|capture| {
        let Some(unsafe_call) = capture.get(0) else {
            return false;
        };
        let start = unsafe_call.start();
        line[..start]
            .chars()
            .rev()
            .find(|character| !character.is_whitespace())
            .is_none_or(|character| character != '.' && character != '>')
    }) {
        return true;
    }
    if MEMBER_GETS.is_match(line) {
        return false;
    }
    GETS_CALL.captures_iter(line).any(|capture| {
        capture
            .name("arguments")
            .is_some_and(|arguments| !arguments.as_str().contains(','))
    })
}

fn whole_object_zeroing(findings: &mut Vec<Finding>, path: &str, code: &str) {
    for capture in MEMSET_ZERO.captures_iter(code) {
        let call = capture.get(0).expect("whole-object memset match");
        let prefix = code[..call.start()].trim_end();
        if prefix
            .chars()
            .next_back()
            .is_some_and(|character| matches!(character, '.' | '>' | ':'))
            || capture
                .name("qualifier")
                .is_some_and(|qualifier| qualifier.as_str() != "std")
            || capture["object"] != capture["size_object"]
        {
            continue;
        }
        findings.push(finding(
            "cpp-memset-zero",
            path,
            line_at_offset(code, call.start()),
            "memset used for zero-initialization",
        ));
    }
}

fn mask_cpp_character(result: &mut String, character: char) {
    if character == '\n' {
        result.push('\n');
    } else {
        result.extend(std::iter::repeat_n(' ', character.len_utf8()));
    }
}

pub(crate) fn mask_cpp_source_non_code(source: &str) -> String {
    let mut result = String::with_capacity(source.len());
    let mut state = MaskState::Code;
    let mut characters = source.char_indices().peekable();
    while let Some((offset, character)) = characters.next() {
        if matches!(state, MaskState::Code)
            && character == 'R'
            && try_mask_cpp_raw_string(source, offset, &mut characters, &mut result)
        {
            continue;
        }
        let next = characters.peek().map(|(_, character)| *character);
        let (next_state, action) = mask_transition(state, character, next);
        state = next_state;
        match action {
            MaskAction::Copy => result.push(character),
            MaskAction::Mask => mask_cpp_character(&mut result, character),
            MaskAction::MaskPair => {
                result.push_str("  ");
                characters.next();
            }
            MaskAction::Stop => {
                result.push(' ');
                mask_cpp_line_comment(&mut characters, &mut result);
            }
        }
    }
    result
}

fn try_mask_cpp_raw_string(
    source: &str,
    start: usize,
    characters: &mut std::iter::Peekable<impl Iterator<Item = (usize, char)>>,
    result: &mut String,
) -> bool {
    let Some(end) = cpp_raw_string_end(source, start) else {
        return false;
    };
    result.push(' ');
    while let Some((_, character)) = characters.next_if(|(offset, _)| *offset < end) {
        mask_cpp_character(result, character);
    }
    true
}

fn mask_cpp_line_comment(
    characters: &mut impl Iterator<Item = (usize, char)>,
    result: &mut String,
) {
    let mut previous = None;
    for (_, character) in characters.by_ref() {
        if character == '\n' {
            result.push('\n');
            if previous != Some('\\') {
                break;
            }
            previous = None;
        } else {
            mask_cpp_character(result, character);
            if character != '\r' {
                previous = Some(character);
            }
        }
    }
}

fn cpp_raw_string_end(source: &str, start: usize) -> Option<usize> {
    let tail = source[start..].strip_prefix("R\"")?;
    let open = tail.find('(')?;
    let delimiter = &tail[..open];
    if delimiter.len() > 16
        || delimiter
            .bytes()
            .any(|byte| byte.is_ascii_whitespace() || matches!(byte, b'\\' | b')'))
    {
        return None;
    }
    let body = start + 2 + open + 1;
    source[body..].match_indices(')').find_map(|(offset, _)| {
        let after_close = body + offset + 1;
        source[after_close..]
            .strip_prefix(delimiter)
            .is_some_and(|tail| tail.starts_with('"'))
            .then_some(after_close + delimiter.len() + 1)
    })
}

struct MacroCandidate<'a> {
    line: usize,
    name: &'a str,
    replacement: &'a str,
    has_parenthesis: bool,
}

fn macro_constants(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let (candidates, conditional_macros) = collect_macro_candidates(source);
        let mut first_line = None;
        let mut related_files = Vec::new();
        let mut count = 0;
        for candidate in candidates {
            if !is_macro_constant(&candidate, &conditional_macros) {
                continue;
            }
            count += 1;
            if first_line.is_none() {
                first_line = Some(candidate.line);
            } else {
                related_files.push(format!("{path}:{}", candidate.line));
            }
        }
        if let Some(line) = first_line {
            let message = if count == 1 {
                "macro constant used".to_owned()
            } else {
                format!("{count} macro constants used in this file")
            };
            let mut finding = finding("cpp-macro-constant", path, line, &message);
            finding.related_files = related_files;
            findings.push(finding);
        }
    }
    findings
}

fn collect_macro_candidates<'a>(source: &'a str) -> (Vec<MacroCandidate<'a>>, BTreeSet<&'a str>) {
    let mut candidates = Vec::new();
    let mut conditional_macros = BTreeSet::new();
    for (index, line) in source.split('\n').enumerate() {
        if let Some(name) = CONDITIONAL_MACRO
            .captures(line)
            .and_then(|capture| capture.get(1))
            .map(|matched| matched.as_str())
        {
            conditional_macros.insert(name);
        }
        if let Some(candidate) = parse_macro_candidate(line, index + 1) {
            candidates.push(candidate);
        }
    }
    (candidates, conditional_macros)
}

fn parse_macro_candidate(line: &str, line_number: usize) -> Option<MacroCandidate<'_>> {
    let definition = DEFINE.captures(line.trim())?;
    Some(MacroCandidate {
        line: line_number,
        name: definition.get(1)?.as_str(),
        replacement: definition.get(2)?.as_str().trim_start(),
        has_parenthesis: line.contains('('),
    })
}

fn is_macro_constant(candidate: &MacroCandidate<'_>, conditional_macros: &BTreeSet<&str>) -> bool {
    !candidate.replacement.is_empty()
        && !candidate.replacement.starts_with("//")
        && !candidate.replacement.starts_with("/*")
        && CONSTANT_REPLACEMENT.is_match(candidate.replacement)
        && !candidate.has_parenthesis
        && !conditional_macros.contains(candidate.name)
}

fn raw_owning_new(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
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

fn virtual_without_destructor(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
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

#[derive(Clone, Copy)]
enum BraceLexicalState {
    Code,
    Quoted(char),
    Escaped(char),
}

struct BraceLexicalScanner {
    state: BraceLexicalState,
    delta: isize,
}

impl BraceLexicalScanner {
    fn scan(line: &str) -> isize {
        let mut scanner = Self {
            state: BraceLexicalState::Code,
            delta: 0,
        };
        let mut characters = line.chars().peekable();
        while let Some(character) = characters.next() {
            if !scanner.advance(character, characters.peek().copied()) {
                break;
            }
        }
        scanner.delta
    }

    fn advance(&mut self, character: char, next: Option<char>) -> bool {
        match self.state {
            BraceLexicalState::Code => self.advance_code(character, next),
            BraceLexicalState::Quoted(delimiter) => {
                self.advance_quoted(character, delimiter);
                true
            }
            BraceLexicalState::Escaped(delimiter) => {
                self.state = BraceLexicalState::Quoted(delimiter);
                true
            }
        }
    }

    fn advance_code(&mut self, character: char, next: Option<char>) -> bool {
        match character {
            '"' | '\'' | '`' => self.state = BraceLexicalState::Quoted(character),
            '/' if next == Some('/') => return false,
            '{' => self.delta += 1,
            '}' => self.delta -= 1,
            _ => {}
        }
        true
    }

    fn advance_quoted(&mut self, character: char, delimiter: char) {
        self.state = if character == '\\' {
            BraceLexicalState::Escaped(delimiter)
        } else if character == delimiter {
            BraceLexicalState::Code
        } else {
            BraceLexicalState::Quoted(delimiter)
        };
    }
}

fn brace_delta(line: &str) -> isize {
    BraceLexicalScanner::scan(line)
}

#[derive(Clone, Copy)]
enum MaskState {
    Code,
    Quoted { delimiter: char, escaped: bool },
    BlockComment,
}

enum MaskAction {
    Copy,
    Mask,
    MaskPair,
    Stop,
}

fn mask_non_code(line: &str, in_block_comment: &mut bool) -> String {
    let mut result = String::new();
    let characters = line.chars().collect::<Vec<_>>();
    let mut state = if *in_block_comment {
        MaskState::BlockComment
    } else {
        MaskState::Code
    };
    let mut index = 0;
    while index < characters.len() {
        let character = characters[index];
        let next = characters.get(index + 1).copied();
        let (next_state, action) = mask_transition(state, character, next);
        state = next_state;
        match action {
            MaskAction::Copy => result.push(character),
            MaskAction::Mask => result.push(' '),
            MaskAction::MaskPair => {
                result.push(' ');
                index += 1;
            }
            MaskAction::Stop => break,
        }
        index += 1;
    }
    *in_block_comment = matches!(state, MaskState::BlockComment);
    result
}

fn mask_transition(
    state: MaskState,
    character: char,
    next: Option<char>,
) -> (MaskState, MaskAction) {
    match state {
        MaskState::Code => code_mask_transition(character, next),
        MaskState::Quoted { delimiter, escaped } => {
            quoted_mask_transition(character, delimiter, escaped)
        }
        MaskState::BlockComment => block_comment_mask_transition(character, next),
    }
}

fn code_mask_transition(character: char, next: Option<char>) -> (MaskState, MaskAction) {
    match (character, next) {
        ('"' | '\'' | '`', _) => (
            MaskState::Quoted {
                delimiter: character,
                escaped: false,
            },
            MaskAction::Mask,
        ),
        ('/', Some('*')) => (MaskState::BlockComment, MaskAction::MaskPair),
        ('/', Some('/')) => (MaskState::Code, MaskAction::Stop),
        _ => (MaskState::Code, MaskAction::Copy),
    }
}

fn quoted_mask_transition(
    character: char,
    delimiter: char,
    escaped: bool,
) -> (MaskState, MaskAction) {
    let state = if escaped {
        MaskState::Quoted {
            delimiter,
            escaped: false,
        }
    } else if character == '\\' {
        MaskState::Quoted {
            delimiter,
            escaped: true,
        }
    } else if character == delimiter {
        MaskState::Code
    } else {
        MaskState::Quoted {
            delimiter,
            escaped: false,
        }
    };
    (state, MaskAction::Mask)
}

fn block_comment_mask_transition(character: char, next: Option<char>) -> (MaskState, MaskAction) {
    if character == '*' && next == Some('/') {
        (MaskState::Code, MaskAction::MaskPair)
    } else {
        (MaskState::BlockComment, MaskAction::Mask)
    }
}

fn endl_in_loops(sources: &BTreeMap<&str, &str>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let mut in_block_comment = false;
        let code = source
            .split('\n')
            .map(|line| mask_non_code(line, &mut in_block_comment))
            .collect::<Vec<_>>()
            .join("\n");
        let mut reported = BTreeSet::new();
        for loop_start in CPP_LOOP.find_iter(&code) {
            let open = loop_start.end() - 1;
            let Some(close) = matching_brace(&code, open) else {
                continue;
            };
            for endl in CPP_ENDL.find_iter(&code[open + 1..close]) {
                let offset = open + 1 + endl.start();
                if reported.insert(offset) {
                    findings.push(finding(
                        "cpp-endl-in-loop",
                        path,
                        line_at_offset(&code, offset),
                        "std::endl flushes the stream during each loop iteration",
                    ));
                }
            }
        }
    }
    findings
}

fn matching_brace(source: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes().iter().copied().enumerate().skip(open) {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(offset);
                }
            }
            _ => {}
        }
    }
    None
}

fn line_at_offset(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("C++ rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message: message.to_owned(),
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

fn c_family_security_findings(
    sources: &BTreeMap<&str, &str>,
    cpp_sources: &BTreeMap<&str, &str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let code = mask_cpp_source_non_code(source);
        let check_unsafe_c_strings = !cpp_sources.contains_key(path);
        for (index, (code_line, raw_line)) in code.split('\n').zip(source.split('\n')).enumerate() {
            inspect_c_family_security_line(
                path,
                index + 1,
                code_line,
                raw_line,
                check_unsafe_c_strings,
                &mut findings,
            );
        }
    }
    findings
}

fn inspect_c_family_security_line(
    path: &str,
    line_number: usize,
    code_line: &str,
    raw_line: &str,
    check_unsafe_c_strings: bool,
    findings: &mut Vec<Finding>,
) {
    if check_unsafe_c_strings && has_unsafe_c_string_call(code_line) {
        findings.push(finding(
            "cpp-unsafe-c-string",
            path,
            line_number,
            "unsafe C string/buffer API used",
        ));
    }
    if has_non_literal_format_string(code_line) {
        findings.push(finding(
            "c-format-string-nonliteral",
            path,
            line_number,
            "non-literal format string passed to printf/syslog family function",
        ));
    }
    if C_COMMAND_EXECUTION.is_match(code_line) && !C_LITERAL_COMMAND.is_match(raw_line) {
        findings.push(finding(
            "cpp-command-execution",
            path,
            line_number,
            "dynamic shell command passed to system/popen",
        ));
    }
    if !code_line.trim_start().starts_with("//")
        && let Some(captures) = CPP_SECRET_ASSIGNMENT.captures(raw_line)
        && is_cpp_secret_value(&captures[1], &captures[2])
    {
        findings.push(finding(
            "cpp-hardcoded-secret",
            path,
            line_number,
            "credential-like literal assigned in C/C++ source",
        ));
    }
}

fn has_non_literal_format_string(code_line: &str) -> bool {
    if let Some(captures) = DIRECT_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    if let Some(captures) = TARGETED_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    if let Some(captures) = BOUNDED_FORMAT_CALL.captures(code_line) {
        let arg = captures[1].trim();
        return !arg.is_empty() && C_NONLITERAL_FORMAT_ARG.is_match(arg);
    }
    false
}

fn is_cpp_secret_value(identifier: &str, literal: &str) -> bool {
    const NON_SECRET_ID_PARTS: &[&str] = &["label", "header", "env", "path", "name"];
    const PLACEHOLDER_PARTS: &[&str] = &["example", "placeholder", "changeme", "test"];
    let lower_id = identifier.to_ascii_lowercase();
    let lower_val = literal.to_ascii_lowercase();
    if literal.len() < 12 || literal.contains([' ', '/']) {
        return false;
    }
    if NON_SECRET_ID_PARTS
        .iter()
        .any(|part| lower_id.contains(part))
        || PLACEHOLDER_PARTS
            .iter()
            .any(|part| lower_val.contains(part))
    {
        return false;
    }
    let has_symbol_or_digit = literal
        .bytes()
        .any(|b| b.is_ascii_digit() || matches!(b, b'-' | b'_'));
    has_symbol_or_digit && literal.bytes().any(|b| b.is_ascii_alphabetic())
}

static CPP_LOOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:(?:for|while)\s*\([^{}]*\)|do)\s*\{").unwrap());
static CPP_ENDL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bstd\s*::\s*endl\b").unwrap());
static USING_NAMESPACE_STD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*using namespace std;\s*$").unwrap());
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
static MANUAL_DELETE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bdelete(?:\[\])?\s+").unwrap());
static C_STYLE_CAST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\((?:int|float|double|char\s*\*|void\s*\*)\)\s*").unwrap());
static OBJECTIVE_C_PARAMETER_CAST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r":\s*\((?:int|float|double|char\s*\*|void\s*\*)\)\s*[A-Za-z_]\w*\b").unwrap()
});
static CPP_NULL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bNULL\b").unwrap());
static CPP_GOTO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(^|\s)goto\s+").unwrap());
static REFERENCE_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?:inline|static|constexpr|virtual|extern|friend)[ \t]+)*(?:void|int|bool|auto)\b[ \t*&]+(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*[ \t]*\((?P<parameters>[^;{}()]*)\)",
    )
    .unwrap()
});
static PARAMETER_NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
static CPP_ALLOCATION_API: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:malloc|calloc|realloc|free)\s*\(").unwrap());
static UNSAFE_C_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:strcpy|strcat|sprintf|vsprintf)\s*\(").unwrap());
static MEMBER_GETS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\.|->|::)\s*gets\s*\(").unwrap());
static GETS_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bgets\s*\(\s*(?P<arguments>[^)]*)\)").unwrap());
static CPP_RAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:srand\s*\(|rand\s*\(\s*\))").unwrap());
static CONST_CAST: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bconst_cast\s*<").unwrap());
static REINTERPRET_CAST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\breinterpret_cast\s*<").unwrap());
static MEMSET_ZERO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:(?P<qualifier>\b[A-Za-z_]\w*)\s*::\s*|::\s*)?\bmemset\s*\(\s*&\s*(?P<object>[A-Za-z_]\w*)\s*,\s*0\s*,\s*sizeof\s*\(\s*(?P<size_object>[A-Za-z_]\w*)\s*\)\s*\)",
    )
    .unwrap()
});
static CONDITIONAL_MACRO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*#\s*if(?:n?def)?\s+([A-Za-z_]\w*)").unwrap());
static DEFINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#define\s+([A-Za-z_]\w*)\s+(.*)$").unwrap());
static CONSTANT_REPLACEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(?:[-+]?(?:0[xX][0-9A-Fa-f']+|0[bB][01']+|\d[\d']*(?:\.\d[\d']*)?)|true\b|false\b|nullptr\b|NULL\b|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')"#).unwrap()
});
static CLASS_DECLARATION_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:class|struct)\s+([A-Za-z_]\w*)").unwrap());
static CLASS_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:class|struct)\s+(.+?)(?:\s*:\s*|\s*\{)").unwrap());
static ACCESS_SPECIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:public|protected|private|virtual)\b").unwrap());
static DIRECT_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?printf\s*\(\s*([^,);]+)\s*\)").unwrap()
});
static TARGETED_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?(?:fprintf|syslog)\s*\(\s*[^,]+,\s*([^,);]+)\s*\)")
        .unwrap()
});
static BOUNDED_FORMAT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?snprintf\s*\(\s*[^,]+,\s*[^,]+,\s*([^,);]+)\s*\)")
        .unwrap()
});
static C_NONLITERAL_FORMAT_ARG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z_][A-Za-z0-9_]*(?:(?:\.|->)[A-Za-z_]\w*)*$").unwrap());
static C_COMMAND_EXECUTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^.\w>])(?:std\s*::\s*)?(?:system|popen|_popen)\s*\(\s*[^)\s]").unwrap()
});
static C_LITERAL_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(?:system|popen|_popen)\s*\(\s*"[^"]*"\s*(?:,\s*"[^"]*"\s*)?\)"#).unwrap()
});
static CPP_SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b([A-Za-z_]\w*(?:secret|api_?key|auth_?token|access_?token|private_?key|password|passwd)\w*)\s*(?:\[\s*\])?\s*=\s*"([^"\\\r\n]{12,})""#,
    )
    .unwrap()
});

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::analyze;
    use crate::source_analysis_context::SourceAnalysisContext;

    #[test]
    fn reviews_mutable_referents_instead_of_any_const_or_rvalue_in_the_signature() {
        let source = [
            "void mixed(const Input& input, Output& output);",
            "void nested(std::vector<std::pair<int, int>>& output);",
            "void pointee(const int*& output);",
            "void readonly(int const& value, int* const& pointer);",
            "void move(int&& input, int& output);",
            "void nested_const(std::vector<const Item*>& output);",
            "void internal_ref(std::tuple<int&>& output);",
            "void multiline(",
            "  const Input& input,",
            "  Output& output,",
            "  int&& moved);",
            "void (*callback)(Item& output);",
            "int bits = (left & right);",
            "void read(const int& value);",
            "void append(std::vector<std::uint8_t>& output) { output.push_back(1); }",
        ]
        .join("\n");
        let sources = BTreeMap::from([("main.cpp".to_owned(), source)]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let reviews = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-non-const-ref-param")
            .collect::<Vec<_>>();

        assert_eq!(reviews.len(), 1);
        assert_eq!(reviews[0].path, "main.cpp");
        assert_eq!(reviews[0].line, 1);
        assert_eq!(reviews[0].confidence, "medium");
        assert_eq!(
            reviews[0].related_files,
            [
                "main.cpp:2",
                "main.cpp:3",
                "main.cpp:5",
                "main.cpp:6",
                "main.cpp:7",
                "main.cpp:10",
                "main.cpp:15",
            ]
        );
    }

    #[test]
    fn reports_every_cpp_rule_with_stable_contracts() {
        let sources = BTreeMap::from([(
            "main.cpp".to_owned(),
            "using namespace std;\n\
#define BUFFER_SIZE 4096\n\
class Interface {\n\
 public:\n\
  virtual void draw();\n\
};\n\
void mutate(int& value) {\n\
  int converted = (int)value;\n\
  void* memory = malloc(16);\n\
  strcpy((char*)memory, input);\n\
  memset(&value, 0, sizeof(value));\n\
  auto random = rand();\n\
  auto immutable = const_cast<int*>(source);\n\
  auto raw = reinterpret_cast<char*>(memory);\n\
  Widget* widget = new Widget();\n\
  delete widget;\n\
  if (memory == NULL) goto cleanup;\n\
cleanup: free(memory);\n\
}"
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let mut findings = analyze(&context);
        findings.sort_by(|left, right| {
            left.code
                .cmp(&right.code)
                .then_with(|| left.line.cmp(&right.line))
        });
        assert!(findings.iter().all(|finding| {
            finding.path == "main.cpp" && finding.end_line == 0 && finding.confidence == "medium"
        }));
        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.code.as_str(),
                    finding.line,
                    finding.severity.as_str(),
                ))
                .collect::<Vec<_>>(),
            vec![
                ("cpp-cast", 8, "info"),
                ("cpp-cast", 10, "info"),
                ("cpp-const-cast", 13, "warn"),
                ("cpp-goto", 17, "warn"),
                ("cpp-macro-constant", 2, "info"),
                ("cpp-malloc-free", 9, "warn"),
                ("cpp-malloc-free", 18, "warn"),
                ("cpp-manual-delete", 16, "warn"),
                ("cpp-memset-zero", 11, "info"),
                ("cpp-non-const-ref-param", 7, "info"),
                ("cpp-null", 17, "info"),
                ("cpp-rand", 12, "info"),
                ("cpp-raw-owning-new", 15, "warn"),
                ("cpp-reinterpret-cast", 14, "warn"),
                ("cpp-unsafe-c-string", 10, "warn"),
                ("cpp-using-namespace-std", 1, "info"),
                ("cpp-virtual-no-destructor", 3, "warn"),
            ]
        );
    }

    #[test]
    fn reports_only_matching_whole_object_zeroing_with_original_lines() {
        let source = r###"void initialize() {
  State first;
  memset(&first, 0, sizeof(first));
  State second;
  std::memset(
      &second, /* complete object */
      0,
      sizeof(
          second));
  State third;
  ::memset(&third, 0, sizeof(third));
}"###;
        let sources = BTreeMap::from([("initialize.cpp".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-memset-zero")
            .collect::<Vec<_>>();

        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.path.as_str(),
                    finding.line,
                    finding.confidence.as_str(),
                ))
                .collect::<Vec<_>>(),
            vec![
                ("initialize.cpp", 3, "medium"),
                ("initialize.cpp", 5, "medium"),
                ("initialize.cpp", 11, "medium"),
            ]
        );
        assert!(
            findings
                .iter()
                .all(|finding| finding.related_files.is_empty())
        );
    }

    #[test]
    fn ignores_runtime_ranges_mismatches_and_non_code_zeroing() {
        let source = r###"auto* packet = Allocate(words);
std::memset(packet, 0, words * sizeof(uint32_t));
packet[0] = header;
memset(buffer, 0, sizeof(buffer));
memset(buffer + offset, 0, count);
memset(&buffer[0], 0, sizeof(buffer));
memset(&state + offset, 0, sizeof(state));
memset(&state, 0, sizeof(other));
memset(&state, 0, sizeof(State));
memset(&state, 0, sizeof(state) - 1);
memset(&state, 0, byte_count);
memset(&state, 1, sizeof(state));
memset(&state, 0, sizeof(&state));
custom::memset(&state, 0, sizeof(state));
writer.memset(&state, 0, sizeof(state));
writer->memset(&state, 0, sizeof(state));
// memset(&state, 0, sizeof(state));
// continued comment \
  memset(&state, 0, sizeof(state));
/* std::memset(
  &state, 0, sizeof(state)); */
const char* quoted = "memset(&state, 0, sizeof(state));";
const char* continued = "example \
  memset(&state, 0, sizeof(state));";
const char* raw = R"example("quoted"
  memset(&state, 0, sizeof(state));
)example";
"###;
        let sources = BTreeMap::from([("buffers.cpp".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert!(
            analyze(&context)
                .iter()
                .all(|finding| finding.code != "cpp-memset-zero")
        );
    }

    #[test]
    fn excludes_c_only_sources_and_ambiguous_headers() {
        let sources = BTreeMap::from([
            ("legacy.c".to_owned(), "void* value = malloc(4);".to_owned()),
            ("legacy.h".to_owned(), "#define BUFFER_SIZE 4096".to_owned()),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert!(analyze(&context).is_empty());
    }

    #[test]
    fn applies_source_pattern_exclusions_after_lexical_masking() {
        let sources = BTreeMap::from([(
            "main.mm".to_owned(),
            "- (void)setValue:(int)value;\n\
int primitive = (int)value;\n\
void read(const int& value);\n\
void move(int&& value);\n\
auto seeded = rand(seed);\n\
object.strcpy(dst, src);\n\
pointer->sprintf(dst, \"%s\", src);\n\
std::sprintf(dst, \"%s\", src);\n\
gets(buffer);\n\
reader.gets(buffer);\n\
gets(buffer, size);\n\
const char* text = \"goto NULL malloc(\";\n\
// delete value\n"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>();

        assert_eq!(
            findings,
            vec![
                ("cpp-cast".to_owned(), 2),
                ("cpp-unsafe-c-string".to_owned(), 8),
                ("cpp-unsafe-c-string".to_owned(), 9),
            ]
        );
    }

    #[test]
    fn reports_only_literal_object_like_macros_not_used_as_conditionals() {
        let sources = BTreeMap::from([(
            "constants.hpp".to_owned(),
            "#define FUNCTION(value) 1\n\
#define PARENTHESIZED (1)\n\
#define EMPTY // no value\n\
#define FEATURE 1\n\
#define VALUE 42\n\
#define NAME \"code-buster\"\n\
#define EXPRESSION value\n\
#define TRUTH true\n\
#ifdef FEATURE\n\
#endif\n"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-macro-constant")
            .collect::<Vec<_>>();

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
        assert_eq!(findings[0].message, "3 macro constants used in this file");
        assert_eq!(
            findings[0].related_files,
            ["constants.hpp:6", "constants.hpp:8"]
        );
    }

    #[test]
    fn recognizes_qt_parenting_transfers_custom_types_and_emscripten_regions() {
        let sources = BTreeMap::from([
            (
                "adapter.hpp".to_owned(),
                "class Adapter : public QObject {\n\
  Q_OBJECT\n\
};\n\
class DerivedAdapter : public Adapter {};\n\
class Unknown {};\n"
                    .to_owned(),
            ),
            (
                "window.cpp".to_owned(),
                "Adapter* adapter = new Adapter(parent);\n\
DerivedAdapter* derived = new DerivedAdapter(this);\n\
Unknown* unknown = new Unknown(parent);\n\
QLabel* label = new QLabel();\n\
setWidget(label);\n\
Widget* widget = new Widget();\n\
EM_JS(void, makeWidget, (), { Widget* hidden = new Widget(); });\n\
EM_ASM({\n\
  Widget* embedded = new Widget();\n\
});\n\
Widget* visible = new Widget();\n\
new (storage) Widget();\n"
                    .to_owned(),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-raw-owning-new")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>();

        assert_eq!(
            findings,
            vec![
                ("window.cpp".to_owned(), 3),
                ("window.cpp".to_owned(), 6),
                ("window.cpp".to_owned(), 11),
            ]
        );
    }

    #[test]
    fn inherits_virtual_destructor_safety_and_scans_complete_class_bodies() {
        let mut long_body = String::from("class Large {\npublic:\n  virtual void run();\n");
        for index in 0..90 {
            long_body.push_str(&format!("  int field{index};\n"));
        }
        long_body.push_str("  virtual ~Large();\n};\n");
        let sources = BTreeMap::from([
            (
                "interfaces.hpp".to_owned(),
                "class Safe {\n\
 public:\n\
  virtual void run();\n\
  virtual ~Safe();\n\
};\n\
class Child : public Safe {\n\
 public:\n\
  virtual void child();\n\
};\n\
class External : public std::streambuf {\n\
 public:\n\
  virtual void read();\n\
};\n\
class Bad {\n\
 public:\n\
  virtual void fail();\n\
};\n"
                    .to_owned(),
            ),
            ("large.hpp".to_owned(), long_body),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-virtual-no-destructor")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>();

        assert_eq!(findings, vec![("interfaces.hpp".to_owned(), 14)]);
    }

    #[test]
    fn excludes_ambiguous_headers_when_c_and_cpp_sources_are_mixed() {
        let sources = BTreeMap::from([
            ("legacy.c".to_owned(), "void* value = malloc(4);".to_owned()),
            ("shared.h".to_owned(), "void* value = malloc(4);".to_owned()),
            (
                "modern.cpp".to_owned(),
                "void* value = malloc(4);".to_owned(),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-malloc-free")
            .map(|finding| finding.path)
            .collect::<Vec<_>>();

        assert_eq!(findings, vec!["modern.cpp"]);
    }

    #[test]
    fn skips_incomplete_pattern_captures_without_changing_valid_findings() {
        let sources = BTreeMap::from([(
            "malformed.cpp".to_owned(),
            "int missing_cast = (int\n\
strcpy\n\
gets(buffer\n\
int value = (int)input;\n\
strcpy(output, input);\n\
gets(buffer);\n"
                .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        let findings = analyze(&context)
            .into_iter()
            .map(|finding| (finding.code, finding.line, finding.message))
            .collect::<Vec<_>>();

        assert_eq!(
            findings,
            vec![
                ("cpp-cast".to_owned(), 4, "C-style cast used".to_owned(),),
                (
                    "cpp-unsafe-c-string".to_owned(),
                    5,
                    "unsafe C string/buffer API used".to_owned(),
                ),
                (
                    "cpp-unsafe-c-string".to_owned(),
                    6,
                    "unsafe C string/buffer API used".to_owned(),
                ),
            ]
        );
    }
    #[test]
    fn reports_std_endl_only_inside_loops() {
        let sources = BTreeMap::from([(
            "stream.cpp".to_owned(),
            r#"void print(const std::vector<int>& values) {
    std::cout << "start" << std::endl;
    for (int value : values) {
        std::cout << value << std::endl;
    }
    while (ready()) {
        std::cout << next() << '\n';
    }
}"#
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);

        assert_eq!(
            analyze(&context)
                .into_iter()
                .filter(|finding| finding.code == "cpp-endl-in-loop")
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![4]
        );
    }

    #[test]
    fn reports_c_and_cpp_format_strings_command_execution_and_secrets_while_preserving_c_dialect_boundaries()
     {
        let sources = BTreeMap::from([(
            "legacy.c".to_owned(),
            "void run(char* dst, const char* input) {\n\
                   strcpy(dst, input);\n\
                   printf(input);\n\
                   printf(\"%s\", input);\n\
                   system(input);\n\
                   system(\"ls -la\");\n\
                   const char* api_secret = \"sk_live_9876543210abcdef\";\n\
                 }\n"
            .to_owned(),
        )]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let findings = analyze(&context)
            .into_iter()
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>();
        assert_eq!(
            findings,
            vec![
                ("cpp-unsafe-c-string".to_owned(), 2),
                ("c-format-string-nonliteral".to_owned(), 3),
                ("cpp-command-execution".to_owned(), 5),
                ("cpp-hardcoded-secret".to_owned(), 7),
            ]
        );
    }
}
