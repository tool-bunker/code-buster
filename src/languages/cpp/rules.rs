mod lexical;
mod ownership;
mod security;
#[cfg(test)]
mod tests;

pub(crate) use lexical::mask_cpp_source_non_code;
use lexical::mask_non_code;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::line_at;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let cpp_sources = sources_compiled_as_cpp(context.sources());
    let mut findings = Vec::new();
    if !cpp_sources.is_empty() {
        findings.extend(source_pattern_findings(&cpp_sources));
        findings.extend(macro_constants(&cpp_sources));
        findings.extend(endl_in_loops(&cpp_sources));
        findings.extend(ownership::raw_owning_new(&cpp_sources));
        findings.extend(ownership::virtual_without_destructor(&cpp_sources));
    }
    let c_family_sources = sources_compiled_as_c_family(context.sources());
    if !c_family_sources.is_empty() {
        findings.extend(security::analyze(&c_family_sources, &cpp_sources));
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
                .map(|matched| line_at(code, matched.start()))
                .collect(),
        ),
        (
            "cpp-reinterpret-cast",
            "reinterpret_cast",
            REINTERPRET_CAST
                .find_iter(code)
                .map(|matched| line_at(code, matched.start()))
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
        lines.insert(line_at(code, offset + reference));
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
            line_at(code, call.start()),
            "memset used for zero-initialization",
        ));
    }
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
                        line_at(&code, offset),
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

static CPP_LOOP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:(?:for|while)\s*\([^{}]*\)|do)\s*\{").unwrap());
static CPP_ENDL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bstd\s*::\s*endl\b").unwrap());
static USING_NAMESPACE_STD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*using namespace std;\s*$").unwrap());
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
