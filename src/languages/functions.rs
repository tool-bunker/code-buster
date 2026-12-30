use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::generic_rules::mask_inactive_preprocessor_branches;
use crate::languages::dart::attached_declaration_line;
use crate::languages::dart::comments::mask_comments_preserving_strings;
use crate::languages::line_at;
use crate::rust_rules::function_lexical_facts;
use crate::trivial_wrappers::{mask_comments_and_strings, matching_delimiter};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FunctionSource {
    pub path: String,
    pub name: String,
    pub line: usize,
    pub end_line: usize,
    pub contract_signature: bool,
    pub source: String,
}

pub fn extract(sources: &BTreeMap<String, String>) -> Vec<FunctionSource> {
    extract_with_rust(sources, |path, source| {
        let (masked, tests) = function_lexical_facts(source);
        rust_functions(path, source, &masked, &tests)
    })
}

pub(crate) fn extract_in_context(
    context: &crate::source_analysis_context::SourceAnalysisContext<'_>,
) -> Vec<FunctionSource> {
    extract_with_rust(context.sources(), |path, source| {
        let (masked, tests) = context.rust_facts(path);
        rust_functions(path, source, masked, tests)
    })
}

fn extract_with_rust(
    sources: &BTreeMap<String, String>,
    rust: impl Fn(&str, &str) -> Vec<FunctionSource>,
) -> Vec<FunctionSource> {
    let mut groups: [Vec<FunctionSource>; SourceFamily::Rust as usize + 1] = Default::default();
    let cpp_stringifiers =
        std::cell::LazyCell::new(|| cpp_stringifier_pattern(sources.values().map(String::as_str)));
    for (path, source) in sources {
        let extension = Path::new(path)
            .extension()
            .and_then(|value| value.to_str())
            .unwrap_or_default();
        let folded;
        let extension = if extension.bytes().any(|byte| byte.is_ascii_uppercase()) {
            folded = extension.to_ascii_lowercase();
            &folded
        } else {
            extension
        };
        let Some(family) = SourceFamily::from_extension(extension) else {
            continue;
        };
        let mut functions =
            family.extract(path, source, extension, &rust, || cpp_stringifiers.as_ref());
        functions.sort_by(|left, right| {
            left.line
                .cmp(&right.line)
                .then_with(|| left.name.cmp(&right.name))
        });
        groups[family as usize].append(&mut functions);
    }
    let mut result = Vec::with_capacity(groups.iter().map(Vec::len).sum());
    for group in groups {
        result.extend(group);
    }
    result
}

// C-family extraction uses stringifying macros from other files.
pub(crate) fn extraction_depends_on_project(path: &str) -> bool {
    let extension = Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or_default();
    matches!(
        SourceFamily::from_extension(&extension.to_ascii_lowercase()),
        Some(SourceFamily::Cpp)
    )
}

// Declaration order is the legacy sort order across language families.
#[derive(Clone, Copy)]
enum SourceFamily {
    Cpp,
    CSharp,
    Dart,
    Go,
    Java,
    JavaScript,
    Nim,
    Mojo,
    Wren,
    Python,
    Rust,
}

impl SourceFamily {
    fn from_extension(extension: &str) -> Option<Self> {
        // Function extractors need not support every extension discovery knows.
        // Keep this table sorted by extension for binary lookup.
        const FAMILIES: &[(&str, SourceFamily)] = &[
            ("c", SourceFamily::Cpp),
            ("cc", SourceFamily::Cpp),
            ("cjs", SourceFamily::JavaScript),
            ("cpp", SourceFamily::Cpp),
            ("cs", SourceFamily::CSharp),
            ("cts", SourceFamily::JavaScript),
            ("cxx", SourceFamily::Cpp),
            ("dart", SourceFamily::Dart),
            ("go", SourceFamily::Go),
            ("h", SourceFamily::Cpp),
            ("hh", SourceFamily::Cpp),
            ("hpp", SourceFamily::Cpp),
            ("java", SourceFamily::Java),
            ("js", SourceFamily::JavaScript),
            ("jsx", SourceFamily::JavaScript),
            ("m", SourceFamily::Cpp),
            ("mjs", SourceFamily::JavaScript),
            ("mm", SourceFamily::Cpp),
            ("mojo", SourceFamily::Mojo),
            ("mts", SourceFamily::JavaScript),
            ("nim", SourceFamily::Nim),
            ("nims", SourceFamily::Nim),
            ("py", SourceFamily::Python),
            ("rs", SourceFamily::Rust),
            ("ts", SourceFamily::JavaScript),
            ("tsx", SourceFamily::JavaScript),
            ("wren", SourceFamily::Wren),
        ];
        FAMILIES
            .binary_search_by_key(&extension, |&(extension, _)| extension)
            .ok()
            .map(|index| FAMILIES[index].1)
    }

    fn extract<'a>(
        self,
        path: &str,
        source: &str,
        extension: &str,
        rust: impl Fn(&str, &str) -> Vec<FunctionSource>,
        cpp_stringifiers: impl FnOnce() -> Option<&'a Regex>,
    ) -> Vec<FunctionSource> {
        match self {
            Self::Cpp => cpp_functions(path, source, cpp_stringifiers()),
            Self::CSharp => csharp_functions(path, source),
            Self::Dart => dart_functions(path, source),
            Self::Go => go_functions(path, source),
            Self::Java => java_functions(path, source),
            Self::JavaScript => javascript_functions(path, source),
            Self::Nim | Self::Mojo | Self::Python => indentation_functions(path, source, extension),
            Self::Wren => brace_functions(path, source, &[&BRACE_METHOD]),
            Self::Rust => rust(path, source),
        }
    }
}

#[derive(Clone, Copy)]
enum BraceScanState {
    Code,
    LineComment,
    BlockComment,
    Quote(u8),
}

enum BraceScanTransition {
    Advance(usize),
    Opening,
    Closing,
}

impl BraceScanState {
    fn transition(&mut self, byte: u8, next: Option<u8>) -> BraceScanTransition {
        match *self {
            Self::Code => self.code_transition(byte, next),
            Self::LineComment => self.line_comment_transition(byte),
            Self::BlockComment => self.block_comment_transition(byte, next),
            Self::Quote(delimiter) => self.quote_transition(byte, delimiter),
        }
    }

    fn line_comment_transition(&mut self, byte: u8) -> BraceScanTransition {
        if byte == b'\n' {
            *self = Self::Code;
        }
        BraceScanTransition::Advance(1)
    }

    fn block_comment_transition(&mut self, byte: u8, next: Option<u8>) -> BraceScanTransition {
        if byte == b'*' && next == Some(b'/') {
            *self = Self::Code;
            BraceScanTransition::Advance(2)
        } else {
            BraceScanTransition::Advance(1)
        }
    }

    fn quote_transition(&mut self, byte: u8, delimiter: u8) -> BraceScanTransition {
        if byte == b'\\' {
            return BraceScanTransition::Advance(2);
        }
        if byte == delimiter {
            *self = Self::Code;
        }
        BraceScanTransition::Advance(1)
    }

    fn code_transition(&mut self, byte: u8, next: Option<u8>) -> BraceScanTransition {
        match (byte, next) {
            (b'/', Some(b'/')) => {
                *self = Self::LineComment;
                BraceScanTransition::Advance(2)
            }
            (b'/', Some(b'*')) => {
                *self = Self::BlockComment;
                BraceScanTransition::Advance(2)
            }
            (delimiter @ (b'\'' | b'"' | b'`'), _) => {
                *self = Self::Quote(delimiter);
                BraceScanTransition::Advance(1)
            }
            (b'{', _) => BraceScanTransition::Opening,
            (b'}', _) => BraceScanTransition::Closing,
            _ => BraceScanTransition::Advance(1),
        }
    }
}

fn matching_brace(source: &str, opening: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut depth = 0usize;
    let mut index = opening;
    let mut state = BraceScanState::Code;

    while index < bytes.len() {
        let transition = state.transition(bytes[index], bytes.get(index + 1).copied());
        match transition {
            BraceScanTransition::Advance(width) => index += width,
            BraceScanTransition::Opening => {
                depth += 1;
                index += 1;
            }
            BraceScanTransition::Closing => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(index);
                }
                index += 1;
            }
        }
    }
    None
}

fn indent(line: &str, nim_tabs: bool) -> usize {
    line.bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .map(|byte| if nim_tabs && byte == b'\t' { 2 } else { 1 })
        .sum()
}

fn is_control_keyword(value: &str) -> bool {
    matches!(
        value,
        "if" | "for"
            | "foreach"
            | "while"
            | "switch"
            | "catch"
            | "try"
            | "using"
            | "lock"
            | "synchronized"
            | "final"
            | "var"
            | "const"
    )
}

include!("function_sources/brace.rs");
include!("function_sources/cpp.rs");
include!("function_sources/dart.rs");
include!("function_sources/go.rs");
include!("function_sources/indentation.rs");
#[path = "function_sources/javascript_scanner.rs"]
mod javascript_scanner;
use javascript_scanner::is_javascript_identifier_byte;
pub(crate) use javascript_scanner::{
    JSX_NAME, javascript_braced_expression_end, javascript_function_syntax,
    javascript_regex_literal_end, javascript_string_end, javascript_string_text,
    mask_javascript_strings_and_comments, mask_javascript_strings_and_comments_with_interpolations,
    visit_javascript_comments,
};
include!("function_sources/javascript.rs");
#[path = "function_sources/rust_quote.rs"]
mod rust_quote;
include!("function_sources/rust.rs");

include!("function_sources/tests.rs");
