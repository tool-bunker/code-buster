use crate::dependency_graph::{
    javascript_binding_imports, mask_python_strings_and_comments, python_module_imports,
};
use crate::function_sources::mask_javascript_strings_and_comments;
use crate::trivial_wrappers::mask_comments_and_strings;
use crate::trivial_wrappers::source_language;
use regex::Regex;
use std::collections::BTreeSet;
use std::ops::Range;
use std::sync::LazyLock;

pub(super) fn java_excluded_lines(
    source: &str,
    source_path: &str,
) -> (BTreeSet<usize>, BTreeSet<usize>) {
    if !source_path.ends_with(".java") {
        return (BTreeSet::new(), BTreeSet::new());
    }
    let masked = mask_comments_and_strings(source);
    (
        matched_source_lines(
            &masked,
            JAVA_DIRECTIVE.find_iter(&masked).map(|m| m.range()),
        ),
        matched_source_lines(
            &masked,
            JAVA_OVERRIDE_ACCESSOR.find_iter(&masked).map(|m| m.range()),
        ),
    )
}

fn matched_source_lines(
    masked: &str,
    ranges: impl Iterator<Item = Range<usize>>,
) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    let mut line = 1;
    let mut offset = 0;
    for directive in ranges {
        line += masked[offset..directive.start]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let last = line
            + masked[directive.clone()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
        lines.extend(line..=last);
        line = last;
        offset = directive.end;
    }
    lines
}

fn whole_line(masked: &str, span: &Range<usize>) -> bool {
    let before = masked[..span.start].rsplit('\n').next().unwrap_or_default();
    let after = masked[span.end..].split('\n').next().unwrap_or_default();
    before.trim().is_empty() && matches!(after.trim(), "" | ";")
}

pub(super) fn script_declaration_lines(source: &str, source_path: &str) -> BTreeSet<usize> {
    match source_language(source_path) {
        Some("javascript" | "typescript") if source.contains("import") => {
            binding_import_lines(source)
        }
        None if source.contains("import")
            && source_path
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("svelte")) =>
        {
            svelte_import_lines(source)
        }
        Some("python") => python_declaration_lines(source),
        _ if source_path.ends_with(".pyw") => python_declaration_lines(source),
        _ => BTreeSet::new(),
    }
}

fn binding_import_lines(source: &str) -> BTreeSet<usize> {
    let code = mask_javascript_strings_and_comments(source);
    let ranges = javascript_binding_imports(source, &code).filter(|span| whole_line(&code, span));
    matched_source_lines(&code, ranges)
}

fn svelte_import_lines(source: &str) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    for script in crate::html_rules::component_scripts(source) {
        // The script slice excludes both tags. Keep any lines shared with markup.
        let start = script.as_ptr() as usize - source.as_ptr() as usize;
        let offset = source[..start].bytes().filter(|&b| b == b'\n').count();
        let last = script.bytes().filter(|&b| b == b'\n').count() + 1;
        lines.extend(
            binding_import_lines(script)
                .into_iter()
                .filter(|&line| line > 1 && line < last)
                .map(|line| offset + line),
        );
    }
    lines
}

fn python_declaration_lines(source: &str) -> BTreeSet<usize> {
    let masked = mask_python_strings_and_comments(source);
    let imports = python_module_imports(&masked).filter(|span| whole_line(&masked, span));
    let mut signatures = matched_source_lines(&masked, imports);
    let lines = masked.split('\n').collect::<Vec<_>>();
    let mut index = 0;
    while index < lines.len() {
        if !PYTHON_FUNCTION_DECLARATION.is_match(lines[index]) {
            index += 1;
            continue;
        }
        let mut depth = python_signature_depth(lines[index], 0);
        signatures.insert(index + 1);
        while depth > 0 && index + 1 < lines.len() {
            index += 1;
            signatures.insert(index + 1);
            depth = python_signature_depth(lines[index], depth);
        }
        index += 1;
    }
    for (index, line) in lines.iter().enumerate() {
        if PYTHON_ANNOTATION_DECLARATION.is_match(line) {
            signatures.insert(index + 1);
        }
    }
    signatures
}

pub(super) fn rust_declaration_lines(masked: &str) -> BTreeSet<usize> {
    let mut declarations = BTreeSet::new();
    let line_starts = std::iter::once(0)
        .chain(
            masked
                .bytes()
                .enumerate()
                .filter_map(|(offset, byte)| (byte == b'\n').then_some(offset + 1)),
        )
        .collect::<Vec<_>>();
    for item in RUST_DECLARATION.find_iter(masked) {
        let start = item.start();
        let Some(length) = rust_declaration_extent(&masked[start..], item.as_str().trim_start())
        else {
            continue;
        };
        let end = start + length;
        let tail = masked[end..].split('\n').next().unwrap_or_default().trim();
        if !tail.is_empty() && tail != ";" {
            continue;
        }
        let first_line = line_starts.partition_point(|offset| *offset <= start);
        let line_count = line_starts.partition_point(|offset| *offset < end) - first_line;
        declarations.extend(first_line..=first_line + line_count);
    }
    declarations
}

fn rust_declaration_extent(source: &str, prefix: &str) -> Option<usize> {
    let bytes = source.as_bytes();
    if prefix.starts_with('#') {
        let bracket = source.find('[')?;
        return rust_delimiter_extent(&bytes[bracket..], b'[', b']').map(|end| bracket + end);
    }
    let data = prefix.ends_with("use ")
        || ["struct ", "enum ", "union "]
            .iter()
            .any(|keyword| prefix.contains(keyword));
    let mut cursor = 0;
    while cursor < bytes.len() {
        match bytes[cursor] {
            b'(' | b'[' => {
                let closing = if bytes[cursor] == b'(' { b')' } else { b']' };
                cursor += rust_delimiter_extent(&bytes[cursor..], bytes[cursor], closing)?;
            }
            b'{' => {
                let length = if data {
                    rust_delimiter_extent(&bytes[cursor..], b'{', b'}')?
                } else {
                    1
                };
                return Some(cursor + length);
            }
            b';' => return Some(cursor + 1),
            _ => cursor += 1,
        }
    }
    None
}

fn rust_delimiter_extent(bytes: &[u8], opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in bytes.iter().copied().enumerate() {
        if byte == opening {
            depth += 1;
        } else if byte == closing {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(offset + 1);
            }
        }
    }
    None
}

fn python_signature_depth(line: &str, mut depth: usize) -> usize {
    for byte in line.bytes() {
        match byte {
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    depth
}

static JAVA_DIRECTIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:package|import(?:\s+static)?)\s+[A-Za-z_$][\w$]*(?:\s*\.\s*(?:[A-Za-z_$][\w$]*|\*))*\s*;[ \t]*\r?$").unwrap()
});

static JAVA_OVERRIDE_ACCESSOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*@(?:java\.lang\.)?Override\s+(?:(?:public|protected|final|synchronized|default)\s+)*[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*|<[^(){};]+>|\[\]|\?)*\s+(?:get|is|has)[A-Z_$][\w$]*\s*\(\s*\)\s*\{\s*return\s+(?:this\s*\.\s*)?[A-Za-z_$][\w$]*\s*;\s*\}[ \t]*\r?$").unwrap()
});

static PYTHON_FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]*(?:async[ \t]+)?def[ \t]+[A-Za-z_]\w*[ \t]*(?:\[[^]]+\])?[ \t]*\(")
        .expect("Python function declaration regex must compile")
});

static PYTHON_ANNOTATION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[ \t]+[A-Za-z_]\w*[ \t]*:[ \t]*[^=\s].*$")
        .expect("Python annotation declaration regex must compile")
});

static RUST_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:#!?\[|(?:pub(?:\([^)\n]*\))?[ \t]+)?(?:use[ \t]+|extern[ \t]+crate[ \t]+|(?:struct|enum|union)[ \t]+\w+|(?:(?:async|unsafe|const|extern)[ \t]+)*fn[ \t]+\w+))",
    )
    .expect("Rust declaration regex must compile")
});
