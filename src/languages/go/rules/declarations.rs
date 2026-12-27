use super::lexical::{GoStructureState, go_structure};
use crate::trivial_wrappers::matching_delimiter;
use regex::Regex;
use std::sync::LazyLock;

pub(crate) fn top_level_declarations(
    structure: &str,
) -> impl Iterator<Item = (&str, usize, usize)> {
    let mut scanned = 0;
    let mut depth = 0isize;
    let mut line = 1;
    DECLARATION
        .find_iter(structure)
        .filter_map(move |declaration| {
            for byte in &structure.as_bytes()[scanned..declaration.start()] {
                depth += delimiter_depth(*byte);
                line += usize::from(*byte == b'\n');
            }
            scanned = declaration.end();
            (depth == 0).then_some((declaration.as_str(), scanned, line))
        })
}

pub(super) fn delimiter_depth(byte: u8) -> isize {
    match byte {
        b'{' | b'(' | b'[' => 1,
        b'}' | b')' | b']' => -1,
        _ => 0,
    }
}

static DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:package|import|type|var|const|func)\b").unwrap());

pub(super) struct ImportSpec<'a, 'b> {
    pub(super) alias: &'b str,
    pub(super) path: &'a str,
    offset: usize,
}

pub(crate) fn import_paths(source: &str) -> Vec<(&str, usize)> {
    let structure = go_structure(source);
    let mut paths = Vec::new();
    for (kind, end, _) in top_level_declarations(&structure) {
        if kind == "import" {
            paths.extend(
                import_specs(source, &structure, end)
                    .into_iter()
                    .map(|spec| (spec.path, spec.offset)),
            );
        }
    }
    paths
}

pub(super) fn import_specs<'a, 'b>(
    source: &'a str,
    structure: &'b str,
    end: usize,
) -> Vec<ImportSpec<'a, 'b>> {
    let suffix = &structure[end..];
    let start = end + suffix.len() - suffix.trim_start().len();
    let grouped = structure.as_bytes().get(start) == Some(&b'(');
    let range = if grouped {
        let Some(close) = matching_delimiter(structure, start, b'(', b')') else {
            return Vec::new();
        };
        start + 1..close
    } else {
        // A single import ends at its first literal, even across a block comment.
        end..source.len()
    };
    let base = range.start;
    let source = &source[range.clone()];
    let structure = &structure[range];
    let mut bindings = Vec::new();
    let mut state = GoStructureState::Code;
    let mut scratch = Vec::with_capacity(2);
    let mut index = 0;
    let mut spec_start = 0;
    let mut literal_start = None;
    while index < source.len() {
        if matches!(state, GoStructureState::Code)
            && matches!(source.as_bytes()[index], b'"' | b'`')
        {
            literal_start = Some(index);
        }
        state = state.mask_next(source.as_bytes(), &mut index, &mut scratch);
        scratch.clear();
        if !matches!(state, GoStructureState::Code) {
            continue;
        }
        let Some(start) = literal_start.take() else {
            continue;
        };
        let path = &source[start + 1..index - 1];
        let alias = structure[spec_start..start]
            .trim()
            .trim_start_matches(';')
            .trim();
        bindings.push(ImportSpec {
            alias,
            path,
            offset: base + start,
        });
        spec_start = index;
        if !grouped {
            break;
        }
    }
    bindings
}
