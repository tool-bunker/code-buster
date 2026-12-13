use super::{State, contains_identifier};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

fn track_archive_assignments(state: &mut State<'_>, index: usize, code: &str) {
    if let Some(assignment) = ARCHIVE_ASSIGNMENT.captures(code) {
        let variable = assignment[1].to_owned();
        let expression = &assignment[2];
        if contains_archive_entry_path(expression)
            || state
                .archive_path_variables
                .iter()
                .any(|name| contains_identifier(expression, name))
        {
            state.archive_path_variables.insert(variable);
        }
    }
    for variable in state.archive_path_variables.clone() {
        if !code.contains(&format!("{variable}.StartsWith")) {
            continue;
        }
        let end = state.lines.len().min(index + 5);
        let guard = state.lines[index..end].join("\n");
        if RETURN_OR_THROW.is_match(&guard) {
            state.validated_archive_path_variables.insert(variable);
        }
    }
}

pub(super) fn track_archive_paths(state: &mut State<'_>, index: usize, code: &str) {
    track_archive_assignments(state, index, code);
    let extraction = ARCHIVE_EXTRACTION.captures(code);
    let Some(extraction) = extraction else {
        return;
    };
    let Some(whole) = extraction.get(0) else {
        return;
    };
    let direct = code.contains(".ExtractToFile");
    let wrapper = extraction.get(1).map(|matched| matched.as_str());
    if !direct && wrapper.is_none_or(|wrapper| !state.archive_extraction_wrappers.contains(wrapper))
    {
        return;
    }
    let destination = &code[whole.end()..];
    let direct_entry_path = contains_archive_entry_path(destination);
    let tainted = state
        .archive_path_variables
        .iter()
        .find(|name| contains_identifier(destination, name))
        .cloned();
    if !direct_entry_path && tainted.is_none() {
        return;
    }
    if tainted
        .as_ref()
        .is_some_and(|name| state.validated_archive_path_variables.contains(name))
    {
        return;
    }
    state.add(
        "cs-archive-path-traversal",
        index,
        "archive entry path reaches extraction without a containment check",
        false,
    );
}

fn contains_archive_entry_path(expression: &str) -> bool {
    ARCHIVE_ENTRY_PATH.is_match(expression)
}

pub(super) fn find_archive_extraction_wrappers(lines: &[&str]) -> BTreeSet<String> {
    let mut wrappers = BTreeSet::new();
    for (index, line) in lines.iter().enumerate() {
        let Some(declaration) = ARCHIVE_WRAPPER_DECLARATION.captures(line) else {
            continue;
        };
        if line.trim().ends_with(';') {
            continue;
        }
        if lines[index..lines.len().min(index + 40)]
            .iter()
            .any(|line| line.contains(".ExtractToFile("))
        {
            wrappers.insert(declaration[1].to_owned());
        }
    }
    wrappers
}

static ARCHIVE_ASSIGNMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:var|string)\s+([A-Za-z_]\w*)\s*=\s*(.+?);?$").unwrap());

static ARCHIVE_ENTRY_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*\.FullName\b").unwrap());

static RETURN_OR_THROW: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:throw|return)\b").unwrap());

static ARCHIVE_WRAPPER_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:(?:public|protected|internal|private|static|async)\s+)+[A-Za-z_][\w<>\[\]?,.]*\s+([A-Za-z_]\w*)\s*\(",
    )
    .unwrap()
});

static ARCHIVE_EXTRACTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.ExtractToFile\s*\(|\b([A-Za-z_]\w*)\s*\(").unwrap());
