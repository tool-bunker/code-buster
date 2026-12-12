use std::fs;
use std::io::Write;
use std::path::{Component, Path};

use crate::options::PreviewOptions;
use crate::summary_command;
use crate::write_target::WriteTarget;

pub enum FixOutcome {
    Success,
    Empty,
}

pub fn execute(options: &PreviewOptions) -> Result<FixOutcome, String> {
    let canonical_root = options.root.canonicalize();
    let run = summary_command::analyze(options)?;
    if run.prepared.files.is_empty() && !options.allow_empty {
        eprintln!("no source files found (use --allow-empty to allow this)");
        return Ok(FixOutcome::Empty);
    }
    let root = Path::new(&run.prepared.root);
    let canonical_root = canonical_root
        .map_err(|error| format!("failed to resolve root {}: {error}", root.display()))?;
    let mut changed = Vec::new();
    for source_file in &run.prepared.files {
        let relative = Path::new(&source_file.path);
        let path = root.join(relative);
        let write_error = |error| format!("failed to write {}: {error}", path.display());
        let destination = selected_source(&path, &canonical_root, relative).map_err(write_error)?;
        let before = fs::read_to_string(destination.path())
            .map_err(|error| format!("failed to read {}: {error}", path.display()))?;
        let after = fixed_content_for_root(&before, &source_file.path, Some(root));
        if before == after {
            continue;
        }
        if !options.dry_run {
            destination
                .publish(|file| file.write_all(after.as_bytes()))
                .map_err(write_error)?;
        }
        changed.push(source_file.path.as_str());
    }
    for path in &changed {
        println!(
            "{} {path}",
            if options.dry_run {
                "would fix"
            } else {
                "fixed"
            }
        );
    }
    if changed.is_empty() {
        println!("no safe fixes needed");
    } else {
        println!(
            "{} file(s) {}",
            changed.len(),
            if options.dry_run {
                "would change"
            } else {
                "changed"
            }
        );
    }
    Ok(FixOutcome::Success)
}

fn selected_source<'a>(
    path: &'a Path,
    canonical_root: &Path,
    relative: &Path,
) -> std::io::Result<WriteTarget<'a>> {
    if relative
        .components()
        .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(std::io::Error::other("invalid repository source path"));
    }
    let parent = relative
        .parent()
        .ok_or_else(|| std::io::Error::other("invalid repository source path"))?;
    WriteTarget::source(path, &canonical_root.join(parent))
}

#[cfg(test)]
pub(crate) fn fixed_content(source: &str, path: &str) -> String {
    fixed_content_for_root(source, path, None)
}

pub(crate) fn fixed_content_for_root(source: &str, path: &str, root: Option<&Path>) -> String {
    let newline = if source.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let has_final_newline = source.ends_with(newline);
    let mut lines = source.split(newline).collect::<Vec<_>>();
    if has_final_newline {
        lines.pop();
    }
    let replace_tabs =
        !path.to_ascii_lowercase().ends_with(".go") && !editorconfig_prefers_tabs(path, root);
    let indent_spaces = " ".repeat(indent_width(path, root));
    let mut multiline_delimiter = None;
    let mut output = Vec::with_capacity(lines.len());
    for raw_line in lines {
        let plan = line_fix_policy(raw_line, multiline_delimiter, replace_tabs);
        let (line, next_delimiter) = apply_line_fixes(
            raw_line.to_owned(),
            plan,
            multiline_delimiter,
            &indent_spaces,
        );
        output.push(line);
        multiline_delimiter = next_delimiter;
    }
    let mut result = output.join(newline);
    if has_final_newline {
        result.push_str(newline);
    }
    result
}

#[derive(Clone, Copy, Default)]
struct FixCandidates {
    indentation_end: Option<usize>,
    trim_trailing_whitespace: bool,
}

#[derive(Clone, Copy)]
enum DelimiterPolicy {
    Preserve,
    Detect,
    Clear,
}

#[derive(Clone, Copy)]
struct LineFixPlan {
    candidates: FixCandidates,
    delimiter_policy: DelimiterPolicy,
}

fn select_fix_candidates(line: &str, replace_tabs: bool) -> FixCandidates {
    let indentation = indentation_end(line);
    FixCandidates {
        indentation_end: (replace_tabs && line.as_bytes()[..indentation].contains(&b'\t'))
            .then_some(indentation),
        trim_trailing_whitespace: true,
    }
}

fn line_fix_policy(
    line: &str,
    multiline_delimiter: Option<&'static str>,
    replace_tabs: bool,
) -> LineFixPlan {
    match multiline_delimiter {
        None => LineFixPlan {
            candidates: select_fix_candidates(line, replace_tabs),
            delimiter_policy: DelimiterPolicy::Detect,
        },
        Some(delimiter) if line.contains(delimiter) => LineFixPlan {
            candidates: FixCandidates {
                trim_trailing_whitespace: true,
                ..FixCandidates::default()
            },
            delimiter_policy: DelimiterPolicy::Clear,
        },
        Some(_) => LineFixPlan {
            candidates: FixCandidates::default(),
            delimiter_policy: DelimiterPolicy::Preserve,
        },
    }
}

fn apply_line_fixes(
    mut line: String,
    plan: LineFixPlan,
    multiline_delimiter: Option<&'static str>,
    indent_spaces: &str,
) -> (String, Option<&'static str>) {
    if let Some(indentation) = plan.candidates.indentation_end {
        let prefix = line[..indentation].replace('\t', indent_spaces);
        line.replace_range(..indentation, &prefix);
    }
    if plan.candidates.trim_trailing_whitespace {
        trim_trailing_whitespace(&mut line);
    }
    let next_delimiter = match plan.delimiter_policy {
        DelimiterPolicy::Preserve => multiline_delimiter,
        DelimiterPolicy::Detect => opening_delimiter(&line),
        DelimiterPolicy::Clear => None,
    };
    (line, next_delimiter)
}

fn indent_width(path: &str, root: Option<&Path>) -> usize {
    if let Some(width) = root
        .and_then(|root| crate::layout_rules::editor_config_indent_size(path, root))
        .filter(|width| (1..=8).contains(width))
    {
        return width;
    }
    let lower = path.to_ascii_lowercase();
    if lower.ends_with(".py")
        || lower.ends_with(".rs")
        || lower.ends_with(".cs")
        || lower.ends_with(".java")
        || lower.ends_with(".mojo")
        || lower.ends_with(".odin")
    {
        4
    } else {
        2
    }
}

fn editorconfig_prefers_tabs(path: &str, root: Option<&Path>) -> bool {
    root.and_then(|root| crate::layout_rules::editor_config_indent_style(path, root))
        .is_some_and(|style| style.eq_ignore_ascii_case("tab"))
}

fn indentation_end(line: &str) -> usize {
    line.bytes()
        .take_while(|byte| matches!(byte, b' ' | b'\t'))
        .count()
}

fn trim_trailing_whitespace(line: &mut String) {
    let trimmed = line.trim_end_matches([' ', '\t']).len();
    line.truncate(trimmed);
}

fn opening_delimiter(line: &str) -> Option<&'static str> {
    let double_index = line.find("\"\"\"");
    let single_index = line.find("'''");
    let delimiter = match (double_index, single_index) {
        (None, None) => return None,
        (Some(_), None) => "\"\"\"",
        (None, Some(_)) => "'''",
        (Some(double), Some(single)) if double < single => "\"\"\"",
        (Some(_), Some(_)) => "'''",
    };
    (line.matches(delimiter).count() % 2 == 1).then_some(delimiter)
}

#[cfg(test)]
mod tests {
    use super::fixed_content;

    #[test]
    fn fixes_only_safe_whitespace_outside_dart_multiline_strings() {
        let source =
            "\tvoid main() { print(\"left\\tmiddle\"); }  \nfinal text = '''\n\tkeep  \n''';  \n";
        assert_eq!(
            fixed_content(source, "lib/main.dart"),
            "  void main() { print(\"left\\tmiddle\"); }\nfinal text = '''\n\tkeep  \n''';\n"
        );
    }

    #[test]
    fn preserves_nim_import_targets_and_crlf_when_trimming_whitespace() {
        let source =
            "import os, json  \r\nfrom tables import Table # local table  \r\nimport std/sets\r\n";
        assert_eq!(
            fixed_content(source, "main.nim"),
            "import os, json\r\nfrom tables import Table # local table\r\nimport std/sets\r\n"
        );
    }

    #[test]
    fn preserves_go_tabs_and_normalizes_rust_indentation() {
        assert_eq!(
            fixed_content("\tfunc main() {}  \n", "main.go"),
            "\tfunc main() {}\n"
        );
        assert_eq!(
            fixed_content("\tfn main() {}  \n", "src/main.rs"),
            "    fn main() {}\n"
        );
    }
}
