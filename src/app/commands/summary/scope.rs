use std::collections::BTreeSet;
use std::path::Path;

use super::preparation::Scan;
use crate::discovery::deleted_workflows;
use crate::findings::Finding;
use crate::github_actions_rules::local_targets;
use crate::model::analysis::PreparedPreview;

pub(super) fn retain_review_scope(
    findings: &mut Vec<Finding>,
    scan: &Scan<'_>,
    base: &str,
) -> Result<(), String> {
    let prepared = &scan.selected;
    let deleted = if findings
        .iter()
        .any(|finding| finding.code == local_targets::RULE)
    {
        deleted_workflows(Path::new(&prepared.root), base)?
    } else {
        Vec::new()
    };
    let deleted = deleted
        .split(|byte| *byte == 0)
        .filter_map(|path| std::str::from_utf8(path).ok())
        .filter(|path| !path.is_empty())
        .collect::<BTreeSet<_>>();
    findings.retain_mut(|finding| {
        if finding.code == local_targets::RULE
            && finding
                .related_files
                .iter()
                .any(|target| deleted.contains(target.as_str()))
        {
            return true;
        }
        in_review_scope(&finding.path, finding.line, finding.end_line, prepared)
            || match finding.code.as_str() {
                "large-file" => crossed_file_limit(&finding.path, scan),
                "near-duplicate-function"
                | "duplicate-block"
                | "repeated-condition"
                | "goto-statement" => select_changed_match(finding, prepared),
                _ => false,
            }
    });
    Ok(())
}

// The finding is anchored at line one for baselines and suppressions. The
// extra evidence in a diff is a transition across the configured limit.
fn crossed_file_limit(path: &str, scan: &Scan<'_>) -> bool {
    let prepared = &scan.selected;
    let limit = prepared.config.max_file_lines;
    limit > 0
        && in_review_scope(path, 1, usize::MAX, prepared)
        && scan
            .base_sources
            .get(path)
            .is_some_and(|source| source.lines().count() as i64 <= limit)
}

// Only groups whose related locations are equivalent occurrences can move.
// Other rules may point to dependencies or supporting evidence instead.
fn select_changed_match(finding: &mut Finding, prepared: &PreparedPreview) -> bool {
    for related in &mut finding.related_files {
        let Some((path, start, end)) = occurrence_location(related) else {
            continue;
        };
        if !in_review_scope(path, start, end, prepared) {
            continue;
        }
        let original = if matches!(
            finding.code.as_str(),
            "near-duplicate-function" | "duplicate-block"
        ) {
            format!("{}:{}-{}", finding.path, finding.line, finding.end_line)
        } else {
            format!("{}:{}", finding.path, finding.line)
        };
        if let Some(snippet) = changed_snippet(&finding.code, prepared, path, start, end) {
            finding.snippet = snippet;
        }
        finding.path = path.to_owned();
        finding.line = start;
        finding.end_line = end;
        *related = original;
        return true;
    }
    false
}

// Exact duplicates share a normalized snippet. Renamed functions and
// conditions need the text of the selected occurrence.
fn changed_snippet(
    code: &str,
    prepared: &PreparedPreview,
    path: &str,
    start: usize,
    end: usize,
) -> Option<String> {
    let mut lines = prepared.sources.get(path)?.lines().skip(start - 1);
    match code {
        "near-duplicate-function" => Some(
            lines
                .take((end - start + 1).min(3))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        "repeated-condition" => Some(crate::duplication::conditions::condition_source(
            lines.next()?.trim(),
        )),
        _ => None,
    }
}

fn occurrence_location(location: &str) -> Option<(&str, usize, usize)> {
    let (path, range) = location.rsplit_once(':')?;
    let (start, end) = range.split_once('-').unwrap_or((range, range));
    let (start, end) = (start.parse().ok()?, end.parse().ok()?);
    (start > 0 && start <= end).then_some((path, start, end))
}

fn in_review_scope(path: &str, start: usize, end: usize, prepared: &PreparedPreview) -> bool {
    if !prepared.changed_paths.contains(path) {
        return false;
    }
    if !prepared.config.changed_lines {
        return true;
    }
    prepared
        .changed_line_ranges
        .get(path)
        .is_some_and(|ranges| {
            ranges
                .iter()
                .any(|range| start <= range.end && end.max(start) >= range.start)
        })
}
