pub(crate) mod conditions;
mod dart;
mod declarations;
mod exclusions;
mod lua;
mod normalization;

#[cfg(test)]
mod tests;

use super::{is_localization_path, standalone_template_scope};
use crate::findings::{Finding, Severity};
use crate::function_sources::ambient_declaration_module;
use crate::source_analysis_context::SourceAnalysisContext;
use exclusions::{
    historical_sql, mechanical_shell_completion, mostly_case_labels, mostly_literal_data,
    mutually_exclusive_go_builds, rust_trait_delegation,
};
use normalization::normalized_lines;
use regex::Regex;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet, hash_map::Entry};
use std::hash::{BuildHasher, Hash, Hasher};
use std::path::Path;
use std::sync::LazyLock;

const MAX_GROUPS: usize = 50;
const MAX_OCCURRENCES_PER_GROUP: usize = 32;

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
struct Location<'a> {
    path: &'a str,
    line: usize,
    index: usize,
}

#[derive(Clone, Debug)]
struct NormalizedLine<'a> {
    number: usize,
    text: Cow<'a, str>,
    declaration: bool,
}

#[derive(Clone, Debug)]
struct DuplicateSpan<'a> {
    path: &'a str,
    start_line: usize,
    end_line: usize,
    start_index: usize,
    end_index: usize,
}

#[derive(Clone, Copy, Debug)]
struct LineRange {
    start: usize,
    end: usize,
}

pub fn exact_group_count(sources: &BTreeMap<String, String>, min_lines: i64) -> usize {
    exact_duplicates(&SourceAnalysisContext::unmasked(sources), min_lines, false).0
}

pub fn exact_findings(context: &SourceAnalysisContext<'_>, min_lines: i64) -> Vec<Finding> {
    exact_duplicates(context, min_lines, true).1
}

fn exact_duplicates(
    context: &SourceAnalysisContext<'_>,
    min_lines: i64,
    collect_findings: bool,
) -> (usize, Vec<Finding>) {
    let window = min_lines.max(3) as usize;
    let sources = context.sources();
    let normalized_by_path = normalize_duplicate_sources(context);
    let occurrences = collect_duplicate_windows(&normalized_by_path, window);
    let candidates = ordered_duplicate_candidates(occurrences);
    let mut occupied: BTreeMap<&str, Vec<LineRange>> = BTreeMap::new();
    let mut groups = 0;
    let mut findings = Vec::new();

    for (_, candidate_key, candidate_locations) in candidates {
        if groups >= MAX_GROUPS {
            break;
        }
        let Some(locations) = select_duplicate_locations(
            candidate_locations,
            window,
            sources,
            &normalized_by_path,
            &occupied,
        ) else {
            continue;
        };
        let (backward, forward) =
            duplicate_span_extensions(&locations, window, &normalized_by_path);
        let spans = duplicate_spans(&locations, window, backward, forward, &normalized_by_path);
        if spans_overlap_each_other(&spans) || spans_overlap_occupied(&spans, &occupied) {
            continue;
        }
        let first = &spans[0];
        let maximal = &normalized_by_path[first.path][first.start_index..=first.end_index];
        if maximal.iter().all(|line| line.declaration) {
            continue;
        }
        let maximal_lines = maximal
            .iter()
            .map(|line| line.text.as_ref())
            .collect::<Vec<_>>();
        if mostly_literal_data(&maximal_lines)
            || mostly_case_labels(&maximal_lines)
            || rust_trait_delegation(&maximal_lines)
        {
            continue;
        }
        groups += 1;
        if collect_findings {
            findings.push(duplicate_finding(
                candidate_key.language_key,
                &spans,
                &maximal_lines,
            ));
        }
        occupy_duplicate_spans(spans, &mut occupied);
    }
    (groups, findings)
}

struct DuplicateOccurrence<'a> {
    insertion_order: usize,
    first: Location<'a>,
    additional_locations: Vec<Location<'a>>,
}

#[derive(Clone, Copy)]
struct DuplicateWindow<'a> {
    language_key: Option<&'a str>,
    scope: &'a str,
    lines: &'a [NormalizedLine<'a>],
    // Index-local hash; collisions still require exact normalized-text equality.
    content_hash: u64,
}

impl PartialEq for DuplicateWindow<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.content_hash == other.content_hash
            && self.language_key == other.language_key
            && self.scope == other.scope
            && self.lines.len() == other.lines.len()
            && self
                .lines
                .iter()
                .zip(other.lines)
                .all(|(left, right)| left.text == right.text)
    }
}

impl Eq for DuplicateWindow<'_> {}

impl Hash for DuplicateWindow<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.language_key.hash(state);
        self.scope.hash(state);
        self.lines.len().hash(state);
        self.content_hash.hash(state);
    }
}

type DuplicateOccurrences<'a> = HashMap<DuplicateWindow<'a>, DuplicateOccurrence<'a>>;
type NormalizedSources<'a> = BTreeMap<&'a str, Vec<NormalizedLine<'a>>>;

fn normalize_duplicate_sources<'a>(
    context: &'a SourceAnalysisContext<'_>,
) -> NormalizedSources<'a> {
    context
        .sources()
        .iter()
        .filter(|(path, source)| {
            !historical_sql(path)
                && !mechanical_shell_completion(path, source)
                && !ambient_declaration_module(path)
        })
        .map(|(path, source)| (path.as_str(), normalized_lines(source, path, context)))
        .collect()
}

fn collect_duplicate_windows<'a>(
    normalized_by_path: &'a NormalizedSources<'_>,
    window: usize,
) -> DuplicateOccurrences<'a> {
    let mut occurrences = HashMap::new();
    let mut hashes = Vec::new();
    let files = normalized_by_path
        .iter()
        .filter(|(_, lines)| lines.len() >= window);
    for (_, lines) in files.clone() {
        let line_hashes = lines
            .iter()
            .map(|line| occurrences.hasher().hash_one(&line.text))
            .collect::<Vec<_>>();
        hashes.extend(window_hashes(&line_hashes, window));
    }
    let counts = window_counts(&hashes);
    let mut remaining = hashes.as_slice();
    for (&path, lines) in files {
        let (file_hashes, rest) = remaining.split_at(lines.len() - window + 1);
        remaining = rest;
        let language_key = duplicate_language_key(path);
        let scope = if is_localization_path(path) {
            path
        } else {
            standalone_template_scope(path)
        };
        for (start, &content_hash) in file_hashes.iter().enumerate() {
            if counts[content_hash as usize & (counts.len() - 1)] == 1 {
                continue;
            }
            let lines = &lines[start..start + window];
            let key = DuplicateWindow {
                language_key,
                scope,
                lines,
                content_hash,
            };
            record_window(&mut occurrences, key, path, start);
        }
    }
    occurrences
}

fn record_window<'a>(
    occurrences: &mut DuplicateOccurrences<'a>,
    key: DuplicateWindow<'a>,
    path: &'a str,
    index: usize,
) {
    let insertion_order = occurrences.len();
    let location = Location {
        path,
        line: key.lines[0].number,
        index,
    };
    match occurrences.entry(key) {
        Entry::Vacant(entry) => {
            entry.insert(DuplicateOccurrence {
                insertion_order,
                first: location,
                additional_locations: Vec::new(),
            });
        }
        Entry::Occupied(mut entry) => {
            let occurrence = entry.get_mut();
            if occurrence.additional_locations.len() < MAX_OCCURRENCES_PER_GROUP - 1 {
                occurrence.additional_locations.push(location);
            }
        }
    }
}

// A singleton bucket cannot contain a duplicate. Collisions only send more
// windows to the exact comparison. Cap scratch space on large scans.
fn window_counts(hashes: &[u64]) -> Vec<u8> {
    let size = hashes.len().min(1 << 20).next_power_of_two() * 4;
    let mut counts = vec![0u8; size];
    for &hash in hashes {
        let slot = &mut counts[hash as usize & (size - 1)];
        *slot = slot.saturating_add(1);
    }
    counts
}

// Hash each normalized line once. Sliding the polynomial removes the outgoing
// line's contribution modulo 2^64. DuplicateWindow still verifies exact text.
fn window_hashes(hashes: &[u64], window: usize) -> impl Iterator<Item = u64> + '_ {
    const BASE: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut hash = 0u64;
    let mut weight = 1u64;
    for &value in &hashes[..window] {
        hash = hash.wrapping_mul(BASE).wrapping_add(value);
        weight = weight.wrapping_mul(BASE);
    }
    std::iter::once(hash).chain(
        hashes
            .iter()
            .zip(&hashes[window..])
            .map(move |(&old, &new)| {
                hash = hash
                    .wrapping_mul(BASE)
                    .wrapping_add(new)
                    .wrapping_sub(old.wrapping_mul(weight));
                hash
            }),
    )
}

fn duplicate_language_key(path: &str) -> Option<&str> {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .map(|extension| {
            if extension == "luau" {
                "lua"
            } else {
                extension
            }
        })
}

fn ordered_duplicate_candidates(
    occurrences: DuplicateOccurrences<'_>,
) -> Vec<(usize, DuplicateWindow<'_>, Vec<Location<'_>>)> {
    let mut candidates = occurrences
        .into_iter()
        .filter(|(_, occurrence)| !occurrence.additional_locations.is_empty())
        .map(|(key, occurrence)| {
            let mut locations = occurrence.additional_locations;
            locations.insert(0, occurrence.first);
            (occurrence.insertion_order, key, locations)
        })
        .collect::<Vec<_>>();
    candidates.sort_by(|left, right| {
        let left_earliest = earliest(&left.2).map(|location| (location.path, location.line));
        let right_earliest = earliest(&right.2).map(|location| (location.path, location.line));
        left_earliest
            .cmp(&right_earliest)
            .then_with(|| left.0.cmp(&right.0))
    });
    candidates
}

fn select_duplicate_locations<'a>(
    candidate_locations: Vec<Location<'a>>,
    window: usize,
    sources: &BTreeMap<String, String>,
    normalized_by_path: &NormalizedSources<'_>,
    occupied: &BTreeMap<&str, Vec<LineRange>>,
) -> Option<Vec<Location<'a>>> {
    let mut ordered_locations = candidate_locations
        .into_iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    ordered_locations.sort_by(|left, right| {
        left.path
            .cmp(right.path)
            .then_with(|| left.line.cmp(&right.line))
    });
    let mut locations: Vec<Location<'_>> = Vec::new();
    for location in ordered_locations {
        if locations.iter().any(|selected| {
            selected.path == location.path && selected.index.abs_diff(location.index) < window
        }) {
            continue;
        }
        locations.push(location);
    }
    if locations.len() < 2 {
        return None;
    }
    if locations.len() == 2
        && mutually_exclusive_go_builds(
            locations[0].path,
            &sources[locations[0].path],
            locations[1].path,
            &sources[locations[1].path],
        )
    {
        return None;
    }
    if locations.iter().any(|location| {
        let lines = &normalized_by_path[location.path];
        overlaps(
            occupied.get(location.path).map_or(&[], Vec::as_slice),
            LineRange {
                start: lines[location.index].number,
                end: lines[location.index + window - 1].number,
            },
        )
    }) {
        return None;
    }
    Some(locations)
}

fn duplicate_span_extensions(
    locations: &[Location<'_>],
    window: usize,
    normalized_by_path: &NormalizedSources<'_>,
) -> (usize, usize) {
    let first = &locations[0];
    let mut backward = 0;
    while locations.iter().all(|location| location.index > backward) {
        let previous = normalized_by_path[first.path][first.index - backward - 1]
            .text
            .as_ref();
        if !locations.iter().skip(1).all(|location| {
            normalized_by_path[location.path][location.index - backward - 1].text == previous
        }) {
            break;
        }
        backward += 1;
    }
    let mut forward = 0;
    while locations
        .iter()
        .all(|location| location.index + window + forward < normalized_by_path[location.path].len())
    {
        let next = normalized_by_path[first.path][first.index + window + forward]
            .text
            .as_ref();
        if !locations.iter().skip(1).all(|location| {
            normalized_by_path[location.path][location.index + window + forward].text == next
        }) {
            break;
        }
        forward += 1;
    }
    (backward, forward)
}

fn duplicate_spans<'a>(
    locations: &[Location<'a>],
    window: usize,
    backward: usize,
    forward: usize,
    normalized_by_path: &NormalizedSources<'_>,
) -> Vec<DuplicateSpan<'a>> {
    locations
        .iter()
        .map(|location| {
            let lines = &normalized_by_path[location.path];
            let start_index = location.index - backward;
            let end_index = location.index + window + forward - 1;
            DuplicateSpan {
                path: location.path,
                start_line: lines[start_index].number,
                end_line: lines[end_index].number,
                start_index,
                end_index,
            }
        })
        .collect()
}

fn spans_overlap_each_other(spans: &[DuplicateSpan<'_>]) -> bool {
    spans.iter().enumerate().any(|(index, left)| {
        spans[index + 1..].iter().any(|right| {
            left.path == right.path
                && left.start_index <= right.end_index
                && right.start_index <= left.end_index
        })
    })
}

fn spans_overlap_occupied(
    spans: &[DuplicateSpan<'_>],
    occupied: &BTreeMap<&str, Vec<LineRange>>,
) -> bool {
    spans.iter().any(|span| {
        overlaps(
            occupied.get(span.path).map_or(&[], Vec::as_slice),
            LineRange {
                start: span.start_line,
                end: span.end_line,
            },
        )
    })
}

fn duplicate_finding(
    language_key: Option<&str>,
    spans: &[DuplicateSpan<'_>],
    maximal_lines: &[&str],
) -> Finding {
    let mut fingerprint_material = String::new();
    if let Some(extension) = language_key {
        fingerprint_material.push('.');
        fingerprint_material.push_str(extension);
    }
    fingerprint_material.push('\n');
    fingerprint_material.push_str(&maximal_lines.join("\n"));
    let fingerprint = crate::findings::fingerprint(&fingerprint_material);
    let snippet = maximal_lines
        .iter()
        .take(3)
        .map(|line| format!("    {}", line.trim()))
        .collect::<Vec<_>>()
        .join("\n");
    let first = &spans[0];
    Finding {
        code: "duplicate-block".to_owned(),
        severity: Severity::Warn,
        path: first.path.to_owned(),
        line: first.start_line,
        end_line: first.end_line,
        message: format!(
            "duplicate block of {} lines fingerprint={fingerprint}",
            maximal_lines.len()
        ),
        confidence: "high".to_owned(),
        why: "The same normalized code block appears in more than one location.".to_owned(),
        suggestion: "Extract shared logic or raise min_duplication_lines if the duplication is intentional/noisy.".to_owned(),
        related_files: spans
            .iter()
            .skip(1)
            .map(|span| format!("{}:{}-{}", span.path, span.start_line, span.end_line))
            .collect(),
        snippet,
        code_flow: Vec::new(),
    }
}

fn occupy_duplicate_spans<'a>(
    spans: Vec<DuplicateSpan<'a>>,
    occupied: &mut BTreeMap<&'a str, Vec<LineRange>>,
) {
    for span in spans {
        occupied.entry(span.path).or_default().push(LineRange {
            start: span.start_line,
            end: span.end_line,
        });
    }
}

// Rust callers reuse project lexical facts when they are available.
pub(crate) fn duplication_mask(path: &str, source: &str) -> Option<String> {
    let code = match crate::trivial_wrappers::source_language(path)? {
        "javascript" | "typescript" => {
            crate::function_sources::mask_javascript_strings_and_comments(source)
        }
        "go" => crate::go_rules::go_structure(source),
        "java" => crate::java_rules::java_structure(source),
        "csharp" => crate::csharp_rules::code_mask(source),
        "dart" => crate::trivial_wrappers::mask_comments_and_strings(source),
        "rust" => crate::rust_rules::source_lexical_mask(source),
        _ => return None,
    };
    (code.len() == source.len()).then_some(code)
}

pub(crate) fn structural_tokens(source: &str) -> Vec<String> {
    tokens_after_literal_masking(&STRING_LITERAL.replace_all(source, " STR "))
}

// Splitting one Java string over several source lines adds no operations.
// Only fold neighboring string literals, never characters or runtime terms.
pub(crate) fn java_structural_tokens(source: &str) -> Vec<String> {
    if !source.contains('+') || source.contains("\"\"\"") {
        return structural_tokens(source);
    }
    let mut masked = String::with_capacity(source.len());
    let mut end = 0;
    let mut previous_string = false;
    for literal in STRING_LITERAL.find_iter(source) {
        let between = &source[end..literal.start()];
        let string = literal.as_str().starts_with('"');
        if !(previous_string && string && between.trim() == "+") {
            masked.push_str(between);
            masked.push_str(" STR ");
        }
        previous_string = string;
        end = literal.end();
    }
    masked.push_str(&source[end..]);
    tokens_after_literal_masking(&masked)
}

fn tokens_after_literal_masking(masked: &str) -> Vec<String> {
    let raw: Vec<&str> = STRUCTURAL_TOKEN
        .find_iter(masked)
        .map(|token| token.as_str())
        .collect();
    raw.iter()
        .enumerate()
        .map(|(index, token)| {
            if token.starts_with(|character: char| character.is_ascii_digit()) {
                return "NUM".to_owned();
            }
            if token
                .starts_with(|character: char| character.is_ascii_alphabetic() || character == '_')
            {
                let lower = token.to_ascii_lowercase();
                let call = raw.get(index + 1).is_some_and(|next| *next == "(");
                let member = index > 0 && raw[index - 1] == ".";
                if structural_keyword(&lower) || call || member {
                    return lower;
                }
                return "ID".to_owned();
            }
            (*token).to_owned()
        })
        .collect()
}

pub(crate) fn structural_keyword(value: &str) -> bool {
    matches!(
        value,
        "if" | "else"
            | "elif"
            | "elseif"
            | "then"
            | "for"
            | "while"
            | "case"
            | "switch"
            | "of"
            | "return"
            | "yield"
            | "break"
            | "continue"
            | "try"
            | "except"
            | "catch"
            | "finally"
            | "raise"
            | "throw"
            | "and"
            | "or"
            | "not"
            | "in"
            | "is"
            | "as"
            | "new"
            | "await"
            | "async"
            | "true"
            | "false"
            | "nil"
            | "null"
    )
}

fn earliest<'a, 'path>(locations: &'a [Location<'path>]) -> Option<&'a Location<'path>> {
    locations.iter().min_by(|left, right| {
        left.path
            .cmp(right.path)
            .then_with(|| left.line.cmp(&right.line))
    })
}

fn slice_line(line: Cow<'_, str>, start: usize, end: usize) -> Cow<'_, str> {
    match line {
        Cow::Borrowed(line) => Cow::Borrowed(&line[start..end]),
        Cow::Owned(mut line) => {
            line.truncate(end);
            if start != 0 {
                line.replace_range(..start, "");
            }
            Cow::Owned(line)
        }
    }
}

fn overlaps(ranges: &[LineRange], candidate: LineRange) -> bool {
    ranges
        .iter()
        .any(|range| candidate.start <= range.end && candidate.end >= range.start)
}

static WHITESPACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\s+").expect("whitespace regex must compile"));

static STRING_LITERAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#""(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'"#).expect("string literal regex must compile")
});

static STRUCTURAL_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"[A-Za-z_]\w*|\d+(?:\.\d+)?|==|!=|<=|>=|&&|\|\||[-+*/%<>{}()\[\].,:=]")
        .expect("structural token regex must compile")
});
