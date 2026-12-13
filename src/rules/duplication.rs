use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, hash_map::Entry};
use std::hash::{BuildHasher, Hash, Hasher};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use super::{is_localization_path, standalone_template_scope};
use crate::findings::{Finding, Severity};
use crate::rust_rules::function_lexical_facts;
use crate::trivial_wrappers::mask_comments_and_strings;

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
    exact_duplicates(sources, min_lines, false).0
}

pub fn exact_findings(sources: &BTreeMap<String, String>, min_lines: i64) -> Vec<Finding> {
    exact_duplicates(sources, min_lines, true).1
}

fn exact_duplicates(
    sources: &BTreeMap<String, String>,
    min_lines: i64,
    collect_findings: bool,
) -> (usize, Vec<Finding>) {
    let window = min_lines.max(3) as usize;
    let normalized_by_path = normalize_duplicate_sources(sources);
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

fn normalize_duplicate_sources(sources: &BTreeMap<String, String>) -> NormalizedSources<'_> {
    sources
        .iter()
        .filter(|(path, source)| {
            !historical_sql(path)
                && !mechanical_shell_completion(path, source)
                && !ambient_declaration_module(path)
        })
        .map(|(path, source)| (path.as_str(), normalized_lines(source, path)))
        .collect()
}

fn collect_duplicate_windows<'a>(
    normalized_by_path: &'a NormalizedSources<'_>,
    window: usize,
) -> DuplicateOccurrences<'a> {
    let mut occurrences = HashMap::new();
    for (&path, lines) in normalized_by_path {
        let language_key = duplicate_language_key(path);
        let scope = if is_localization_path(path) {
            path
        } else {
            standalone_template_scope(path)
        };
        if lines.len() < window {
            continue;
        }
        let hashes = lines
            .iter()
            .map(|line| occurrences.hasher().hash_one(&line.text))
            .collect::<Vec<_>>();
        for (start, content_hash) in window_hashes(&hashes, window).enumerate() {
            let lines = &lines[start..start + window];
            let key = DuplicateWindow {
                language_key,
                scope,
                lines,
                content_hash,
            };
            let insertion_order = occurrences.len();
            let location = Location {
                path,
                line: lines[0].number,
                index: start,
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
    }
    occurrences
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

fn mechanical_shell_completion(path: &str, source: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "completion" | "completions"))
        && source.contains("COMPREPLY")
        && source.contains("COMP_WORDS")
        && source.contains("compgen")
}

fn ambient_declaration_module(path: &str) -> bool {
    [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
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
    let digest = Sha256::digest(fingerprint_material.as_bytes());
    let fingerprint = format!("{digest:X}")[..12].to_owned();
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

#[derive(Debug)]
struct ConditionOccurrence {
    path: String,
    line: usize,
    source: String,
}

type ConditionIndex = BTreeMap<String, Vec<ConditionOccurrence>>;

pub fn repeated_condition_findings(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    qualified_repeated_conditions(&index_repeated_conditions(sources))
        .take(20)
        .map(repeated_condition_finding)
        .collect()
}

fn index_repeated_conditions(sources: &BTreeMap<String, String>) -> ConditionIndex {
    let mut occurrences = BTreeMap::new();
    for (path, source) in sources {
        if mechanical_shell_completion(path, source) {
            continue;
        }
        let rust_facts = path
            .ends_with(".rs")
            .then(|| function_lexical_facts(source));
        let masked_lines = rust_facts
            .as_ref()
            .map(|(masked, _)| masked.split('\n').collect::<Vec<_>>());
        for (index, line) in source.split('\n').enumerate() {
            if rust_facts
                .as_ref()
                .is_some_and(|(_, tests)| tests.contains(&index))
                || masked_lines.as_ref().is_some_and(|lines| {
                    !["if ", "else if ", "while "]
                        .iter()
                        .any(|prefix| lines[index].trim_start().starts_with(prefix))
                })
            {
                continue;
            }
            let Some((normalized, condition)) = qualified_condition(line.trim()) else {
                continue;
            };
            occurrences
                .entry(format!("{path} | {normalized}"))
                .or_insert_with(Vec::new)
                .push(ConditionOccurrence {
                    path: path.clone(),
                    line: index + 1,
                    source: condition,
                });
        }
    }
    occurrences
}

fn qualified_condition(raw: &str) -> Option<(String, String)> {
    let is_condition = ["if ", "elif ", "elseif ", "else if ", "while "]
        .iter()
        .any(|prefix| raw.starts_with(prefix));
    if !is_condition {
        return None;
    }
    let condition = condition_source(raw);
    let has_compound_operator = [" and ", " or ", "&&", "||"]
        .iter()
        .any(|operator| condition.contains(operator));
    if mechanical_scanner_condition(&condition)
        || !has_compound_operator
        || structural_tokens(&condition).len() < 8
    {
        return None;
    }
    let normalized = WHITESPACE.replace_all(&condition, " ").trim().to_owned();
    Some((normalized, condition))
}

fn qualified_repeated_conditions(
    occurrences: &ConditionIndex,
) -> impl Iterator<Item = &[ConditionOccurrence]> {
    occurrences
        .values()
        .filter(|locations| locations.len() >= 3)
        .map(Vec::as_slice)
}

fn repeated_condition_finding(locations: &[ConditionOccurrence]) -> Finding {
    let first = &locations[0];
    Finding {
        code: "repeated-condition".to_owned(),
        severity: Severity::Info,
        path: first.path.clone(),
        line: first.line,
        end_line: first.line,
        message: format!(
            "complex condition is repeated in {} locations",
            locations.len()
        ),
        confidence: "medium".to_owned(),
        why: "Repeated policy conditions can drift when one copy changes without the others."
            .to_owned(),
        suggestion: "Consider a named predicate if these checks express the same business rule and should evolve together.".to_owned(),
        related_files: locations
            .iter()
            .skip(1)
            .map(|location| format!("{}:{}", location.path, location.line))
            .collect(),
        snippet: first.source.clone(),
        code_flow: Vec::new(),
    }
}

fn mechanical_scanner_condition(condition: &str) -> bool {
    let byte_access = condition.contains("bytes[")
        || condition.contains("bytes.get(")
        || condition.contains("bytes.len()")
        || condition.contains("*byte");
    byte_access
        && (condition.contains("cursor")
            || condition.contains("index")
            || condition.contains("*byte"))
}

pub(crate) fn structural_tokens(source: &str) -> Vec<String> {
    let no_strings = STRING_LITERAL.replace_all(source, " STR ");
    let raw: Vec<&str> = STRUCTURAL_TOKEN
        .find_iter(&no_strings)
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

fn condition_source(value: &str) -> String {
    let mut result = value;
    for prefix in ["else if ", "elseif ", "elif ", "if ", "while "] {
        if let Some(rest) = result.strip_prefix(prefix) {
            result = rest;
            break;
        }
    }
    if result.starts_with('(') && result.ends_with(") {") {
        result = &result[1..result.len() - 2];
    } else if let Some(stripped) = result.strip_suffix(" then") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(" {") {
        result = stripped;
    } else if let Some(stripped) = result.strip_suffix(':') {
        result = stripped;
    }
    result.trim().to_owned()
}

fn earliest<'a, 'path>(locations: &'a [Location<'path>]) -> Option<&'a Location<'path>> {
    locations.iter().min_by(|left, right| {
        left.path
            .cmp(right.path)
            .then_with(|| left.line.cmp(&right.line))
    })
}

enum LineTreatment {
    Skip,
    Unique(String),
    Normalize,
}

struct NormalizationExclusions<'a> {
    source_path: &'a str,
    dart_forwarding: &'a BTreeSet<usize>,
    python_declarations: &'a BTreeSet<usize>,
    java_directives: &'a BTreeSet<usize>,
    java_accessors: &'a BTreeSet<usize>,
    rust_tests: Option<&'a BTreeSet<usize>>,
    rust_masked_lines: Option<&'a [&'a str]>,
}

impl NormalizationExclusions<'_> {
    fn line_treatment(&self, index: usize, raw_line: &str) -> LineTreatment {
        let number = index + 1;
        if self.java_directives.contains(&number) {
            return LineTreatment::Skip;
        }
        if self.java_accessors.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_java_override_accessor__{}:{number}",
                self.source_path
            ));
        }
        if self.dart_forwarding.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_dart_forwarding_constructor__{}:{number}",
                self.source_path
            ));
        }
        if self.python_declarations.contains(&number) {
            return LineTreatment::Unique(format!(
                "__code_buster_python_declaration__{}:{number}",
                self.source_path
            ));
        }
        if self.rust_tests.is_some_and(|tests| tests.contains(&index)) {
            return LineTreatment::Skip;
        }
        if self.rust_masked_lines.is_some_and(|lines| {
            excluded_trimmed_line(lines[index].trim()) && !excluded_trimmed_line(raw_line.trim())
        }) {
            return LineTreatment::Unique(format!(
                "__code_buster_rust_literal__{}:{number}",
                self.source_path
            ));
        }
        LineTreatment::Normalize
    }
}

struct NormalizationPolicy {
    hash_comments: bool,
    html_comments: bool,
    lua_comments: bool,
    python: bool,
}

impl NormalizationPolicy {
    fn for_source(source_path: &str, source: &str) -> Self {
        let lowercase_path = source_path.to_ascii_lowercase();
        let python = lowercase_path.ends_with(".py") || lowercase_path.ends_with(".pyw");
        let shell = ["sh", "bash", "zsh", "ksh"]
            .iter()
            .any(|extension| lowercase_path.ends_with(&format!(".{extension}")))
            || source
                .lines()
                .next()
                .is_some_and(|line| is_shell_shebang(line.trim_start()));
        Self {
            hash_comments: python || shell,
            html_comments: lowercase_path.ends_with(".html") || lowercase_path.ends_with(".htm"),
            lua_comments: lowercase_path.ends_with(".lua") || lowercase_path.ends_with(".luau"),
            python,
        }
    }

    fn normalize<'a>(
        &self,
        raw_line: &'a str,
        comment_state: &mut CommentNormalizationState,
    ) -> Option<Cow<'a, str>> {
        if self.python
            && masks_python_standalone_string(raw_line, &mut comment_state.python_triple_quote)
        {
            return None;
        }
        if self.hash_comments && raw_line.trim_start().starts_with('#') {
            return None;
        }
        let mut line = Cow::Borrowed(raw_line);
        if self.lua_comments {
            line = without_lua_long_comments(line, &mut comment_state.lua_end);
        }
        if self.html_comments {
            line = without_html_comments(line, &mut comment_state.in_html_comment)?;
        }
        line = without_block_comments(line, &mut comment_state.in_block_comment)?;
        let normalized = normalize_line(line);
        (!normalized.is_empty()).then_some(normalized)
    }
}

#[derive(Default)]
struct CommentNormalizationState {
    lua_end: Option<String>,
    in_block_comment: bool,
    in_html_comment: bool,
    python_triple_quote: Option<&'static str>,
}

fn masks_python_standalone_string(line: &str, active_delimiter: &mut Option<&'static str>) -> bool {
    if let Some(delimiter) = active_delimiter {
        if line.contains(*delimiter) {
            *active_delimiter = None;
        }
        return true;
    }
    let trimmed = line.trim_start();
    let prefix_length = trimmed
        .bytes()
        .take_while(|byte| matches!(byte, b'b' | b'B' | b'f' | b'F' | b'r' | b'R' | b'u' | b'U'))
        .count();
    if prefix_length > 2 {
        return false;
    }
    let quoted = &trimmed[prefix_length..];
    let delimiter = if quoted.starts_with("\"\"\"") {
        "\"\"\""
    } else if quoted.starts_with("'''") {
        "'''"
    } else {
        return false;
    };
    if !quoted[delimiter.len()..].contains(delimiter) {
        *active_delimiter = Some(delimiter);
    }
    true
}

fn without_block_comments<'a>(
    mut line: Cow<'a, str>,
    in_block_comment: &mut bool,
) -> Option<Cow<'a, str>> {
    if *in_block_comment {
        let end = line.find("*/")?;
        let length = line.len();
        line = slice_line(line, end + 2, length);
        *in_block_comment = false;
    }
    if let Some(comment_start) = line.find("/*") {
        if let Some(relative_end) = line[comment_start + 2..].find("*/") {
            let comment_end = comment_start + 2 + relative_end;
            line.to_mut()
                .replace_range(comment_start..comment_end + 2, " ");
        } else {
            line = slice_line(line, 0, comment_start);
            *in_block_comment = true;
        }
    }
    Some(line)
}

fn without_html_comments<'a>(
    mut line: Cow<'a, str>,
    in_comment: &mut bool,
) -> Option<Cow<'a, str>> {
    if *in_comment {
        let end = line.find("-->")?;
        let length = line.len();
        line = slice_line(line, end + 3, length);
        *in_comment = false;
    }
    while let Some(start) = line.find("<!--") {
        if let Some(relative_end) = line[start + 4..].find("-->") {
            let end = start + 4 + relative_end;
            line.to_mut().replace_range(start..end + 3, " ");
        } else {
            line = slice_line(line, 0, start);
            *in_comment = true;
            break;
        }
    }
    Some(line)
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

fn is_shell_shebang(line: &str) -> bool {
    line.starts_with("#!")
        && ["sh", "bash", "zsh", "ksh"]
            .iter()
            .any(|shell| line.split(['/', ' ', '\t']).any(|part| part == *shell))
}

fn normalized_lines<'a>(source: &'a str, source_path: &str) -> Vec<NormalizedLine<'a>> {
    let raw_lines: Vec<&str> = source.split('\n').collect();
    let dart_forwarding = dart_forwarding_constructor_lines(&raw_lines, source_path);
    let python_declarations = python_declaration_lines(source, source_path);
    let (java_directives, java_accessors) = java_excluded_lines(source, source_path);
    let rust_facts = source_path
        .ends_with(".rs")
        .then(|| function_lexical_facts(source));
    let rust_masked_lines = rust_facts
        .as_ref()
        .map(|(masked, _)| masked.split('\n').collect::<Vec<_>>());
    let rust_declarations = rust_facts
        .as_ref()
        .map(|(masked, _)| rust_declaration_lines(masked))
        .unwrap_or_default();
    let exclusions = NormalizationExclusions {
        source_path,
        dart_forwarding: &dart_forwarding,
        python_declarations: &python_declarations,
        java_directives: &java_directives,
        java_accessors: &java_accessors,
        rust_tests: rust_facts.as_ref().map(|(_, tests)| tests),
        rust_masked_lines: rust_masked_lines.as_deref(),
    };
    let policy = NormalizationPolicy::for_source(source_path, source);
    let mut comment_state = CommentNormalizationState::default();
    let mut result = Vec::new();
    for (index, raw_line) in raw_lines.iter().copied().enumerate() {
        let text = match exclusions.line_treatment(index, raw_line) {
            LineTreatment::Skip => continue,
            LineTreatment::Unique(text) => Cow::Owned(text),
            LineTreatment::Normalize => {
                let Some(text) = policy.normalize(raw_line, &mut comment_state) else {
                    continue;
                };
                text
            }
        };
        result.push(NormalizedLine {
            number: index + 1,
            text,
            declaration: rust_declarations.contains(&(index + 1)),
        });
    }
    result
}

fn normalize_line(line: Cow<'_, str>) -> Cow<'_, str> {
    let end = line.trim_end().len();
    let start = end - line[..end].trim_start().len();
    if excluded_trimmed_line(&line[start..end]) {
        return Cow::Borrowed("");
    }
    let line = slice_line(line, start, end);
    // Only bypass the Unicode regex when every whitespace run is already one ASCII space.
    let mut previous_space = false;
    let canonical_ascii = line.bytes().all(|byte| {
        let canonical =
            byte.is_ascii() && !matches!(byte, b'\t'..=b'\r') && !(byte == b' ' && previous_space);
        previous_space = byte == b' ';
        canonical
    });
    if canonical_ascii {
        return line;
    }
    match WHITESPACE.replace_all(&line, " ") {
        Cow::Borrowed(_) => line,
        Cow::Owned(normalized) => Cow::Owned(normalized),
    }
}

fn excluded_trimmed_line(line: &str) -> bool {
    line.is_empty()
        || line.starts_with("--")
        || line.starts_with("//")
        || starts_with_spaced_keyword(line, "using")
        || starts_with_spaced_keyword(line, "namespace")
        || line.starts_with("#nullable")
        || line.starts_with("#pragma")
        || ["{", "}", "{}"].contains(&line)
}

fn starts_with_spaced_keyword(line: &str, keyword: &str) -> bool {
    let Some(rest) = line.strip_prefix(keyword) else {
        return false;
    };
    match rest.as_bytes().first() {
        Some(b' ' | b'\t'..=b'\r') => true,
        Some(byte) if !byte.is_ascii() => WHITESPACE
            .find(rest)
            .is_some_and(|matched| matched.start() == 0),
        _ => false,
    }
}

fn java_excluded_lines(source: &str, source_path: &str) -> (BTreeSet<usize>, BTreeSet<usize>) {
    if !source_path.ends_with(".java") {
        return (BTreeSet::new(), BTreeSet::new());
    }
    let masked = mask_comments_and_strings(source);
    (
        matched_source_lines(&masked, &JAVA_DIRECTIVE),
        matched_source_lines(&masked, &JAVA_OVERRIDE_ACCESSOR),
    )
}

fn matched_source_lines(masked: &str, pattern: &Regex) -> BTreeSet<usize> {
    let mut lines = BTreeSet::new();
    let mut line = 1;
    let mut offset = 0;
    for directive in pattern.find_iter(masked) {
        line += masked[offset..directive.start()]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count();
        let last = line
            + directive
                .as_str()
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
        lines.extend(line..=last);
        line = last;
        offset = directive.end();
    }
    lines
}

fn python_declaration_lines(source: &str, source_path: &str) -> BTreeSet<usize> {
    if !matches!(
        Path::new(source_path)
            .extension()
            .and_then(|value| value.to_str()),
        Some("py" | "pyw")
    ) {
        return BTreeSet::new();
    }
    let masked = mask_comments_and_strings(source);
    let lines = masked.split('\n').collect::<Vec<_>>();
    let mut signatures = BTreeSet::new();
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

fn rust_declaration_lines(masked: &str) -> BTreeSet<usize> {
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
fn dart_forwarding_constructor_lines(lines: &[&str], source_path: &str) -> BTreeSet<usize> {
    if !source_path.to_ascii_lowercase().ends_with(".dart") {
        return BTreeSet::new();
    }
    let classes = dart_class_names(lines);
    let mut excluded = BTreeSet::new();
    let mut index = 0;
    while index < lines.len() {
        if !is_dart_constructor_candidate(lines[index], &classes) {
            index += 1;
            continue;
        }
        let start = index;
        let (declaration, end) = dart_constructor_declaration(lines, start);
        if is_dart_forwarding_constructor(&declaration) {
            excluded.extend(start + 1..=end + 1);
        }
        index = end + 1;
    }
    excluded
}

fn dart_class_names(lines: &[&str]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| DART_CLASS.captures(line))
        .map(|captures| captures[1].to_owned())
        .collect()
}

fn is_dart_constructor_candidate(line: &str, classes: &[String]) -> bool {
    let trimmed = line.trim_start();
    let constructor = ["const ", "factory ", "external "]
        .into_iter()
        .find_map(|modifier| trimmed.strip_prefix(modifier))
        .unwrap_or(trimmed);
    classes
        .iter()
        .any(|class_name| dart_constructor_start(constructor, class_name))
}

#[derive(Default)]
struct ParenthesisBalance {
    depth: isize,
    saw_open: bool,
}

impl ParenthesisBalance {
    fn observe(&mut self, line: &str) {
        for character in line.chars() {
            match character {
                '(' => {
                    self.depth += 1;
                    self.saw_open = true;
                }
                ')' => self.depth -= 1,
                _ => {}
            }
        }
    }

    fn is_closed(&self) -> bool {
        self.saw_open && self.depth == 0
    }
}

fn dart_constructor_declaration(lines: &[&str], start: usize) -> (String, usize) {
    let mut declaration = String::new();
    let mut balance = ParenthesisBalance::default();
    for (offset, line) in lines[start..].iter().enumerate() {
        declaration.push_str(line.trim());
        declaration.push(' ');
        balance.observe(line);
        if balance.is_closed() || offset > 30 {
            return (declaration, start + offset);
        }
    }
    (declaration, lines.len())
}

fn is_dart_forwarding_constructor(declaration: &str) -> bool {
    let Some(open) = declaration.find('(') else {
        return false;
    };
    let Some(close) = declaration.rfind(')').filter(|close| *close > open) else {
        return false;
    };
    let parameters = &declaration[open + 1..close];
    let trailing = declaration[close + 1..].trim();
    !parameters.trim().is_empty()
        && trailing.starts_with(';')
        && split_parameters(parameters).iter().all(|parameter| {
            let parameter = parameter.trim();
            parameter.contains("this.") || parameter.contains("super.")
        })
}

fn dart_constructor_start(source: &str, class_name: &str) -> bool {
    let Some(remainder) = source.strip_prefix(class_name) else {
        return false;
    };
    if remainder.starts_with('(') {
        return true;
    }
    let Some(named) = remainder.strip_prefix('.') else {
        return false;
    };
    let name_end = named
        .find(|character: char| {
            !(character.is_ascii_alphanumeric() || matches!(character, '_' | '$'))
        })
        .unwrap_or(named.len());
    name_end > 0 && named[name_end..].trim_start().starts_with('(')
}

fn split_parameters(parameters: &str) -> Vec<String> {
    let mut result = Vec::new();
    let mut current = String::new();
    let mut depth = 0isize;
    for character in parameters.chars() {
        match character {
            '(' | '[' | '{' | '<' => depth += 1,
            ')' | ']' | '}' | '>' => depth -= 1,
            ',' if depth == 0 => {
                result.push(std::mem::take(&mut current));
                continue;
            }
            _ => {}
        }
        current.push(character);
    }
    result.push(current);
    result
}

fn without_lua_long_comments<'a>(
    mut result: Cow<'a, str>,
    state: &mut Option<String>,
) -> Cow<'a, str> {
    let mut search_from = 0;
    if let Some(end_marker) = state.as_ref() {
        let Some(end) = result.find(end_marker) else {
            return Cow::Borrowed("");
        };
        let length = result.len();
        result = slice_line(result, end + end_marker.len(), length);
        *state = None;
    }
    loop {
        let Some(captures) = LUA_LONG_COMMENT.captures(&result[search_from..]) else {
            return result;
        };
        let matched = captures.get(0).expect("Lua comment match must exist");
        let start_index = search_from + matched.start();
        if inside_lua_string(&result, start_index) {
            search_from += matched.end();
            continue;
        }
        let equals = captures.get(1).map_or("", |value| value.as_str());
        let end_marker = format!("]{equals}]");
        let content_start = search_from + matched.end();
        if let Some(relative_end) = result[content_start..].find(&end_marker) {
            let end_index = content_start + relative_end;
            result
                .to_mut()
                .replace_range(start_index..end_index + end_marker.len(), "");
            search_from = start_index;
        } else {
            result = slice_line(result, 0, start_index);
            *state = Some(end_marker);
            return result;
        }
    }
}

#[derive(Clone, Copy)]
enum LuaLexicalState {
    Code,
    Quoted(u8),
    LongString(usize),
}

fn inside_lua_string(line: &str, end: usize) -> bool {
    let bytes = line.as_bytes();
    let mut state = LuaLexicalState::Code;
    let mut index = 0;
    while index < end {
        (state, index) = lua_lexical_transition(bytes, state, index, end);
    }
    !matches!(state, LuaLexicalState::Code)
}

fn lua_lexical_transition(
    bytes: &[u8],
    state: LuaLexicalState,
    index: usize,
    end: usize,
) -> (LuaLexicalState, usize) {
    match state {
        LuaLexicalState::Code => lua_code_transition(bytes, index, end),
        LuaLexicalState::Quoted(quote) => lua_quoted_transition(bytes, index, quote),
        LuaLexicalState::LongString(equals) => lua_long_string_transition(bytes, index, equals),
    }
}

fn lua_code_transition(bytes: &[u8], index: usize, end: usize) -> (LuaLexicalState, usize) {
    let character = bytes[index];
    if b"\"'`".contains(&character) {
        return (LuaLexicalState::Quoted(character), index + 1);
    }
    if let Some(equals) = lua_long_string_opener(bytes, index, end) {
        return (LuaLexicalState::LongString(equals), index + equals + 2);
    }
    (LuaLexicalState::Code, index + 1)
}

fn lua_quoted_transition(bytes: &[u8], index: usize, quote: u8) -> (LuaLexicalState, usize) {
    match bytes[index] {
        b'\\' => (LuaLexicalState::Quoted(quote), index + 2),
        character if character == quote => (LuaLexicalState::Code, index + 1),
        _ => (LuaLexicalState::Quoted(quote), index + 1),
    }
}

fn lua_long_string_transition(
    bytes: &[u8],
    index: usize,
    equals: usize,
) -> (LuaLexicalState, usize) {
    if lua_long_string_closes(bytes, index, equals) {
        (LuaLexicalState::Code, index + equals + 2)
    } else {
        (LuaLexicalState::LongString(equals), index + 1)
    }
}

fn lua_long_string_opener(bytes: &[u8], index: usize, end: usize) -> Option<usize> {
    if bytes[index] != b'[' {
        return None;
    }
    let mut delimiter_end = index + 1;
    while delimiter_end < end && bytes[delimiter_end] == b'=' {
        delimiter_end += 1;
    }
    (delimiter_end < end && bytes[delimiter_end] == b'[').then_some(delimiter_end - index - 1)
}

fn lua_long_string_closes(bytes: &[u8], index: usize, equals: usize) -> bool {
    bytes.get(index) == Some(&b']')
        && bytes.get(index + equals + 1) == Some(&b']')
        && bytes[index + 1..index + equals + 1]
            .iter()
            .all(|character| *character == b'=')
}

fn mostly_literal_data(lines: &[&str]) -> bool {
    if lines.len() < 10 {
        return false;
    }
    let literal_lines = lines
        .iter()
        .filter(|line| {
            LITERAL_LINE.is_match(line)
                || SQL_TUPLE.is_match(line)
                || SQL_INSERT.is_match(line)
                || !line.chars().any(char::is_alphanumeric)
        })
        .count();
    literal_lines * 5 >= lines.len() * 4
}

fn mostly_case_labels(lines: &[&str]) -> bool {
    let literal_match = lines.iter().any(|line| line.contains("=>"))
        && lines.iter().all(|line| {
            RUST_LITERAL_PATTERN.is_match(line)
                || (line.starts_with("match ") && line.ends_with(" {"))
        });
    literal_match
        || (lines.len() >= 10
            && lines
                .iter()
                .filter(|line| CASE_LABEL.is_match(line))
                .count()
                * 5
                >= lines.len() * 4)
}

fn rust_trait_delegation(lines: &[&str]) -> bool {
    lines
        .iter()
        .filter(|line| line.contains("(**self)."))
        .count()
        >= 3
}

fn historical_sql(source_path: &str) -> bool {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    normalized.ends_with(".sql") && HISTORICAL_SQL.is_match(&normalized)
}

fn overlaps(ranges: &[LineRange], candidate: LineRange) -> bool {
    ranges
        .iter()
        .any(|range| candidate.start <= range.end && candidate.end >= range.start)
}

fn mutually_exclusive_go_builds(
    left_path: &str,
    left_source: &str,
    right_path: &str,
    right_source: &str,
) -> bool {
    if !left_path.ends_with(".go") || !right_path.ends_with(".go") {
        return false;
    }
    let constraint = |source: &str| {
        source
            .split('\n')
            .take(20)
            .find_map(|line| GO_BUILD.captures(line))
            .map(|captures| format!("{}{}", &captures[1], &captures[2]))
    };
    let (Some(left), Some(right)) = (constraint(left_source), constraint(right_source)) else {
        return false;
    };
    left == format!("!{right}") || right == format!("!{left}")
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
static HISTORICAL_SQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|/)(?:migrations?|archive)(/|$)").expect("historical SQL regex must compile")
});
static DART_CLASS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bclass\s+([A-Za-z_$][\w$]*)").expect("Dart class regex must compile")
});
static LUA_LONG_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--\[(=*)\[").expect("Lua long comment regex must compile"));
static LITERAL_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^(?:(?:r)?[\"'].*[\"'],?|(?:(?:null|nullptr|nil|none|true|false)\s*,?|(?:[\{\[]\s*)?(?:[-+]?(?:0x[0-9a-f]+|0b[01]+|\d+(?:\.\d*)?(?:e[-+]?\d+)?)[ulf]*)(?:\s*,\s*[-+]?(?:0x[0-9a-f]+|0b[01]+|\d+(?:\.\d*)?(?:e[-+]?\d+)?)[ulf]*)*(?:\s*[\}\]])?,?))\s*(?://.*|/\*.*\*/)?$"#)
        .expect("literal line regex must compile")
});
static SQL_TUPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)^\(\s*(?:(?:N)?'(?:''|[^'])*'|null|[-+]?\d+(?:\.\d*)?(?:e[-+]?\d+)?)(?:\s*,\s*(?:(?:N)?'(?:''|[^'])*'|null|[-+]?\d+(?:\.\d*)?(?:e[-+]?\d+)?))*\s*\)[,;]?$"#)
        .expect("SQL tuple regex must compile")
});
static SQL_INSERT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^insert\s+into\s+.+\s+values\s*$").expect("SQL insert regex must compile")
});
static CASE_LABEL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:case\s+.+|default):$").expect("case label regex must compile")
});
static GO_BUILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*//go:build\s+(!?)([A-Za-z_]\w*)\s*$").expect("Go build regex must compile")
});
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
static RUST_LITERAL_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:\| )?(?:[A-Za-z_]\w*::)+[A-Za-z_]\w*(?: \| (?:[A-Za-z_]\w*::)+[A-Za-z_]\w*)*(?: => (?:true|false|[-+]?\d+(?:\.\d+)?|"(?:\\.|[^"\\])*"),)?$"#,
    )
    .expect("Rust literal pattern regex must compile")
});

#[cfg(test)]
mod tests {
    use super::{
        dart_forwarding_constructor_lines, earliest, exact_findings, exact_group_count,
        mostly_literal_data, repeated_condition_findings,
    };
    use std::collections::{BTreeMap, BTreeSet};

    #[test]
    fn rolling_hash_matches_independent_windows_across_overflow_and_repeated_lines() {
        let hashes = [u64::MAX, 0, 7, 7, u64::MAX, 0, 7, 7, 8];
        for width in 3..=hashes.len() {
            let expected = hashes
                .windows(width)
                .map(|slice| super::window_hashes(slice, width).next().unwrap());
            assert!(super::window_hashes(&hashes, width).eq(expected));
        }
    }

    #[test]
    fn empty_duplicate_group_has_no_representative() {
        assert!(earliest(&[]).is_none());
    }

    #[test]
    fn counts_maximal_non_overlapping_duplicate_groups() {
        let block = "one();\ntwo();\nthree();\nfour();\n";
        let sources = BTreeMap::from([
            ("a.rs".to_owned(), block.to_owned()),
            ("b.rs".to_owned(), block.to_owned()),
        ]);
        assert_eq!(exact_group_count(&sources, 3), 1);
    }

    #[test]
    fn retains_separate_duplicate_groups_across_many_distinct_windows() {
        let head = "prepare_head(state);\nvalidate_head(state);\npersist_head(state);\n";
        let tail = "prepare_tail(state);\nvalidate_tail(state);\npersist_tail(state);\n";
        let left = (0..256)
            .map(|index| format!("left_{index}(state);\n"))
            .collect::<String>();
        let right = (0..256)
            .map(|index| format!("right_{index}(state);\n"))
            .collect::<String>();
        let sources = BTreeMap::from([
            ("a.ts".to_owned(), format!("{head}{left}{tail}")),
            (
                "b.ts".to_owned(),
                format!("boundary_b();\n{head}{right}{tail}finish_b();\n"),
            ),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 2);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.code.as_str(),
                    finding.path.as_str(),
                    finding.line,
                    finding.end_line,
                    finding.related_files.clone(),
                ))
                .collect::<Vec<_>>(),
            vec![
                ("duplicate-block", "a.ts", 1, 3, vec!["b.ts:2-4".to_owned()]),
                (
                    "duplicate-block",
                    "a.ts",
                    260,
                    262,
                    vec!["b.ts:261-263".to_owned()],
                ),
            ]
        );
    }

    #[test]
    fn preserves_unicode_whitespace_exclusions_and_crlf_duplicate_boundaries() {
        let block =
            "usingValue(input, state);\nnamespaceValue(ready, state);\npersist(café, state);";
        for whitespace in [
            " ", "  ", "\t", "\u{b}", "\u{c}", "\r", "\u{85}", "\u{a0}", "\u{1680}", "\u{2000}",
            "\u{2001}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}",
            "\u{2008}", "\u{2009}", "\u{200a}", "\u{2028}", "\u{2029}", "\u{202f}", "\u{205f}",
            "\u{3000}", " \t ",
        ] {
            let body = block
                .replace(", ", &format!(",{whitespace}"))
                .lines()
                .map(|line| format!("\u{3000}{line} \t"))
                .collect::<Vec<_>>()
                .join("\r\n");
            let sources = BTreeMap::from([
                ("a.cs".to_owned(), block.to_owned()),
                (
                    "b.cs".to_owned(),
                    format!(
                        "\u{2003}using{whitespace}Example; \r\n\tnamespace{whitespace}Example;\r\n{body}\r\n"
                    ),
                ),
            ]);

            let findings = exact_findings(&sources, 3);
            assert_eq!(exact_group_count(&sources, 3), 1, "{whitespace:?}");
            assert_eq!(findings.len(), 1, "{whitespace:?}");
            assert_eq!(findings[0].path, "a.cs");
            assert_eq!((findings[0].line, findings[0].end_line), (1, 3));
            assert_eq!(findings[0].related_files, ["b.cs:3-5"]);
            assert_eq!(
                findings[0].snippet,
                block
                    .lines()
                    .map(|line| format!("    {line}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            );
            let digest = <sha2::Sha256 as sha2::Digest>::digest(format!(".cs\n{block}"));
            assert_eq!(
                findings[0]
                    .message
                    .rsplit_once("fingerprint=")
                    .map(|(_, fingerprint)| fingerprint),
                Some(&format!("{digest:X}")[..12])
            );
        }

        for non_whitespace in ["\u{1c}", "\u{200b}", "\u{feff}"] {
            let sources = BTreeMap::from([
                ("a.cs".to_owned(), block.to_owned()),
                ("b.cs".to_owned(), block.replace(' ', non_whitespace)),
            ]);
            assert!(exact_findings(&sources, 3).is_empty(), "{non_whitespace:?}");
        }
    }

    #[test]
    fn preserves_continued_comment_trimming_and_duplicate_fingerprints() {
        for (extension, source, block) in [
            (
                "ts",
                "/* first\r\ncontinued\r\n*/\tprepare();\r\nvalidate(); /* inline */\r\npersist(); /* tail\r\ncontinued\r\n*/\r\n",
                "prepare();\nvalidate();\npersist();",
            ),
            (
                "html",
                "<!-- first\r\ncontinued\r\n-->\t<prepare />\r\n<validate /><!-- one --><!-- two -->\r\n<persist /><!-- tail\r\ncontinued\r\n-->\r\n",
                "<prepare />\n<validate />\n<persist />",
            ),
            (
                "lua",
                "--[=[ first\r\ncontinued\r\n]=]\tprepare()\r\nval--[[inline]]idate()\r\npersist()--[==[ tail\r\ncontinued\r\n]==]\r\n",
                "prepare()\nvalidate()\npersist()",
            ),
        ] {
            let sources = BTreeMap::from([
                (format!("a.{extension}"), source.to_owned()),
                (format!("b.{extension}"), format!("\n{block}\n")),
            ]);

            let findings = exact_findings(&sources, 3);
            assert_eq!(exact_group_count(&sources, 3), 1, "{extension}");
            assert_eq!(findings.len(), 1, "{extension}");
            assert_eq!(findings[0].path, format!("a.{extension}"));
            assert_eq!((findings[0].line, findings[0].end_line), (3, 5));
            assert_eq!(findings[0].related_files, [format!("b.{extension}:2-4")]);
            let digest = <sha2::Sha256 as sha2::Digest>::digest(format!(".{extension}\n{block}"));
            assert_eq!(
                findings[0]
                    .message
                    .rsplit_once("fingerprint=")
                    .map(|(_, fingerprint)| fingerprint),
                Some(&format!("{digest:X}")[..12])
            );
        }
    }

    #[test]
    fn preserves_rust_exclusions_inside_continued_comments() {
        let block = "prepare();\nvalidate();\npersist();";
        let sources = BTreeMap::from([
            (
                "a.rs".to_owned(),
                "prepare(); /* first\r\nusing\u{b}Example;\r\nnamespace\u{2003}Example;\r\n#nullable hidden\r\n{}\r\n\u{3000}\r\n*/ validate();\r\npersist();\r\n".to_owned(),
            ),
            ("b.rs".to_owned(), format!("\n{block}\n")),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "a.rs");
        assert_eq!((findings[0].line, findings[0].end_line), (1, 8));
        assert_eq!(findings[0].related_files, ["b.rs:2-4"]);
        let digest = <sha2::Sha256 as sha2::Digest>::digest(format!(".rs\n{block}"));
        assert_eq!(
            findings[0]
                .message
                .rsplit_once("fingerprint=")
                .map(|(_, fingerprint)| fingerprint),
            Some(&format!("{digest:X}")[..12])
        );
    }

    #[test]
    fn matches_normalized_text_across_lua_aliases_but_not_other_languages() {
        let block = "prepare()\nvalidate()\npersist()\n";
        let sources = BTreeMap::from([
            ("a.lua".to_owned(), format!("-- leading comment\n{block}")),
            (
                "b.luau".to_owned(),
                "\n-- another comment\n\n prepare() \n\tvalidate()\npersist()\n".to_owned(),
            ),
            ("c.py".to_owned(), block.to_owned()),
            (
                "d.lua".to_owned(),
                "prepare()\nvalidate()\nfinish()\n".to_owned(),
            ),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "duplicate-block");
        assert_eq!(findings[0].path, "a.lua");
        assert_eq!((findings[0].line, findings[0].end_line), (2, 4));
        assert_eq!(findings[0].related_files, ["b.luau:4-6"]);
        assert_eq!(
            findings[0].snippet,
            "    prepare()\n    validate()\n    persist()"
        );
        let digest =
            <sha2::Sha256 as sha2::Digest>::digest(b".lua\nprepare()\nvalidate()\npersist()");
        assert_eq!(
            findings[0].message,
            format!(
                "duplicate block of 3 lines fingerprint={}",
                &format!("{digest:X}")[..12]
            )
        );
    }

    #[test]
    fn matches_normalized_text_with_different_declaration_metadata() {
        let fields = "    first: Prepared,\n    second: Checked,\n    third: Saved,\n";
        let sources = BTreeMap::from([
            (
                "a.rs".to_owned(),
                format!("fn envelope() -> Envelope {{\n    Envelope {{\n{fields}    }}\n}}\n"),
            ),
            (
                "z.rs".to_owned(),
                format!("struct Envelope {{\n{fields}}}\n"),
            ),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "a.rs");
        assert_eq!((findings[0].line, findings[0].end_line), (3, 5));
        assert_eq!(findings[0].related_files, ["z.rs:2-4"]);
    }

    #[test]
    fn ignores_shell_and_html_comment_headers() {
        let shell_license =
            "#!/bin/sh\n# shared license one\n# shared license two\n# shared license three\n";
        let shell_sources = BTreeMap::from([
            (
                "first".to_owned(),
                format!("{shell_license}first_command\n"),
            ),
            (
                "second".to_owned(),
                format!("{shell_license}second_command\n"),
            ),
        ]);
        assert!(exact_findings(&shell_sources, 3).is_empty());

        let html_license =
            "<!--\nshared license one\nshared license two\nshared license three\n-->\n";
        let html_sources = BTreeMap::from([
            (
                "first.html".to_owned(),
                format!("{html_license}<main>first</main>\n"),
            ),
            (
                "second.html".to_owned(),
                format!("{html_license}<main>second</main>\n"),
            ),
        ]);
        assert!(exact_findings(&html_sources, 3).is_empty());
    }

    #[test]
    fn ignores_repeated_python_docstrings() {
        let documentation = (0..16)
            .map(|line| format!("Shared API documentation line {line}."))
            .collect::<Vec<_>>()
            .join("\n");
        let sources = BTreeMap::from([
            (
                "alpha.py".to_owned(),
                format!(
                    "def alpha():\n    \"\"\"{documentation}\n    \"\"\"\n    return alpha_value\n"
                ),
            ),
            (
                "beta.py".to_owned(),
                format!(
                    "def beta():\n    \"\"\"{documentation}\n    \"\"\"\n    return beta_value\n"
                ),
            ),
        ]);

        assert!(exact_findings(&sources, 5).is_empty());
    }

    #[test]
    fn excludes_python_declarations_but_preserves_duplicated_bodies() {
        let signature = "    first: int,\n    second: str,\n    third: float,\n    fourth: bool,\n";
        let distinct = BTreeMap::from([
            (
                "alpha.py".to_owned(),
                format!("def alpha(\n{signature}):\n    return first\n"),
            ),
            (
                "beta.py".to_owned(),
                format!("def beta(\n{signature}):\n    return second\n"),
            ),
        ]);
        assert!(exact_findings(&distinct, 3).is_empty());

        let declarations = "    name: str\n    email: str\n    role: str\n    active: bool\n";
        let declared_shapes = BTreeMap::from([
            (
                "protocol.py".to_owned(),
                format!("class UserContract(Protocol):\n{declarations}"),
            ),
            (
                "model.py".to_owned(),
                format!("class User:\n{declarations}"),
            ),
        ]);
        assert!(exact_findings(&declared_shapes, 3).is_empty());

        let body = "    prepared = normalize(first)\n    checked = validate(prepared)\n    saved = persist(checked)\n    return saved\n";
        let duplicated = BTreeMap::from([
            (
                "alpha.py".to_owned(),
                format!("def alpha(\n{signature}):\n{body}"),
            ),
            (
                "beta.py".to_owned(),
                format!("def beta(\n{signature}):\n{body}"),
            ),
        ]);
        assert_eq!(exact_findings(&duplicated, 3).len(), 1);
    }

    #[test]
    fn keeps_standalone_scaffold_templates_in_separate_duplicate_domains() {
        let block = "one();\ntwo();\nthree();\nfour();\n";
        let sources = BTreeMap::from([
            (
                "packages/create-app/template-react/src/main.ts".to_owned(),
                block.to_owned(),
            ),
            (
                "packages/create-app/template-react-ts/src/main.ts".to_owned(),
                block.to_owned(),
            ),
        ]);

        assert_eq!(exact_group_count(&sources, 3), 0);
    }

    #[test]
    fn compares_localization_implementations_independently() {
        let block = "match issue.kind {\n  Missing => message(\"missing\"),\n  Invalid => message(\"invalid\"),\n}\n";
        let sources = BTreeMap::from([
            ("src/locales/en.rs".to_owned(), block.to_owned()),
            ("src/locales/sv.rs".to_owned(), block.to_owned()),
        ]);

        assert_eq!(exact_group_count(&sources, 3), 0);
        let ordinary = BTreeMap::from([
            ("src/en.rs".to_owned(), block.to_owned()),
            ("src/sv.rs".to_owned(), block.to_owned()),
        ]);
        assert_eq!(exact_group_count(&ordinary, 3), 1);
    }

    #[test]
    fn ignores_rust_trait_delegation_boilerplate() {
        let forwarded = "fn matched(&mut self, value: usize) {\n    (**self).matched(value)\n}\nfn context(&mut self, value: usize) {\n    (**self).context(value)\n}\nfn finish(&mut self) {\n    (**self).finish()\n}\n";
        let sources = BTreeMap::from([
            (
                "borrowed.rs".to_owned(),
                format!("impl<T: Sink> Sink for &mut T {{\n{forwarded}}}\n"),
            ),
            (
                "boxed.rs".to_owned(),
                format!("impl<T: Sink> Sink for Box<T> {{\n{forwarded}}}\n"),
            ),
        ]);

        assert!(exact_findings(&sources, 3).is_empty());
    }

    #[test]
    fn ignores_repeated_non_alphanumeric_art_data() {
        let block = "@\n@\n@\n@\n@\n@\n@\n@\n@\n@\n";
        let sources = BTreeMap::from([
            ("first-banner.sh".to_owned(), block.to_owned()),
            ("second-banner.sh".to_owned(), block.to_owned()),
        ]);

        assert!(mostly_literal_data(&["@"; 10]));
        assert!(exact_findings(&sources, 10).is_empty());
    }

    #[test]
    fn reports_maximal_duplicate_span_with_related_location() {
        let sources = BTreeMap::from([
            (
                "a.rs".to_owned(),
                "before_a();\none();\ntwo();\nthree();\nfour();\nafter_a();".to_owned(),
            ),
            (
                "b.rs".to_owned(),
                "before_b();\none();\ntwo();\nthree();\nfour();\nafter_b();".to_owned(),
            ),
        ]);

        let findings = exact_findings(&sources, 3);

        assert_eq!(findings.len(), 1);
        assert_eq!(
            (
                findings[0].path.as_str(),
                findings[0].line,
                findings[0].end_line
            ),
            ("a.rs", 2, 5)
        );
        assert_eq!(findings[0].related_files, ["b.rs:2-5"]);
        assert!(
            findings[0]
                .message
                .starts_with("duplicate block of 4 lines")
        );
    }

    #[test]
    fn limits_maximal_extension_to_text_shared_by_every_occurrence() {
        let shared = "one();\ntwo();\nthree();\n";
        let sources = BTreeMap::from([
            (
                "a.rs".to_owned(),
                format!("before_a();\n{shared}shared_tail();\n"),
            ),
            (
                "b.rs".to_owned(),
                format!("before_b();\n{shared}shared_tail();\n"),
            ),
            (
                "c.rs".to_owned(),
                format!("before_c();\n{shared}different_tail();\n"),
            ),
        ]);

        let findings = exact_findings(&sources, 3);
        assert_eq!(exact_group_count(&sources, 3), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "a.rs");
        assert_eq!((findings[0].line, findings[0].end_line), (2, 4));
        assert_eq!(findings[0].related_files, ["b.rs:2-4", "c.rs:2-4"]);
    }

    #[test]
    fn excludes_rust_test_blocks_with_raw_string_braces() {
        let source = r##"#[cfg(test)]
mod tests {
 const DOC: &str = r#"}"#;
 fn first() {
  one();
  two();
  three();
 }
 fn second() {
  one();
  two();
  three();
 }
}
"##;
        let sources = BTreeMap::from([("lib.rs".to_owned(), source.to_owned())]);
        assert_eq!(exact_group_count(&sources, 3), 0);
    }

    #[test]
    fn ignores_rust_multiline_string_content_in_duplicate_windows() {
        let source = r####"
fn first() -> &'static str {
    r#"
shared documentation line one
shared documentation line two
shared documentation line three
"#
}
fn second() -> &'static str {
    r#"
shared documentation line one
shared documentation line two
shared documentation line three
"#
}
"####;
        let sources = BTreeMap::from([("lib.rs".to_owned(), source.to_owned())]);

        assert_eq!(exact_group_count(&sources, 3), 0);
    }

    #[test]
    fn ignores_non_constructor_declarations_with_reversed_parentheses() {
        let lines = [
            "class Result {}",
            "Result get value => previous)",
            "    ? Result(",
            "        buildValue;",
            "class ActivityNotifier {}",
            "final provider = Factory(",
            "  ActivityNotifier.new,",
            ");",
        ];

        assert_eq!(
            dart_forwarding_constructor_lines(&lines, "lib/result.dart"),
            BTreeSet::new()
        );
    }
    #[test]
    fn distinguishes_forwarding_declarations_from_calls_and_tearoffs() {
        let lines = [
            "class CounterDisplay extends Widget {",
            "  void build() {",
            "    const CounterDisplay(),",
            "    register(CounterDisplay.new);",
            "  }",
            "  const CounterDisplay({super.key});",
            "}",
        ];

        assert_eq!(
            dart_forwarding_constructor_lines(&lines, "lib/widget.dart"),
            BTreeSet::from([6])
        );
    }
    #[test]
    fn ignores_mechanical_shell_completion_duplication() {
        let source = r#"_tool() {
    COMPREPLY=()
    current="${COMP_WORDS[COMP_CWORD]}"
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
    if [[ ${current} == -* || ${COMP_CWORD} -eq 2 ]]; then
        COMPREPLY=( $(compgen -W "${options}" -- "${current}") )
        return 0
    fi
}"#;
        let sources =
            BTreeMap::from([("extra/completions/tool.bash".to_owned(), source.to_owned())]);

        assert!(exact_findings(&sources, 3).is_empty());
        assert!(repeated_condition_findings(&sources).is_empty());
    }

    #[test]
    fn repeated_conditions_ignore_lexical_scanner_mechanics() {
        let source = r#"fn scan_first(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn scan_second(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn scan_third(bytes: &[u8], mut index: usize) {
    while index < bytes.len() && bytes[index] != b'\n' { index += 1; }
}
fn first(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}
fn second(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}
fn third(user: User) {
    if user.is_active() && user.has_permission() { run(); }
}"#;
        let findings = repeated_condition_findings(&BTreeMap::from([(
            "src/lib.rs".to_owned(),
            source.to_owned(),
        )]));

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "repeated-condition");
        assert_eq!(findings[0].line, 11);
    }

    #[test]
    fn excludes_rust_schema_and_constructor_parameter_contracts() {
        let fields = "    cache: Arc<Cache>,\n    resolver: Arc<Resolver>,\n    progress: Progress,\n    loader: Option<Loader>,\n";
        let sources = BTreeMap::from([(
            "graph.rs".to_owned(),
            format!(
                "pub struct Builder {{\n{fields}}}\nimpl Builder {{\n    pub fn new(\n{fields}    ) -> Self {{\n        Self {{ cache, resolver, progress, loader }}\n    }}\n}}\n"
            ),
        )]);
        assert!(exact_findings(&sources, 3).is_empty());

        let schema = "#[derive(Debug, Clone)]\n#[serde(rename_all = \"camelCase\")]\npub struct Coverage {\n    pub start: usize,\n    pub end: usize,\n    pub count: i64,\n}\n";
        let sources = BTreeMap::from([
            ("cli.rs".to_owned(), schema.to_owned()),
            ("runtime.rs".to_owned(), schema.to_owned()),
        ]);
        assert!(exact_findings(&sources, 3).is_empty());
    }

    #[test]
    fn excludes_java_directives_but_preserves_runtime_duplication() {
        let header = "package app;\nimport java.util.List;\nimport java.util.Map;\nimport static\n    java.util.Collections\n    .emptyList;\n";
        let sources = BTreeMap::from([
            (
                "First.java".to_owned(),
                format!("{header}class First {{}}\n"),
            ),
            (
                "Second.java".to_owned(),
                format!("{header}class Second {{}}\n"),
            ),
        ]);
        assert!(exact_findings(&sources, 3).is_empty());

        let body = "prepare();\nvalidate();\npersist();\n";
        let sources = BTreeMap::from([
            (
                "First.java".to_owned(),
                format!("{header}class First {{\n void first() {{\n{body} }}\n}}\n"),
            ),
            (
                "Second.java".to_owned(),
                format!("{header}class Second {{\n void second() {{\n{body} }}\n}}\n"),
            ),
        ]);
        let findings = exact_findings(&sources, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "First.java");
        assert_eq!(findings[0].line, 9);
        assert_eq!(findings[0].confidence, "high");
        assert_eq!(findings[0].related_files, ["Second.java:9-11"]);
    }

    #[test]
    fn preserves_java_runtime_on_a_directive_line() {
        let body = "import external.Type; class Common { void run() { prepare();\nvalidate();\npersist();\n}\n}\n";
        let sources = BTreeMap::from([
            (
                "first/Common.java".to_owned(),
                format!("package first;\n{body}"),
            ),
            (
                "second/Common.java".to_owned(),
                format!("package second;\n{body}"),
            ),
        ]);
        let findings = exact_findings(&sources, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "first/Common.java");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].related_files, ["second/Common.java:2-4"]);
    }

    #[test]
    fn excludes_java_override_getter_contracts_but_keeps_behavior() {
        let getters = "@Override\npublic Producer<Envelope<Wire>> getFirst() {\n return first;\n}\n@Override\npublic Producer<Envelope<Wire>> getSecond() {\n return this.second;\n}\n@java.lang.Override\npublic final Producer<Envelope<Wire>> getThird() {\n return third;\n}\n@Override\npublic Producer<Envelope<Wire>> getFourth() {\n return fourth;\n}\n";
        let unsupported = "@Override\npublic Producer<Envelope<Wire>> getMissing() {\n throw new UnsupportedOperationException();\n}\n";
        let sources_for = |methods: &str| {
            BTreeMap::from([
                (
                    "First.java".to_owned(),
                    format!("class First implements Contract {{\n{methods}{unsupported}}}\n"),
                ),
                (
                    "Second.java".to_owned(),
                    format!("class Second implements Contract {{\n{methods}{unsupported}}}\n"),
                ),
            ])
        };
        assert!(exact_findings(&sources_for(getters), 15).is_empty());

        let computed = getters
            .replace("return ", "return resolve(")
            .replace(';', ");");
        let observed = getters.replace(" return ", " audit();\n return ");
        for methods in [&computed, &observed] {
            let findings = exact_findings(&sources_for(methods), 15);
            assert_eq!(findings.len(), 1);
            assert_eq!(findings[0].path, "First.java");
            assert_eq!(findings[0].line, 2);
            assert_eq!(findings[0].confidence, "high");
        }

        let unannotated = getters
            .replace("@Override\n", "")
            .replace("@java.lang.Override\n", "");
        let findings = exact_findings(&sources_for(&unannotated), 6);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "First.java");
    }

    #[test]
    fn does_not_join_runtime_fragments_across_excluded_java_accessors() {
        let source = |name: &str, field: &str| {
            format!(
                "class {name} implements Contract {{ Object {field};\n{{\n prepare();\n validate();\n}}\n@Override\npublic Object getValue() {{\n return {field};\n}}\n{{\n persist();\n finish();\n}}\n}}\n"
            )
        };
        let sources = BTreeMap::from([
            ("First.java".to_owned(), source("First", "first")),
            ("Second.java".to_owned(), source("Second", "second")),
        ]);
        assert!(exact_findings(&sources, 3).is_empty());
    }

    #[test]
    fn preserves_runtime_sharing_a_java_accessor_line() {
        let body = "class Common implements Contract { Object value;\n@Override public Object getValue() { return value; } void run() { prepare();\nvalidate();\npersist();\n}\n}\n";
        let sources = BTreeMap::from([
            (
                "first/Common.java".to_owned(),
                format!("package first;\n{body}"),
            ),
            (
                "second/Common.java".to_owned(),
                format!("package second;\n{body}"),
            ),
        ]);
        let findings = exact_findings(&sources, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "first/Common.java");
        assert_eq!(findings[0].line, 2);
    }

    #[test]
    fn excludes_rust_import_and_attribute_only_spans() {
        let metadata = "#![forbid(unsafe_code)]\n#![no_std]\nuse math::{\n    Vec3,\n    Vec4,\n};\n#[cfg(feature = \"reflect\")]\nuse reflect::prelude::*;\n#[derive(Debug, Clone)]\n#[cfg_attr(\n    feature = \"reflect\",\n    derive(Reflect),\n)]\nextern crate alloc;\n";
        let sources = BTreeMap::from([
            (
                "first.rs".to_owned(),
                format!("{metadata}pub struct First;\n"),
            ),
            (
                "second.rs".to_owned(),
                format!("{metadata}pub struct Second;\n"),
            ),
        ]);
        assert!(exact_findings(&sources, 3).is_empty());
    }

    #[test]
    fn preserves_rust_algorithm_bodies_across_trait_contracts() {
        let methods = "#[inline]\nfn interpolate(a: &Self, b: &Self, t: f32) -> Self {\n    a.slerp(*b, t)\n}\n#[inline]\nfn blend(inputs: impl Iterator<Item = BlendInput<Self>>) -> Self {\n    let mut value = Self::IDENTITY;\n    for BlendInput {\n        weight,\n        value: incoming_value,\n        additive,\n    } in inputs\n    {\n        if additive {\n            value = Self::slerp(Self::IDENTITY, incoming_value, weight) * value;\n        } else {\n            value = Self::interpolate(&value, &incoming_value, weight);\n        }\n    }\n    value\n}\n";
        let sources = BTreeMap::from([(
            "animation.rs".to_owned(),
            format!(
                "impl Animatable for Quat {{\n{methods}}}\nimpl Animatable for Rot2 {{\n{methods}}}\n"
            ),
        )]);
        let findings = exact_findings(&sources, 15);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "duplicate-block");
        assert_eq!(findings[0].path, "animation.rs");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].confidence, "high");
        assert_eq!(findings[0].related_files.len(), 1);
    }

    #[test]
    fn excludes_ambient_modules_but_preserves_typescript_runtime_logic() {
        let declarations = "interface Contract {\n  read(value: string): void;\n  write(value: string): void;\n  close(): void;\n}\n";
        for suffix in [".d.ts", ".d.mts", ".d.cts"] {
            let sources = BTreeMap::from([
                (format!("first{suffix}"), declarations.to_owned()),
                (format!("second{suffix}"), declarations.to_owned()),
            ]);
            assert!(exact_findings(&sources, 3).is_empty());
        }
        let runtime = format!(
            "{declarations}function execute(value: string) {{\n  const ready = normalize(value);\n  const checked = validate(ready);\n  return persist(checked);\n}}\n"
        );
        let sources = BTreeMap::from([
            ("first.ts".to_owned(), runtime.clone()),
            ("second.ts".to_owned(), runtime),
        ]);
        assert_eq!(exact_findings(&sources, 3).len(), 1);
    }

    #[test]
    fn distinguishes_static_enum_membership_tables_from_algorithm_arms() {
        let labels = "match self {\n    Self::Alpha\n    | Self::Beta\n    | Self::Gamma\n    | Self::Delta => true,\n";
        let sources = BTreeMap::from([(
            "models.rs".to_owned(),
            format!(
                "fn supports_tools(&self) -> bool {{\n{labels}    _ => false,\n}}\n}}\nfn supports_images(&self) -> bool {{\n{labels}    _ => self.fallback(),\n}}\n}}\n"
            ),
        )]);
        assert!(exact_findings(&sources, 3).is_empty());

        let algorithm = "match input {\n    State::Ready => prepare(input),\n    State::Pending => schedule(input),\n    State::Failed => retry(input),\n}\nfinish(input);\n";
        let sources = BTreeMap::from([
            ("first.rs".to_owned(), algorithm.to_owned()),
            ("second.rs".to_owned(), algorithm.to_owned()),
        ]);
        assert_eq!(exact_findings(&sources, 3).len(), 1);
    }

    #[test]
    fn keeps_callback_algorithms_comparable() {
        let body = "    let source = resolve(input.source_path).await;\n    let destination = resolve(input.destination_path).await;\n    let escapes = collect_symlink_escapes(source, destination);\n    if !escapes.is_empty() {\n        authorize(escapes).await?;\n    }\n    validate_sensitive_settings(source, destination).await?;\n";
        let sources = BTreeMap::from([
            (
                "copy.rs".to_owned(),
                format!(
                    "cx.spawn(async move |cx| {{\n{body}    copy(source, destination);\n}});\n"
                ),
            ),
            (
                "move.rs".to_owned(),
                format!(
                    "cx.spawn(async move |cx| {{\n{body}    rename(source, destination);\n}});\n"
                ),
            ),
        ]);
        assert_eq!(exact_findings(&sources, 3).len(), 1);
    }

    #[test]
    fn repeated_conditions_exclude_rust_literal_comments_and_test_support() {
        let condition = "    if size.width <= 0 || size.height <= 0 {\n        return;\n    }\n";
        let source = format!(
            "fn production() {{\n{condition}}}\n#[cfg(any(test, feature = \"test-support\"))]\nfn support_one() {{\n{condition}}}\n#[cfg(test)]\nfn support_two() {{\n{condition}}}\nconst DOCUMENT: &str = r#\"\n{condition}{condition}{condition}\"#;\n/*\n{condition}{condition}{condition}*/\n"
        );
        let sources = BTreeMap::from([("renderer.rs".to_owned(), source)]);
        assert!(repeated_condition_findings(&sources).is_empty());
        let source = format!(
            "fn first() {{\n{condition}}}\nfn second() {{\n{condition}}}\nfn third() {{\n{condition}}}\n"
        );
        let findings =
            repeated_condition_findings(&BTreeMap::from([("renderer.rs".to_owned(), source)]));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "repeated-condition");
        assert_eq!(findings[0].path, "renderer.rs");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].related_files.len(), 2);
    }

    #[test]
    fn retains_duplicate_group_and_location_caps() {
        let mut sources = BTreeMap::new();
        for index in 0..55 {
            let block = format!("prepare_{index}();\nvalidate_{index}();\npersist_{index}();\n");
            sources.insert(format!("{index:02}_a.rs"), block.clone());
            sources.insert(format!("{index:02}_b.rs"), block);
        }
        assert_eq!(exact_group_count(&sources, 3), 50);
        let findings = exact_findings(&sources, 3);
        assert_eq!(findings.len(), 50);
        for (index, finding) in findings.iter().enumerate() {
            assert_eq!(finding.path, format!("{index:02}_a.rs"));
            assert_eq!((finding.line, finding.end_line), (1, 3));
            assert_eq!(finding.related_files, [format!("{index:02}_b.rs:1-3")]);
        }

        let sources = (0..40)
            .map(|index| {
                (
                    format!("{index:02}.rs"),
                    "prepare();\nvalidate();\npersist();\n".to_owned(),
                )
            })
            .collect();
        let findings = exact_findings(&sources, 3);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].related_files.len(), 31);
        assert_eq!(
            findings[0].related_files,
            (1..32)
                .map(|index| format!("{index:02}.rs:1-3"))
                .collect::<Vec<_>>()
        );
    }
}
