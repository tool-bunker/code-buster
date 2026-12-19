mod comparison;
mod http;
mod python;
mod renames;

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::duplication::{structural_keyword, structural_tokens};
use crate::findings::{Finding, Severity};
use crate::function_sources::FunctionSource;
use crate::source_analysis_context::SourceAnalysisContext;

const MAX_NEAR_DUPLICATE_GROUPS: usize = 60;
const MAX_PARALLEL_CONTRACTS: usize = 30;

struct TokenizedFragment<'a> {
    fragment: &'a FunctionSource,
    tokens: Vec<String>,
    body: OnceCell<BodyKind>,
    renamed: OnceCell<Option<renames::RenamedSource>>,
}

struct NearDuplicateIndex<'a> {
    candidates: Vec<TokenizedFragment<'a>>,
    buckets: BTreeMap<String, Vec<usize>>,
}

type NearDuplicateGroups = BTreeMap<usize, Vec<(usize, f64)>>;

#[derive(Clone)]
struct ContractSignature {
    id: String,
    label: String,
    confidence: &'static str,
    offset: usize,
}

struct ContractOccurrence<'a> {
    fragment: &'a FunctionSource,
    signature: ContractSignature,
}

pub fn near_duplicate_functions(
    fragments: &[FunctionSource],
    context: &SourceAnalysisContext<'_>,
) -> Vec<Finding> {
    let index = index_near_duplicate_candidates(fragments, context);
    let groups = assemble_near_duplicate_groups(&index);
    emit_near_duplicate_findings(&index.candidates, groups)
}

fn long_enough(
    fragment: &FunctionSource,
    source: &str,
    context: &SourceAnalysisContext<'_>,
) -> bool {
    if !fragment.path.ends_with(".dart") {
        return source.trim_end().split('\n').take(7).count() == 7;
    }
    // Dart source is flattened. Its reported span can also include attached
    // documentation and annotations, which do not count toward the threshold.
    let start = fragment.line.saturating_sub(1);
    let Some(lines) = context
        .masked_lines(&fragment.path)
        .get(start..fragment.end_line)
    else {
        return false;
    };
    lines
        .iter()
        .skip_while(|line| crate::languages::dart::is_attachable_declaration_prefix(line.trim()))
        .take(7)
        .count()
        == 7
}

fn index_near_duplicate_candidates<'a>(
    fragments: &'a [FunctionSource],
    context: &SourceAnalysisContext<'_>,
) -> NearDuplicateIndex<'a> {
    let mut candidates = Vec::new();
    let mut buckets: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for fragment in fragments {
        if fragment.name.starts_with("accept") && fragment.name.ends_with("Visitor") {
            continue;
        }
        let Some(source) = comparison::source(fragment) else {
            continue;
        };
        if !long_enough(fragment, &source, context) {
            continue;
        }
        let candidate = TokenizedFragment {
            fragment,
            tokens: if fragment.path.ends_with(".java") {
                crate::duplication::java_structural_tokens(&source)
            } else {
                structural_tokens(&source)
            },
            body: OnceCell::new(),
            renamed: OnceCell::new(),
        };
        if !(20..=400).contains(&candidate.tokens.len()) {
            continue;
        }
        let candidate_index = candidates.len();
        buckets
            .entry(shape_key(&candidate))
            .or_default()
            .push(candidate_index);
        candidates.push(candidate);
    }
    NearDuplicateIndex {
        candidates,
        buckets,
    }
}

// A shared try/catch shell can outweigh the only operation in a short wrapper.
// Limit this check to a single direct call and a constant fallback.
static FALLBACK_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\A[^{}]*\{\s*try\s*\{\s*return\s+(?:await\s+)?",
        r"(?:[\w$]+\s*\.\s*)*([\w$]+)\s*\([\w$.,\s]*\)\s*;?\s*\}",
        r"\s*catch\s*(?:\([\w$.,\s:]*\))?\s*\{\s*return\s+(?:null|false|undefined)",
        r"\s*;?\s*\}\s*\}\s*;?\s*\z"
    ))
    .expect("fixed fallback wrapper pattern")
});

// JavaScript extraction blanks nested callbacks, so the surrounding
// property read and guard can dominate two unrelated operations.
static GUARDED_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\A\s*=>\s*\{\s*(?:const|let|var)\s+([\w$]+)\s*=\s*[\w$]+(?:\s*\.\s*[\w$]+)+\s*;?",
        r"\s*if\s*\(\s*([\w$]+)\s*\)\s*\{\s*(?:[\w$]+\s*\.\s*)*([\w$]+)",
        r"\s*\([\w$.,\s]*\)\s*;?\s*\}\s*\}\s*\z"
    ))
    .expect("fixed guarded callback pattern")
});

enum BodyKind {
    Stub,
    SingleCall(String),
    Other,
}

impl TokenizedFragment<'_> {
    // Only inspect bodies that passed the distance check. A fragment may
    // participate in many pairs, including as a later group's anchor.
    fn body_kind(&self) -> &BodyKind {
        self.body.get_or_init(|| {
            if self.fragment.path.ends_with(".py") {
                return if crate::object_soup_rules::python_stub(&self.fragment.source) {
                    BodyKind::Stub
                } else {
                    BodyKind::Other
                };
            }
            wrapper_call(self.fragment).map_or(BodyKind::Other, BodyKind::SingleCall)
        })
    }
}

fn wrapper_call(fragment: &FunctionSource) -> Option<String> {
    let source = &fragment.source;
    let path = &fragment.path;
    let guarded = fragment.name == "<anonymous>"
        && source.starts_with("=>")
        && source.contains("if")
        && matches!(
            crate::trivial_wrappers::source_language(path),
            Some("javascript" | "typescript")
        );
    let fallback = source.contains("try") && source.contains("catch");
    if !guarded && !fallback {
        return None;
    }
    let masked = crate::duplication::duplication_mask(path, source)?;
    if guarded && let Some(call) = GUARDED_CALL.captures(&masked) {
        return (call[1] == call[2]).then(|| call[3].to_owned());
    }
    Some(FALLBACK_CALL.captures(&masked)?[1].to_owned())
}

fn qualify_near_duplicate_similarity(
    left: &TokenizedFragment<'_>,
    right: &TokenizedFragment<'_>,
) -> Option<f64> {
    let longest = left.tokens.len().max(right.tokens.len());
    let max_edits = longest * 14 / 100;
    if left.tokens == right.tokens {
        if left.fragment.source == right.fragment.source {
            return None;
        }
        let left = left
            .renamed
            .get_or_init(|| renames::normalize(left.fragment))
            .as_ref()?;
        let right = right
            .renamed
            .get_or_init(|| renames::normalize(right.fragment))
            .as_ref()?;
        return left.matches(right).then_some(1.0);
    }
    let distance = edit_distance(&left.tokens, &right.tokens, max_edits)?;
    match (left.body_kind(), right.body_kind()) {
        (BodyKind::Stub, _) | (_, BodyKind::Stub) => None,
        (BodyKind::SingleCall(a), BodyKind::SingleCall(b)) if a != b => None,
        _ => Some(1.0 - distance as f64 / longest as f64),
    }
}

fn assemble_near_duplicate_groups(index: &NearDuplicateIndex<'_>) -> NearDuplicateGroups {
    let mut groups = BTreeMap::new();
    for bucket in index.buckets.values() {
        // Once linked, a function need not be compared as a target again.
        // It can still anchor a different group if a later function matches
        // it but did not match the first anchor.
        let mut remaining = bucket.clone();
        for &anchor in bucket {
            if remaining.is_empty() {
                break;
            }
            let mut matches = Vec::new();
            remaining.retain(|&target| {
                if target <= anchor {
                    return false;
                }
                let Some(score) = qualify_near_duplicate_similarity(
                    &index.candidates[anchor],
                    &index.candidates[target],
                ) else {
                    return true;
                };
                matches.push((target, score));
                false
            });
            if !matches.is_empty() {
                groups.insert(anchor, matches);
            }
        }
    }
    groups
}

fn emit_near_duplicate_findings(
    candidates: &[TokenizedFragment<'_>],
    groups: NearDuplicateGroups,
) -> Vec<Finding> {
    groups
        .into_iter()
        .take(MAX_NEAR_DUPLICATE_GROUPS)
        .map(|(index, matches)| group_finding(candidates, index, &matches))
        .collect()
}

fn group_finding(
    candidates: &[TokenizedFragment<'_>],
    index: usize,
    matches: &[(usize, f64)],
) -> Finding {
    let item = candidates[index].fragment;
    let similarity = matches.iter().map(|(_, score)| *score).fold(1.0, f64::min);
    let other = candidates[matches[0].0].fragment;
    let percent = (similarity * 100.0).floor() as usize;
    let message = if matches.len() > 1 {
        format!(
            "{} is at least {percent}% structurally similar to {} other functions",
            item.name,
            matches.len()
        )
    } else if percent == 100 {
        format!(
            "{} matches {}:{} after renaming parameters or locals",
            item.name, other.path, other.line
        )
    } else {
        format!(
            "{} is {percent}% structurally similar to {}",
            item.name, other.name
        )
    };
    Finding {
        code: "near-duplicate-function".to_owned(),
        severity: Severity::Info,
        path: item.path.clone(),
        line: item.line,
        end_line: item.end_line,
        message,
        confidence: if similarity >= 0.93 { "high" } else { "medium" }.to_owned(),
        why: "The functions have nearly the same operations and control flow despite identifier or literal differences.".to_owned(),
        suggestion: "Consider a shared function when these implementations should evolve together.".to_owned(),
        related_files: matches.iter().map(|(target, _)| {
            let other = candidates[*target].fragment;
            format!("{}:{}-{}", other.path, other.line, other.end_line)
        }).collect(),
        snippet: item.source.split('\n').take(3).collect::<Vec<_>>().join("\n"),
        code_flow: Vec::new(),
    }
}

pub fn parallel_contract_implementations(fragments: &[FunctionSource]) -> Vec<Finding> {
    let mut ordered: Vec<&FunctionSource> = fragments.iter().collect();
    ordered.sort_by(|left, right| {
        left.path
            .cmp(&right.path)
            .then_with(|| left.line.cmp(&right.line))
    });
    let mut groups = BTreeMap::new();
    for fragment in ordered {
        for signature in contract_signatures(fragment) {
            let occurrence = ContractOccurrence {
                fragment,
                signature,
            };
            // Parents precede nested functions. Let the innermost function
            // own shared evidence at the same physical location.
            let location = (fragment.path.as_str(), occurrence_line(&occurrence));
            groups
                .entry(occurrence.signature.id.clone())
                .or_insert_with(BTreeMap::new)
                .insert(location, occurrence);
        }
    }
    let mut findings = Vec::new();
    for locations in groups.values() {
        if findings.len() >= MAX_PARALLEL_CONTRACTS {
            break;
        }
        let mut occurrences = locations.values();
        let Some(primary) = occurrences.next() else {
            continue;
        };
        let Some(comparison) = occurrences.find(|item| item.fragment.path != primary.fragment.path)
        else {
            continue;
        };
        let similarity = sequence_similarity(
            &structural_tokens(&primary.fragment.source),
            &structural_tokens(&comparison.fragment.source),
        );
        if similarity >= 0.999 {
            continue;
        }
        let percent = (similarity * 100.0).round() as usize;
        findings.push(Finding {
            code: "parallel-contract-implementation".to_owned(),
            severity: Severity::Info,
            path: primary.fragment.path.clone(),
            line: occurrence_line(primary),
            end_line: primary.fragment.end_line,
            message: format!(
                "{} functions independently implement {}; normalized bodies are {percent}% similar",
                locations.len(), primary.signature.label
            ),
            confidence: primary.signature.confidence.to_owned(),
            why: "Separate implementations of one external contract can drift when generated or maintained independently.".to_owned(),
            suggestion: "Review whether one implementation should own this contract, then delegate or share its typed decoder and policy.".to_owned(),
            related_files: locations
                .values()
                .skip(1)
                .map(|item| {
                    format!(
                        "{}:{}-{}",
                        item.fragment.path,
                        occurrence_line(item),
                        item.fragment.end_line
                    )
                })
                .collect(),
            snippet: format!(
                "{}: {}; structural similarity {percent}%",
                primary.fragment.name, primary.signature.label
            ),
            code_flow: Vec::new(),
        });
    }
    findings
}

fn shape_key(fragment: &TokenizedFragment<'_>) -> String {
    let extension = Path::new(&fragment.fragment.path)
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or_default();
    let shape = fragment
        .tokens
        .iter()
        .filter(|token| {
            token.as_str() != "ID"
                && token.as_str() != "NUM"
                && token.as_str() != "STR"
                && (!token.starts_with(|character: char| {
                    character.is_ascii_alphabetic() || character == '_'
                }) || structural_keyword(token))
        })
        .take(12)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(",");
    format!("{extension}|{shape}")
}

fn sequence_similarity(left: &[String], right: &[String]) -> f64 {
    let longest = left.len().max(right.len());
    if longest == 0 {
        return 1.0;
    }
    let distance = edit_distance(left, right, longest).unwrap_or(longest);
    1.0 - distance as f64 / longest as f64
}

// A path outside the diagonal band already requires more edits than allowed.
// Contract comparisons pass the full length and retain their exact scores.
fn edit_distance(left: &[String], right: &[String], limit: usize) -> Option<usize> {
    if left.len().abs_diff(right.len()) > limit {
        return None;
    }
    let prefix = left.iter().zip(right).take_while(|(a, b)| a == b).count();
    let (left, right) = (&left[prefix..], &right[prefix..]);
    let suffix = left
        .iter()
        .rev()
        .zip(right.iter().rev())
        .take_while(|(a, b)| a == b)
        .count();
    let (left, right) = (&left[..left.len() - suffix], &right[..right.len() - suffix]);
    let mut previous: Vec<usize> = (0..=right.len()).collect();
    let mut current = vec![limit + 1; right.len() + 1];
    for (i, token) in left.iter().enumerate() {
        let start = i.saturating_sub(limit);
        let end = (i + limit + 1).min(right.len());
        current[start] = if start == 0 { i + 1 } else { limit + 1 };
        if end < right.len() {
            current[end + 1] = limit + 1;
        }
        let mut minimum = current[start];
        for j in start..end {
            current[j + 1] = (previous[j + 1] + 1)
                .min(current[j] + 1)
                .min(previous[j] + usize::from(token != &right[j]));
            minimum = minimum.min(current[j + 1]);
        }
        if minimum > limit {
            return None;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[right.len()];
    (distance <= limit).then_some(distance)
}

fn contract_signatures(fragment: &FunctionSource) -> Vec<ContractSignature> {
    let source = &fragment.source;
    let mut signatures = BTreeMap::new();
    http::collect(fragment, &mut signatures);
    collect_json_signature(source, &mut signatures);
    collect_sql_signatures(source, &mut signatures);
    collect_config_signature(source, &mut signatures);
    signatures.into_values().collect()
}

fn collect_json_signature(source: &str, signatures: &mut BTreeMap<String, ContractSignature>) {
    let json_matches: Vec<_> = JSON_KEY.captures_iter(source).collect();
    let keys: BTreeSet<&str> = json_matches
        .iter()
        .filter_map(|captures| captures.get(1).map(|key| key.as_str()))
        .collect();
    if keys.len() < 3 {
        return;
    }
    let Some(offset) = json_matches
        .first()
        .and_then(|captures| captures.get(0))
        .map(|complete| complete.start())
    else {
        return;
    };
    let ordered = keys.into_iter().collect::<Vec<_>>();
    let schema = ordered.join(",");
    signatures.insert(
        format!("json:{schema}"),
        ContractSignature {
            id: format!("json:{schema}"),
            label: format!("JSON keys {}", ordered.join(", ")),
            confidence: "medium",
            offset,
        },
    );
}

fn collect_sql_signatures(source: &str, signatures: &mut BTreeMap<String, ContractSignature>) {
    for captures in SQL_CONTRACT.captures_iter(source) {
        let (Some(complete), Some(operation), Some(table)) =
            (captures.get(0), captures.get(1), captures.get(2))
        else {
            continue;
        };
        let operation = operation
            .as_str()
            .to_ascii_lowercase()
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();
        let suffix = &source[complete.end()..];
        let plausible = match operation.as_str() {
            "update" => SQL_UPDATE_SET.is_match(suffix),
            "insert" | "delete" => SQL_WRITE_TAIL.is_match(suffix),
            _ => true,
        };
        if !plausible {
            continue;
        }
        let table = table.as_str().to_ascii_lowercase();
        let id = format!("sql:{operation}:{table}");
        signatures.insert(
            id.clone(),
            ContractSignature {
                id,
                label: format!("SQL {operation} on {table}"),
                confidence: "high",
                offset: complete.start(),
            },
        );
    }
}

fn collect_config_signature(source: &str, signatures: &mut BTreeMap<String, ContractSignature>) {
    let config_matches: Vec<_> = CONFIG_KEY.captures_iter(source).collect();
    let environment_keys: BTreeSet<&str> = config_matches
        .iter()
        .filter_map(|captures| {
            captures
                .get(1)
                .or_else(|| captures.get(2))
                .or_else(|| captures.get(3))
                .map(|value| value.as_str())
        })
        .collect();
    if environment_keys.len() < 2 {
        return;
    }
    let Some(offset) = config_matches
        .first()
        .and_then(|captures| captures.get(0))
        .map(|complete| complete.start())
    else {
        return;
    };
    let ordered = environment_keys.into_iter().collect::<Vec<_>>();
    let contract = ordered.join(",");
    signatures.insert(
        format!("config:{contract}"),
        ContractSignature {
            id: format!("config:{contract}"),
            label: format!("configuration keys {}", ordered.join(", ")),
            confidence: "medium",
            offset,
        },
    );
}

fn occurrence_line(occurrence: &ContractOccurrence<'_>) -> usize {
    occurrence.fragment.line
        + occurrence.fragment.source[..occurrence.signature.offset]
            .bytes()
            .filter(|byte| *byte == b'\n')
            .count()
}

static JSON_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:json|map|data|body|payload)\s*\[\s*["']([^"']+)["']\s*\]"#)
        .expect("JSON key regex must compile")
});
static SQL_CONTRACT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(select\s+[^;\n]{1,200}?\s+from|insert\s+into|update|delete\s+from)\s+([a-z_][\w.]*)")
        .expect("SQL contract regex must compile")
});
static SQL_UPDATE_SET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^\s+set\b").expect("SQL update regex must compile"));
static CONFIG_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:Platform\.environment|process\.env)\s*(?:\[\s*["']([^"']+)["']\s*\]|\.\s*([A-Za-z_]\w*))|getenv\s*\(\s*["']([^"']+)["']"#)
        .expect("configuration key regex must compile")
});

// A bare word after the table often continues a sentence in UI copy.
// Allow punctuation, a statement boundary, or a SQL clause with an optional alias.
static SQL_WRITE_TAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^\s*(?:$|[^\w\s]|(?:(?:as\s+)?\w+\s+)?(?:values?|select|default|set|with|where|using|returning|order|limit|output|partition|on)\b)")
        .expect("fixed SQL write continuation pattern")
});
