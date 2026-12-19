mod async_usage;
mod boundaries;
mod conversions;
mod file_buffering;
mod lexical;
mod lint_policy;
mod modules;
mod panic_invariants;
mod performance;
mod secrets;
mod simple;
mod syntax;
mod unsafe_code;

#[cfg(test)]
mod tests;

use crate::findings::{Finding, Severity};
#[cfg(test)]
use crate::function_sources;
use crate::function_sources::FunctionSource;
use crate::languages::rust::regex_contracts::RegexContracts;
use crate::languages::rust::test_scopes;
use crate::object_soup_rules;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use async_usage::{
    analyze_async_blocking, analyze_sync_lock_across_await, analyze_unbounded_channels,
};
use boundaries::{analyze_ffi_panics, analyze_shell_commands};
use conversions::analyze_impl_into;
pub(crate) use lexical::{
    RustProductionSource, blank_test_lines, function_lexical_facts, rust_comment_ranges,
    source_lexical_mask,
};
use lexical::{rust_literal_end, rust_string_body, scan_rust};
use performance::{
    RustScopeIndex, analyze_format_append, analyze_format_collect, analyze_loop_chars_nth,
    analyze_loop_front_insertion, analyze_loop_front_removal, analyze_loop_membership,
    analyze_loop_regex, analyze_map_double_lookup, rust_loops,
};
use regex::Regex;
use secrets::analyze_hardcoded_secrets;
use simple::analyze_simple_rules;
use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::time::Instant;
use syntax::{matching_delimiter, skip_ascii_whitespace, top_level_ranges};
use unsafe_code::{
    analyze_manual_send_sync, analyze_raw_ownership, analyze_static_mut, analyze_unsafe_blocks,
    inherited_unsafe_policy_files,
};

#[cfg(test)]
pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let functions = function_sources::extract(sources);
    analyze_with_functions(sources, &functions)
}

pub struct RustAnalysisOutput {
    pub findings: Vec<Finding>,
    pub shared_durations_microseconds: BTreeMap<String, u128>,
    pub rule_durations_microseconds: BTreeMap<String, u128>,
}

#[cfg(test)]
pub fn analyze_with_functions(
    sources: &BTreeMap<String, String>,
    functions: &[FunctionSource],
) -> Vec<Finding> {
    analyze_profiled(
        &SourceAnalysisContext::unmasked(sources),
        functions,
        false,
        None,
    )
    .findings
}

pub(crate) fn needs_functions(selected: Option<&str>) -> bool {
    matches!(
        selected,
        None | Some(
            "rust-object-soup"
                | "rust-repeated-dynamic-map-shape"
                | "rust-linear-membership-in-loop"
                | "rust-vec-front-removal-in-loop"
                | "rust-vec-front-insertion-in-loop"
                | "rust-map-double-lookup"
                | "rust-format-append"
        )
    )
}

pub fn analyze_profiled(
    context: &SourceAnalysisContext<'_>,
    functions: &[FunctionSource],
    collect_timings: bool,
    selected: Option<&str>,
) -> RustAnalysisOutput {
    let sources = context.sources();
    let mut findings = Vec::new();
    let mut shared_durations = BTreeMap::new();
    let mut rule_durations = BTreeMap::new();
    macro_rules! run {
        ($name:literal, $ids:pat, $analysis:expr) => {
            if matches!(selected, None | Some($ids)) {
                if collect_timings {
                    let started = Instant::now();
                    $analysis;
                    record_duration(&mut rule_durations, $name, started);
                } else {
                    $analysis;
                }
            }
        };
    }
    let started = collect_timings.then(Instant::now);
    let scope_index = RustScopeIndex::new(functions);
    let inherited_unsafe_policy = matches!(selected, None | Some("rust-undocumented-unsafe-block"))
        .then(|| inherited_unsafe_policy_files(sources));
    if let Some(started) = started {
        record_duration(&mut shared_durations, "rust-scope-index", started);
    }
    run!(
        "rust-object-soup",
        "rust-object-soup" | "rust-repeated-dynamic-map-shape",
        { findings.extend(object_soup_rules::rust(functions)) }
    );
    let mut test_modules = BTreeMap::new();
    for (path, source) in sources.iter().filter(|(path, _)| path.ends_with(".rs")) {
        let started = collect_timings.then(Instant::now);
        let file = RustFile::new(source);
        if matches!(
            selected,
            None | Some("rust-panic-macro" | "rust-expect" | "rust-unwrap")
        ) {
            modules::record_test_modules(context, path, &file, &mut test_modules);
        }
        if let Some(started) = started {
            record_duration(&mut shared_durations, "rust-file-index", started);
        }
        analyze_simple_rules(
            path,
            &file,
            &mut findings,
            collect_timings,
            &mut rule_durations,
            selected,
        );
        run!("rust-hardcoded-secrets", "rust-hardcoded-secret", {
            analyze_hardcoded_secrets(path, &file, &mut findings)
        });
        run!("rust-unsafe-blocks", "rust-undocumented-unsafe-block", {
            analyze_unsafe_blocks(
                path,
                &file,
                inherited_unsafe_policy
                    .as_ref()
                    .is_some_and(|paths| paths.contains(path)),
                &mut findings,
            )
        });
        run!("rust-static-mut", "rust-static-mut", {
            analyze_static_mut(path, &file, &mut findings)
        });
        run!("rust-raw-ownership", "rust-raw-ownership-reconstruction", {
            analyze_raw_ownership(path, &file, &mut findings)
        });
        run!("rust-impl-into", "rust-impl-into-instead-of-from", {
            analyze_impl_into(path, &file, &mut findings)
        });
        run!("rust-manual-send-sync", "rust-manual-send-sync-impl", {
            analyze_manual_send_sync(path, &file, &mut findings)
        });
        run!("rust-shell-command", "rust-command-shell", {
            analyze_shell_commands(path, &file, &mut findings)
        });
        run!("rust-ffi-panic", "rust-panic-across-ffi-boundary", {
            analyze_ffi_panics(path, &file, &mut findings)
        });
        run!("rust-async-blocking", "rust-blocking-call-in-async", {
            analyze_async_blocking(path, &file, &mut findings)
        });
        run!("rust-lock-across-await", "rust-sync-lock-across-await", {
            analyze_sync_lock_across_await(path, &file, &mut findings)
        });
        let loops = OnceCell::new();
        run!("rust-loop-performance", "rust-regex-created-in-loop", {
            let loops = loops.get_or_init(|| rust_loops(&file));
            analyze_loop_regex(path, &file, loops, &mut findings)
        });
        run!("rust-loop-performance", "rust-linear-membership-in-loop", {
            let loops = loops.get_or_init(|| rust_loops(&file));
            analyze_loop_membership(path, &file, loops, scope_index.linear(path), &mut findings)
        });
        run!("rust-loop-performance", "rust-vec-front-removal-in-loop", {
            let loops = loops.get_or_init(|| rust_loops(&file));
            analyze_loop_front_removal(path, &file, loops, scope_index.linear(path), &mut findings)
        });
        run!(
            "rust-loop-performance",
            "rust-vec-front-insertion-in-loop",
            {
                let loops = loops.get_or_init(|| rust_loops(&file));
                analyze_loop_front_insertion(
                    path,
                    &file,
                    loops,
                    scope_index.linear(path),
                    &mut findings,
                )
            }
        );
        run!("rust-loop-performance", "rust-chars-nth-in-loop", {
            let loops = loops.get_or_init(|| rust_loops(&file));
            analyze_loop_chars_nth(path, &file, loops, &mut findings)
        });
        run!(
            "rust-loop-performance",
            "rust-unbuffered-file-write-in-loop",
            {
                let loops = loops.get_or_init(|| rust_loops(&file));
                file_buffering::analyze(path, &file, loops, &mut findings)
            }
        );
        run!("rust-map-double-lookup", "rust-map-double-lookup", {
            analyze_map_double_lookup(path, &file, scope_index.maps(path), &mut findings)
        });
        run!("rust-format-allocation", "rust-format-append", {
            analyze_format_append(path, &file, scope_index.strings(path), &mut findings)
        });
        run!("rust-format-allocation", "rust-format-collect", {
            analyze_format_collect(path, &file, &mut findings)
        });
        run!("rust-unbounded-channel", "rust-unbounded-channel", {
            analyze_unbounded_channels(path, &file, &mut findings)
        });
    }
    findings.retain(|finding| {
        !matches!(
            finding.code.as_str(),
            "rust-panic-macro" | "rust-expect" | "rust-unwrap"
        ) || test_modules.get(&finding.path) != Some(&true)
    });
    RustAnalysisOutput {
        findings,
        shared_durations_microseconds: shared_durations,
        rule_durations_microseconds: rule_durations,
    }
}

fn record_duration(durations: &mut BTreeMap<String, u128>, name: &str, started: Instant) {
    *durations.entry(name.to_owned()).or_default() += started.elapsed().as_micros();
}

#[derive(Clone, Copy)]
struct RustLoop {
    body_start: usize,
    body_end: usize,
}

#[derive(Clone, Copy)]
struct CommentRange {
    start: usize,
    end: usize,
}

struct RustFile<'a> {
    source: &'a str,
    masked: String,
    comments_masked: String,
    comments: Vec<CommentRange>,
    line_starts: Vec<usize>,
    test_lines: BTreeSet<usize>,
    regex_contracts: OnceCell<RegexContracts>,
    panic_contracts: OnceCell<Vec<(usize, usize, bool)>>,
}

impl<'a> RustFile<'a> {
    fn new(source: &'a str) -> Self {
        let (masked, comments_masked, comments) = scan_rust(source);
        let test_lines = test_scopes::test_lines(source, &masked);
        let line_starts = std::iter::once(0)
            .chain(
                source
                    .bytes()
                    .enumerate()
                    .filter_map(|(offset, byte)| (byte == b'\n').then_some(offset + 1)),
            )
            .collect();
        Self {
            source,
            masked,
            comments_masked,
            comments,
            line_starts,
            test_lines,
            regex_contracts: OnceCell::new(),
            panic_contracts: OnceCell::new(),
        }
    }

    fn line_at(&self, offset: usize) -> usize {
        self.line_starts
            .partition_point(|start| *start <= offset.min(self.source.len()))
    }

    fn excluded(&self, offset: usize) -> bool {
        self.test_lines.contains(&(self.line_at(offset) - 1))
    }

    fn matching(&self, open: usize, opening: u8, closing: u8) -> Option<usize> {
        let bytes = self.masked.as_bytes();
        if bytes.get(open) != Some(&opening) {
            return None;
        }
        let mut depth = 0usize;
        for (index, byte) in bytes.iter().enumerate().skip(open) {
            if *byte == opening {
                depth += 1;
            } else if *byte == closing {
                depth -= 1;
                if depth == 0 {
                    return Some(index);
                }
            }
        }
        None
    }

    fn comment_block_ending_at(&self, index: usize) -> &'a str {
        let mut first = index;
        while first > 0
            && self.source[self.comments[first - 1].end..self.comments[first].start]
                .trim()
                .is_empty()
        {
            first -= 1;
        }
        &self.source[self.comments[first].start..self.comments[index].end]
    }

    fn has_safety_rationale(&self, unsafe_offset: usize, open_brace: usize) -> bool {
        self.safety_rationale(unsafe_offset, open_brace).is_some()
    }

    fn safety_rationale(&self, unsafe_offset: usize, open_brace: usize) -> Option<&str> {
        self.preceding_safety_rationale(unsafe_offset).or_else(|| {
            self.comments
                .iter()
                .find(|comment| {
                    comment.start > open_brace
                        && self.source[open_brace + 1..comment.start].trim().is_empty()
                })
                .map(|comment| &self.source[comment.start..comment.end])
                .filter(|rationale| SAFETY_COMMENT.is_match(rationale))
        })
    }

    fn preceding_safety_rationale(&self, unsafe_offset: usize) -> Option<&str> {
        let index = self
            .comments
            .iter()
            .rposition(|comment| comment.end <= unsafe_offset)?;
        let last = self.comments[index];
        let gap = &self.masked[last.end..unsafe_offset];
        if !(is_safety_expression_prefix(gap)
            || is_safety_setup_prelude(gap)
            || STRUCT_UPDATE_PREFIX.is_match(gap)
            || STRUCT_MATCH_ARM_PREFIX.is_match(gap)
            || self.is_containing_macro_prefix(last.end, unsafe_offset))
        {
            return None;
        }
        let rationale = self.comment_block_ending_at(index);
        SAFETY_COMMENT.is_match(rationale).then_some(rationale)
    }

    fn is_containing_macro_prefix(&self, comment_end: usize, unsafe_offset: usize) -> bool {
        let gap = &self.masked[comment_end..unsafe_offset];
        RUST_MACRO_EXPRESSION.find_iter(gap).any(|invocation| {
            let prefix = &gap[..invocation.start()];
            if !is_safety_expression_prefix(prefix) && !STRUCT_MATCH_ARM_PREFIX.is_match(prefix) {
                return false;
            }
            let open = comment_end + invocation.end() - 1;
            let opening = self.masked.as_bytes()[open];
            let closing = match opening {
                b'(' => b')',
                b'[' => b']',
                _ => b'}',
            };
            self.matching(open, opening, closing)
                .is_some_and(|close| unsafe_offset < close)
        })
    }
}

fn is_safety_setup_prelude(masked: &str) -> bool {
    let mut in_let = false;
    masked.lines().count() <= 6
        && masked.lines().all(|line| {
            let line = line.trim();
            if line.is_empty() {
                true
            } else if in_let {
                if line.contains(';') {
                    in_let = false;
                }
                true
            } else if line.starts_with("let ") {
                in_let = !line.contains(';');
                true
            } else {
                line.starts_with("#[") && line.ends_with(']')
            }
        })
}

fn is_safety_expression_prefix(masked: &str) -> bool {
    !masked
        .bytes()
        .any(|byte| matches!(byte, b';' | b'{' | b'}'))
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Rust rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message: message.to_owned(),
        confidence: "high".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static SAFETY_COMMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:SAFETY\b[ \t]*(?::[ \t]*)?|SAFE[ \t]*:[ \t]*)\S").unwrap()
});

static RUST_FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bfn\s+[A-Za-z_]\w*[^(;{]*\(")
        .expect("Rust function declaration regex must compile")
});

static STRUCT_UPDATE_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*\$?[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\s*\{\s*\.\.\s*$").unwrap()
});

static STRUCT_MATCH_ARM_PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*\s*\{[^{};]*\}\s*=>\s*$").unwrap()
});

static RUST_MACRO_EXPRESSION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*!\s*[\(\[{]").unwrap());
