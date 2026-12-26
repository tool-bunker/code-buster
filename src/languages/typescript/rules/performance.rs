mod formatters;
mod string_concat;

use super::syntax::{matching_delimiter, skip_ascii_whitespace, split_top_level};
use super::{
    AS_ALIAS, CALL_EXPRESSION, JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIER_PREFIX, SourceLine,
    finding, line_number,
};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

#[derive(Default)]
pub(super) struct PerformanceFacts {
    arrays: BTreeSet<String>,
    outer_arrays: BTreeSet<String>,
    string_concat_lines: BTreeSet<usize>,
    callback_membership_lines: BTreeSet<usize>,
    direct_sync_fs: BTreeSet<String>,
    fs_namespaces: BTreeSet<String>,
}

impl PerformanceFacts {
    pub(super) fn from_source(raw: &str, source: &str, syntax: &str, inside_loop: &[bool]) -> Self {
        let mut arrays = BTreeSet::new();
        let mut outer_arrays = BTreeSet::new();
        for capture in ARRAY_DECLARATION.captures_iter(source) {
            let name_match = capture.get(1).expect("array declaration has a name");
            if syntax[name_match.range()] != capture[1] {
                continue;
            }
            let name = capture[1].to_owned();
            arrays.insert(name.clone());
            if capture.get(0).is_some_and(|whole| {
                let line = line_number(source, whole.start());
                !inside_loop.get(line - 1).copied().unwrap_or(false)
            }) {
                outer_arrays.insert(name);
            }
        }
        let string_concat_lines = string_concat::growing_lines(source, syntax);
        let mut direct_sync_fs = BTreeSet::new();
        for pattern in [&*NODE_FS_IMPORT, &*NODE_FS_REQUIRE_DESTRUCTURE] {
            for binding in fs_bindings(pattern, source, syntax) {
                collect_sync_fs_names(binding, &mut direct_sync_fs);
            }
        }
        let fs_namespaces = fs_bindings(&NODE_FS_NAMESPACE_IMPORT, source, syntax)
            .chain(fs_bindings(&NODE_FS_REQUIRE_NAMESPACE, source, syntax))
            .map(str::to_owned)
            .collect();
        Self {
            callback_membership_lines: callback_membership_lines(raw, syntax, &arrays),
            arrays,
            outer_arrays,
            string_concat_lines,
            direct_sync_fs,
            fs_namespaces,
        }
    }

    pub(super) fn collect_source_findings(
        &self,
        path: &str,
        sink_source: &str,
        uncommented_source: &str,
        inside_loop: &[bool],
        findings: &mut Vec<Finding>,
    ) {
        findings.extend(accumulating_spread_findings(path, sink_source));
        findings.extend(filtered_first_match_findings(path, sink_source, self));
        findings.extend(buffer_concat_findings(path, sink_source, inside_loop));
        formatters::collect(path, uncommented_source, inside_loop, findings);
    }

    fn calls_sync_fs(&self, line: &str) -> bool {
        CALL_EXPRESSION.captures_iter(line).any(|capture| {
            let root = &capture[1];
            capture.get(2).map_or_else(
                || self.direct_sync_fs.contains(root),
                |method| self.fs_namespaces.contains(root) && method.as_str().ends_with("Sync"),
            )
        })
    }
}

// A callback may scan the current item's array once per callback invocation.
fn callback_membership_lines(
    raw: &str,
    syntax: &str,
    arrays: &BTreeSet<String>,
) -> BTreeSet<usize> {
    if arrays.is_empty() || !syntax.contains("for") || !syntax.contains("=>") {
        return BTreeSet::new();
    }
    let offsets = ARRAY_MEMBERSHIP
        .captures_iter(syntax)
        .filter(|capture| arrays.contains(&capture[2]))
        .filter_map(|capture| capture.get(2).map(|name| name.start()))
        .collect::<BTreeSet<_>>();
    if offsets.is_empty() {
        return BTreeSet::new();
    }
    super::expression_arrows::matching_lines(raw, syntax, |offset, _| offsets.contains(&offset))
}

// The unmasked specifier identifies Node's fs module. Check the binding
// against the syntax mask so import examples inside strings cannot enable it.
fn fs_bindings<'a>(
    pattern: &'a Regex,
    source: &'a str,
    syntax: &'a str,
) -> impl Iterator<Item = &'a str> {
    pattern.captures_iter(source).filter_map(|capture| {
        let binding = capture.get(1)?;
        syntax
            .get(binding.range())
            .filter(|code| !code.trim().is_empty())
    })
}

fn collect_sync_fs_names(imports: &str, output: &mut BTreeSet<String>) {
    for item in imports.split(',') {
        let mut names = AS_ALIAS.split(item.trim());
        let imported = names.next().unwrap_or("").trim();
        let local = names.next().unwrap_or(imported).trim();
        if imported.ends_with("Sync") && !local.is_empty() {
            output.insert(local.to_owned());
        }
    }
}

fn accumulating_spread_findings(path: &str, source: &str) -> Vec<Finding> {
    let mut findings = Vec::new();
    for reducer in REDUCE_CALL.find_iter(source) {
        let open = reducer.end() - 1;
        let Some(call_close) = matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        let Some((accumulator, body_start, body_end)) =
            reducer_callback(source, open + 1, call_close)
        else {
            continue;
        };
        for spread in SPREAD_IDENTIFIER.captures_iter(&source[body_start..body_end]) {
            if spread
                .get(1)
                .is_none_or(|name| name.as_str() != accumulator)
            {
                continue;
            }
            let Some(whole) = spread.get(0) else {
                continue;
            };
            let line = line_number(source, body_start + whole.start());
            findings.push(finding(
                "js-accumulating-spread",
                path,
                line,
                line,
                "spreading the reducer accumulator copies all accumulated values on every iteration",
                "high",
            ));
        }
    }
    findings
}

fn reducer_callback(
    source: &str,
    start: usize,
    call_close: usize,
) -> Option<(String, usize, usize)> {
    let mut cursor = skip_ascii_whitespace(source, start);
    let accumulator = if source.as_bytes().get(cursor) == Some(&b'(') {
        let parameters_end = matching_delimiter(source, cursor, b'(', b')')?;
        if parameters_end >= call_close {
            return None;
        }
        let first = source[cursor + 1..parameters_end].split(',').next()?.trim();
        if !JAVASCRIPT_IDENTIFIER.is_match(first) {
            return None;
        }
        cursor = skip_ascii_whitespace(source, parameters_end + 1);
        first.to_owned()
    } else {
        let identifier = JAVASCRIPT_IDENTIFIER_PREFIX.find(&source[cursor..])?;
        if identifier.start() != 0 {
            return None;
        }
        cursor += identifier.end();
        cursor = skip_ascii_whitespace(source, cursor);
        identifier.as_str().to_owned()
    };
    if source.as_bytes().get(cursor..cursor + 2) != Some(b"=>") {
        return None;
    }
    let body_start = skip_ascii_whitespace(source, cursor + 2);
    let opening = *source.as_bytes().get(body_start)?;
    let body_end = match opening {
        b'{' => matching_delimiter(source, body_start, b'{', b'}')? + 1,
        b'[' => matching_delimiter(source, body_start, b'[', b']')? + 1,
        b'(' => matching_delimiter(source, body_start, b'(', b')')? + 1,
        _ => source[body_start..call_close]
            .find(',')
            .map_or(call_close, |offset| body_start + offset),
    };
    (body_end <= call_close).then_some((accumulator, body_start, body_end))
}

fn filtered_first_match_findings(
    path: &str,
    source: &str,
    facts: &PerformanceFacts,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for filtered in FILTER_CALL.captures_iter(source) {
        let (Some(whole), Some(receiver)) = (filtered.get(0), filtered.get(1)) else {
            continue;
        };
        if !facts.arrays.contains(receiver.as_str()) {
            continue;
        }
        let open = whole.end() - 1;
        let Some(close) = matching_delimiter(source, open, b'(', b')') else {
            continue;
        };
        if !FILTER_FIRST_ACCESS.is_match(&source[close + 1..]) {
            continue;
        }
        let line = line_number(source, whole.start());
        findings.push(finding(
            "js-filter-first-match",
            path,
            line,
            line,
            "filter traverses the full array before selecting one match",
            "high",
        ));
    }
    findings
}
fn buffer_concat_findings(path: &str, source: &str, inside_loop: &[bool]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for assignment in BUFFER_CONCAT_ASSIGNMENT.captures_iter(source) {
        let (Some(whole), Some(destination)) = (assignment.get(0), assignment.get(1)) else {
            continue;
        };
        let array_open = whole.end() - 1;
        let Some(array_close) = matching_delimiter(source, array_open, b'[', b']') else {
            continue;
        };
        let Some(elements) = split_top_level(&source[array_open + 1..array_close]) else {
            continue;
        };
        if elements.len() < 2
            || !elements
                .iter()
                .any(|element| *element == destination.as_str())
        {
            continue;
        }
        let line = line_number(source, whole.start());
        if !inside_loop.get(line - 1).copied().unwrap_or(false) {
            continue;
        }
        findings.push(finding(
            "js-buffer-concat-in-loop",
            path,
            line,
            line,
            "Buffer.concat repeatedly copies the accumulated buffer inside a loop",
            "high",
        ));
    }
    findings
}

pub(super) fn analyze_performance(
    line: &SourceLine<'_>,
    facts: &PerformanceFacts,
    findings: &mut Vec<Finding>,
) {
    if line.inside_loop {
        analyze_repeated_performance(line, facts, findings);
    }
    if line.inside_async
        && !SYNC_FUNCTION_DECLARATION.is_match(line.sink_line)
        && facts.calls_sync_fs(line.syntax_line)
    {
        line.add(
            findings,
            "js-sync-io-in-async",
            "synchronous filesystem API is called inside async code",
        );
    }
}

fn analyze_repeated_performance(
    line: &SourceLine<'_>,
    facts: &PerformanceFacts,
    findings: &mut Vec<Finding>,
) {
    if REGEXP_CONSTRUCTOR.is_match(line.runtime_line)
        && CONSTANT_REGEXP.is_match(line.uncommented_line)
    {
        line.add(
            findings,
            "js-regexp-created-in-loop",
            "constant regular expression is compiled inside a loop",
        );
    }
    if ARRAY_MEMBERSHIP
        .captures_iter(line.runtime_line)
        .any(|capture| {
            // A field on the current item changes each iteration. In an inner
            // loop the outer item's array is shared again.
            let root = capture.get(1).map_or(&capture[2], |m| m.as_str());
            facts.arrays.contains(&capture[2])
                && (line.iteration_item != Some(root)
                    || facts.callback_membership_lines.contains(&line.index))
        })
    {
        line.add(
            findings,
            "js-linear-membership-in-loop",
            "linear array membership is checked inside a loop",
        );
    }
    if facts.string_concat_lines.contains(&line.index) {
        line.add(
            findings,
            "js-string-concat-in-loop",
            "immutable string is concatenated inside a loop",
        );
    }
    if repeatedly_copies_growing_array(line.runtime_line, facts) {
        line.add(
            findings,
            "js-growing-array-copy-in-loop",
            "rebuilding an array from its previous value repeatedly copies accumulated elements",
        );
    }
    if ARRAY_SHIFT
        .captures_iter(line.runtime_line)
        .any(|capture| facts.arrays.contains(&capture[1]))
    {
        line.add(
            findings,
            "js-array-shift-in-loop",
            "removing the first array element repeatedly shifts the remaining elements",
        );
    }
    if ARRAY_UNSHIFT
        .captures_iter(line.runtime_line)
        .any(|capture| facts.arrays.contains(&capture[1]))
    {
        line.add(
            findings,
            "js-array-unshift-in-loop",
            "inserting at the front of an array repeatedly shifts existing elements",
        );
    }
}

fn repeatedly_copies_growing_array(line: &str, facts: &PerformanceFacts) -> bool {
    GROWING_ARRAY_SPREAD
        .captures_iter(line)
        .any(|capture| capture[1] == capture[2] && facts.outer_arrays.contains(&capture[1]))
        || GROWING_ARRAY_CONCAT
            .captures_iter(line)
            .any(|capture| capture[1] == capture[2] && facts.outer_arrays.contains(&capture[1]))
}

pub(super) fn node_fs_constant_imports(path: &str, source: &str) -> Vec<Finding> {
    NODE_FS_IMPORT
        .captures_iter(source)
        .filter_map(|capture| {
            let imports = capture.get(1)?.as_str();
            let mut invalid = imports
                .split(',')
                .filter_map(|item| {
                    let imported = AS_ALIAS.split(item.trim()).next().unwrap_or("").trim();
                    matches!(imported, "F_OK" | "R_OK" | "W_OK" | "X_OK")
                        .then(|| imported.to_owned())
                })
                .collect::<Vec<_>>();
            invalid.sort();
            invalid.dedup();
            if invalid.is_empty() {
                return None;
            }
            let matched = capture.get(0)?;
            let line = source[..matched.start()]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1;
            Some(finding(
                "js-node-fs-constant-import",
                path,
                line,
                0,
                &format!(
                    "Node file-access constants must use fs.constants: {}",
                    invalid.join(", ")
                ),
                "high",
            ))
        })
        .collect()
}

static ARRAY_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b([A-Za-z_$][\w$]*)\s*(?::\s*(?:(?:readonly\s+)?[A-Za-z_$][\w$]*\s*\[\]|(?:Readonly)?Array\s*<[^>\n]+>)\s*(?:=[^;\n,)]+)?|=\s*\[)",
    )
    .unwrap()
});

static CONSTANT_REGEXP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\bnew\s+RegExp\s*\(\s*[\"']"#).unwrap());

static REGEXP_CONSTRUCTOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bnew\s+RegExp\s*\(").unwrap());

static ARRAY_MEMBERSHIP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:([A-Za-z_$][\w$]*)\s*\??\.\s*(?:[A-Za-z_$][\w$]*\s*\??\.\s*)*)?([A-Za-z_$][\w$]*)\s*\.\s*(?:includes|indexOf)\s*\(").unwrap()
});

static ARRAY_SHIFT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\.\s*shift\s*\(\s*\)").unwrap());

static ARRAY_UNSHIFT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\.\s*unshift\s*\(").unwrap());

static REDUCE_CALL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*reduce\s*\(").unwrap());

static BUFFER_CONCAT_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_$][\w$]*)\s*=\s*Buffer\s*\.\s*concat\s*\(\s*\[").unwrap()
});

static FILTER_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_$][\w$]*)\s*\.\s*filter\s*\(").unwrap());

static FILTER_FIRST_ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:\[\s*0\s*\]|\.\s*(?:shift|pop)\s*\(\s*\)|\.\s*at\s*\(\s*(?:0|-1)\s*\))")
        .unwrap()
});

static SPREAD_IDENTIFIER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\.\.\.\s*([A-Za-z_$][\w$]*)").unwrap());

static GROWING_ARRAY_SPREAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_$][\w$]*)\s*=\s*\[\s*\.\.\.\s*([A-Za-z_$][\w$]*)\b").unwrap()
});

static GROWING_ARRAY_CONCAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_$][\w$]*)\s*=\s*([A-Za-z_$][\w$]*)\s*\.\s*concat\s*\(").unwrap()
});

static NODE_FS_NAMESPACE_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)\bimport\s+(?:\*\s+as\s+)?([A-Za-z_$][\w$]*)\s+from\s*[\"'](?:node:)?fs[\"']"#,
    )
    .unwrap()
});

static NODE_FS_REQUIRE_DESTRUCTURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*[\"'](?:node:)?fs[\"']\s*\)"#,
    )
    .unwrap()
});

static NODE_FS_REQUIRE_NAMESPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?m)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*[\"'](?:node:)?fs[\"']\s*\)"#,
    )
    .unwrap()
});

static SYNC_FUNCTION_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*function(?:\s*\*)?\s+[A-Za-z_$][\w$]*\s*\(").unwrap());

static NODE_FS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)import\s*\{([^}]*)\}\s*from\s*[\"'](?:node:)?fs[\"']"#).unwrap()
});
