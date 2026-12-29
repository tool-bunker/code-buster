use super::lexical::{rust_literal_end, rust_string_body};
use super::syntax::skip_ascii_whitespace;
use super::{RustFile, RustLoop, SourceAnalysisContext, finding};
use crate::findings::Finding;
use crate::function_sources::FunctionSource;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

pub(super) struct NamedScope {
    start_line: usize,
    end_line: usize,
    names: BTreeSet<String>,
}

pub(super) struct RequiredScopes {
    linear: bool,
    maps: bool,
    strings: bool,
}

pub(super) fn required_scopes(selected: Option<&str>) -> Option<RequiredScopes> {
    let scopes = RequiredScopes {
        linear: matches!(
            selected,
            None | Some(
                "rust-linear-membership-in-loop"
                    | "rust-vec-front-removal-in-loop"
                    | "rust-vec-front-insertion-in-loop"
            )
        ),
        maps: matches!(selected, None | Some("rust-map-double-lookup")),
        strings: matches!(selected, None | Some("rust-format-append")),
    };
    (scopes.linear || scopes.maps || scopes.strings).then_some(scopes)
}

pub(super) struct RustScopeIndex<'a> {
    linear: BTreeMap<&'a str, Vec<NamedScope>>,
    maps: BTreeMap<&'a str, Vec<NamedScope>>,
    strings: BTreeMap<&'a str, Vec<NamedScope>>,
}

impl<'a> RustScopeIndex<'a> {
    pub(super) fn new(
        context: &SourceAnalysisContext<'_>,
        functions: &'a [FunctionSource],
        selected: Option<&str>,
        clean: &crate::analysis_cache::CleanFiles<'_>,
    ) -> Self {
        let mut result = Self {
            linear: BTreeMap::new(),
            maps: BTreeMap::new(),
            strings: BTreeMap::new(),
        };
        let Some(scopes) = required_scopes(selected) else {
            return result;
        };
        for function in functions
            .iter()
            .filter(|function| function.path.ends_with(".rs") && !clean.contains(&function.path))
        {
            let masked = context.rust_function_mask(function);
            if scopes.linear {
                collect_named_scope(
                    &mut result.linear,
                    function,
                    &masked,
                    &LINEAR_COLLECTION_DECLARATION,
                );
            }
            if scopes.maps {
                collect_named_scope(&mut result.maps, function, &masked, &MAP_DECLARATION);
            }
            if scopes.strings {
                collect_named_scope(&mut result.strings, function, &masked, &STRING_DECLARATION);
            }
        }
        result
    }

    pub(super) fn linear(&self, path: &str) -> &[NamedScope] {
        self.linear.get(path).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(super) fn maps(&self, path: &str) -> &[NamedScope] {
        self.maps.get(path).map(Vec::as_slice).unwrap_or(&[])
    }

    pub(super) fn strings(&self, path: &str) -> &[NamedScope] {
        self.strings.get(path).map(Vec::as_slice).unwrap_or(&[])
    }
}

fn collect_named_scope<'a>(
    scopes: &mut BTreeMap<&'a str, Vec<NamedScope>>,
    function: &'a FunctionSource,
    masked: &str,
    declaration: &Regex,
) {
    let names = declaration
        .captures_iter(masked)
        .filter_map(|capture| capture.get(1).or_else(|| capture.get(2)))
        .map(|name| name.as_str().to_owned())
        .collect::<BTreeSet<_>>();
    if names.is_empty() {
        return;
    }
    scopes
        .entry(function.path.as_str())
        .or_default()
        .push(NamedScope {
            start_line: function.line,
            end_line: function.end_line,
            names,
        });
}

pub(super) fn analyze_loop_regex(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for current in loops {
        let repeated = &file.comments_masked[current.body_start..current.body_end];
        for constructor in REGEX_CONSTRUCTOR.find_iter(repeated) {
            let absolute = current.body_start + constructor.start();
            let argument =
                skip_ascii_whitespace(file.source, current.body_start + constructor.end());
            let Some(end) = rust_literal_end(file.source.as_bytes(), argument) else {
                continue;
            };
            if end > current.body_end
                || rust_string_body(&file.source[argument..end]).is_none()
                || file
                    .masked
                    .as_bytes()
                    .get(absolute)
                    .is_none_or(u8::is_ascii_whitespace)
                || file.excluded(absolute)
                || line_prefix(file.source, absolute).contains("static ")
                || !reported.insert(absolute)
            {
                continue;
            }
            findings.push(finding(
                "rust-regex-created-in-loop",
                path,
                file.line_at(absolute),
                "constant regular expression is compiled during each loop iteration",
            ));
        }
    }
}

pub(super) fn analyze_loop_membership(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    scopes: &[NamedScope],
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for current in loops {
        let repeated = &file.masked[current.body_start..current.body_end];
        for membership in LINEAR_MEMBERSHIP_CALL.captures_iter(repeated) {
            let whole = membership.get(0).unwrap();
            let absolute = current.body_start + whole.start();
            let line = file.line_at(absolute);
            if !scopes.iter().any(|scope| {
                scope.start_line <= line
                    && line <= scope.end_line
                    && scope.names.contains(&membership[1])
            }) || file.excluded(absolute)
                || !reported.insert(absolute)
            {
                continue;
            }
            findings.push(finding(
                "rust-linear-membership-in-loop",
                path,
                line,
                "linear collection membership is checked inside a loop",
            ));
        }
    }
}

pub(super) fn analyze_loop_front_removal(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    scopes: &[NamedScope],
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for current in loops {
        let repeated = &file.masked[current.body_start..current.body_end];
        for removal in VEC_FRONT_REMOVAL.captures_iter(repeated) {
            let whole = removal.get(0).unwrap();
            let absolute = current.body_start + whole.start();
            let line = file.line_at(absolute);
            if !scopes.iter().any(|scope| {
                scope.start_line <= line
                    && line <= scope.end_line
                    && scope.names.contains(&removal[1])
            }) || file.excluded(absolute)
                || !reported.insert(absolute)
            {
                continue;
            }
            findings.push(finding(
                "rust-vec-front-removal-in-loop",
                path,
                line,
                "removing the first Vec element repeatedly shifts the remaining elements",
            ));
        }
    }
}

pub(super) fn analyze_loop_front_insertion(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    scopes: &[NamedScope],
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for current in loops {
        let repeated = &file.masked[current.body_start..current.body_end];
        for insertion in VEC_FRONT_INSERTION.captures_iter(repeated) {
            let whole = insertion.get(0).unwrap();
            let absolute = current.body_start + whole.start();
            let line = file.line_at(absolute);
            if !scope_contains(scopes, &insertion[1], line)
                || file.excluded(absolute)
                || !reported.insert(absolute)
            {
                continue;
            }
            findings.push(finding(
                "rust-vec-front-insertion-in-loop",
                path,
                line,
                "inserting at the front of a Vec repeatedly shifts existing elements",
            ));
        }
    }
}

pub(super) fn analyze_loop_chars_nth(
    path: &str,
    file: &RustFile<'_>,
    loops: &[RustLoop],
    findings: &mut Vec<Finding>,
) {
    let mut reported = BTreeSet::new();
    for current in loops {
        let repeated = &file.masked[current.body_start..current.body_end];
        for access in CHARS_NTH_WITH_INDEX.find_iter(repeated) {
            let absolute = current.body_start + access.start();
            if file.excluded(absolute) || !reported.insert(absolute) {
                continue;
            }
            findings.push(finding(
                "rust-chars-nth-in-loop",
                path,
                file.line_at(absolute),
                "chars().nth(index) rescans UTF-8 text from the beginning inside a loop",
            ));
        }
    }
}

pub(super) fn analyze_map_double_lookup(
    path: &str,
    file: &RustFile<'_>,
    scopes: &[NamedScope],
    findings: &mut Vec<Finding>,
) {
    for guard in MAP_CONTAINS_GUARD.captures_iter(&file.masked) {
        let (Some(whole), Some(map), Some(key)) = (guard.get(0), guard.get(1), guard.get(2)) else {
            continue;
        };
        let line = file.line_at(whole.start());
        if !scope_contains(scopes, map.as_str(), line) || file.excluded(whole.start()) {
            continue;
        }
        let open = whole.end() - 1;
        let Some(close) = file.matching(open, b'{', b'}') else {
            continue;
        };
        let repeated_lookup = MAP_INSERT_CALL
            .captures_iter(&file.masked[open + 1..close])
            .any(|insert| {
                insert
                    .get(1)
                    .is_some_and(|name| name.as_str() == map.as_str())
                    && insert
                        .get(2)
                        .is_some_and(|name| name.as_str() == key.as_str())
            });
        if repeated_lookup {
            findings.push(finding(
                "rust-map-double-lookup",
                path,
                line,
                "contains_key followed by insert repeats the map lookup",
            ));
        }
    }
}

pub(super) fn analyze_format_append(
    path: &str,
    file: &RustFile<'_>,
    scopes: &[NamedScope],
    findings: &mut Vec<Finding>,
) {
    for append in FORMAT_APPEND.captures_iter(&file.masked) {
        let (Some(whole), Some(name)) = (append.get(0), append.get(1).or_else(|| append.get(2)))
        else {
            continue;
        };
        let line = file.line_at(whole.start());
        if scope_contains(scopes, name.as_str(), line) && !file.excluded(whole.start()) {
            findings.push(finding(
                "rust-format-append",
                path,
                line,
                "format! allocates a temporary String before appending it",
            ));
        }
    }
}

pub(super) fn analyze_format_collect(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    for mapped in ITERATOR_MAP.find_iter(&file.masked) {
        let open = mapped.end() - 1;
        let Some(close) = file.matching(open, b'(', b')') else {
            continue;
        };
        if file.excluded(mapped.start())
            || !FORMAT_MACRO.is_match(&file.masked[open + 1..close])
            || !COLLECT_STRING.is_match(&file.masked[close + 1..])
        {
            continue;
        }
        findings.push(finding(
            "rust-format-collect",
            path,
            file.line_at(mapped.start()),
            "format! allocates a temporary String for every collected element",
        ));
    }
}

fn scope_contains(scopes: &[NamedScope], name: &str, line: usize) -> bool {
    scopes.iter().any(|scope| {
        scope.start_line <= line && line <= scope.end_line && scope.names.contains(name)
    })
}

pub(super) fn rust_loops(file: &RustFile<'_>) -> Vec<RustLoop> {
    RUST_LOOP
        .find_iter(&file.masked)
        .filter_map(|matched| {
            let open = matched.end() - 1;
            let close = file.matching(open, b'{', b'}')?;
            Some(RustLoop {
                body_start: open + 1,
                body_end: close,
            })
        })
        .collect()
}

fn line_prefix(source: &str, offset: usize) -> &str {
    let start = source[..offset].rfind('\n').map_or(0, |line| line + 1);
    &source[start..offset]
}

static RUST_LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:for\b[^;{}]*\bin\b[^;{}]*|while\b[^;{}]*|loop)\s*\{").unwrap()
});

static REGEX_CONSTRUCTOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:(?:regex(?:::bytes)?::)?(?:Regex|RegexBuilder))::new\s*\(").unwrap()
});

static LINEAR_COLLECTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:([A-Za-z_]\w*)\s*:\s*(?:&\s*(?:mut\s*)?)?Vec\s*<|let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*(?:Vec(?:::[A-Za-z_]\w*)?\s*::|vec!\s*\[))",
    )
    .unwrap()
});

static LINEAR_MEMBERSHIP_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*contains\s*\(").unwrap());

static VEC_FRONT_REMOVAL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*remove\s*\(\s*0\s*\)").unwrap());

static VEC_FRONT_INSERTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*insert\s*\(\s*0\s*,").unwrap());

static CHARS_NTH_WITH_INDEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[A-Za-z_]\w*\s*\.\s*chars\s*\(\s*\)\s*\.\s*nth\s*\(\s*[A-Za-z_]\w*\s*\)")
        .unwrap()
});

static MAP_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:([A-Za-z_]\w*)\s*:\s*(?:&\s*(?:mut\s*)?)?(?:(?:std::collections::)?(?:HashMap|BTreeMap))\s*<|let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*(?:(?:std::collections::)?(?:HashMap|BTreeMap))(?:::[A-Za-z_]\w*)?\s*::)",
    )
    .unwrap()
});

static MAP_CONTAINS_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bif\s+!\s*([A-Za-z_]\w*)\s*\.\s*contains_key\s*\(\s*&?\s*([A-Za-z_]\w*)\s*\)\s*\{",
    )
    .unwrap()
});

static MAP_INSERT_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\s*\.\s*insert\s*\(\s*([A-Za-z_]\w*)\s*,").unwrap()
});

static STRING_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:([A-Za-z_]\w*)\s*:\s*(?:&\s*mut\s*)?String\b|let\s+(?:mut\s+)?([A-Za-z_]\w*)\s*=\s*String(?:::[A-Za-z_]\w*)?\s*::)",
    )
    .unwrap()
});

static FORMAT_APPEND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\b(?:([A-Za-z_]\w*)\s*\.\s*push_str\s*\(\s*&\s*format!|([A-Za-z_]\w*)\s*\+=\s*&\s*format!)\s*\(",
    )
    .unwrap()
});

static ITERATOR_MAP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\.\s*map\s*\(").unwrap());

static FORMAT_MACRO: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bformat!\s*\(").unwrap());

static COLLECT_STRING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\.\s*collect\s*::\s*<\s*String\s*>\s*\(\s*\)").unwrap());
