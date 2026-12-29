use super::{Finding, FunctionSource, SourceAnalysisContext, finding};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Component, Path};
use std::sync::LazyLock;

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\w$]+").unwrap());
static MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+\w+\s*;|\binclude\s*!").unwrap());
static JAVA_PRIVATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*private\s+(?:(?:static|final|synchronized|strictfp)\s+)*[\w.$<>\[\],?]+\s+([\w$]+)\s*\(").unwrap()
});

const FUNCTION: &str = "unused-private-function";
const TEST_ONLY: &str = "test-only-private-function";
const METHOD: &str = "unused-private-method";

pub(super) fn unused(
    context: &SourceAnalysisContext<'_>,
    functions: &[FunctionSource],
    only: Option<&str>,
    included: &BTreeSet<String>,
    clean: &crate::analysis_cache::CleanFiles<'_>,
) -> Vec<Finding> {
    if only.is_some_and(|id| !matches!(id, FUNCTION | METHOD | TEST_ONLY)) {
        return Vec::new();
    }
    let mut files = BTreeMap::<_, Vec<_>>::new();
    let mut packages = BTreeMap::<_, Vec<_>>::new();
    for f in functions {
        if only != Some(METHOD) && go_helper(f) {
            packages.entry(directory(&f.path)).or_default().push(f);
        } else if file_candidate(f, only) {
            files.entry(f.path.as_str()).or_default().push(f);
        }
    }
    files.retain(|path, _| !included.contains(*path) && !clean.contains(path));
    let mut findings = Vec::new();
    for (path, methods) in files {
        if let Some(source) = context.sources().get(path) {
            check_file(context, path, source, methods, &mut findings);
        }
    }
    if !packages.is_empty() {
        check_packages(context, packages, &mut findings);
    }
    findings.retain(|f| only.is_none_or(|id| id == f.code));
    findings
}

// An include fragment shares its caller's namespace and cannot be checked in isolation.
pub(super) fn included_files(
    context: &SourceAnalysisContext<'_>,
    functions: &[FunctionSource],
    only: Option<&str>,
) -> BTreeSet<String> {
    if !functions
        .iter()
        .any(|f| f.path.ends_with(".rs") && file_candidate(f, only))
    {
        return BTreeSet::new();
    }
    let mut files = BTreeSet::new();
    static INCLUDE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\binclude\s*!\s*\(\s*"([^"]+)"\s*\)"#).unwrap());
    for (path, source) in context.sources() {
        if !path.ends_with(".rs") || !source.contains("include") {
            continue;
        }
        let code = &context.rust_facts(path).0;
        for captures in INCLUDE.captures_iter(source) {
            if let Some(call) = captures.get(0)
                && code[call.start()..].starts_with("include")
            {
                let target = include_path(directory(path), &captures[1]);
                files.insert(target);
            }
        }
    }
    files
}

pub(super) fn include_path(parent: &str, relative: &str) -> String {
    let mut path = Path::new(parent).to_path_buf();
    for component in Path::new(relative).components() {
        match component {
            Component::ParentDir => {
                path.pop();
            }
            Component::Normal(name) => path.push(name),
            _ => {}
        }
    }
    path.to_string_lossy().replace('\\', "/")
}

pub(super) fn directory(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

fn go_helper(f: &FunctionSource) -> bool {
    f.path.ends_with(".go")
        && !f.path.ends_with("_test.go")
        && !matches!(f.name.as_str(), "main" | "init" | "_")
        && f.name.starts_with(|c: char| c.is_ascii_lowercase())
        && f.source
            .trim_start()
            .strip_prefix("func")
            .is_some_and(|tail| tail.trim_start().starts_with(&f.name))
}

fn file_candidate(f: &FunctionSource, only: Option<&str>) -> bool {
    if f.path.ends_with(".rs") {
        return only != Some(METHOD)
            && !f.contract_signature
            && f.name != "main"
            && !f.name.starts_with('_')
            && f.source.trim_start().starts_with("fn ");
    }
    f.path.ends_with(".java")
        && only.is_none_or(|id| id == METHOD)
        && f.source.trim_start().starts_with("private ")
}

fn check_file(
    context: &SourceAnalysisContext<'_>,
    path: &str,
    source: &str,
    mut methods: Vec<&FunctionSource>,
    findings: &mut Vec<Finding>,
) {
    let java = path.ends_with(".java");
    let mask;
    let code = if java {
        mask = crate::java_rules::java_structure(source);
        &mask
    } else {
        &context.rust_facts(path).0
    };
    if !java && MODULE.is_match(code) {
        return;
    }
    let lines = code.lines().collect::<Vec<_>>();
    if !java {
        retain_free_functions(&mut methods, &lines);
    }
    let candidates = methods
        .into_iter()
        .filter(|f| eligible(f, &lines, java))
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return;
    }
    let mut counts = counts_for(&candidates);
    if java {
        count_names(&crate::java_rules::java_references(source), &mut counts);
    } else {
        count_names(code, &mut counts);
        count_attribute_references(source, code, &mut counts);
        if let Some(raw) = context
            .raw_sources()
            .get(path)
            .filter(|raw| raw.as_str() != source)
        {
            let (mask, tests) = crate::rust_rules::function_lexical_facts(raw);
            record_tests(path, &mask, |index| tests.contains(&index), &mut counts);
        }
    }
    emit(
        &candidates,
        &counts,
        if java { METHOD } else { FUNCTION },
        findings,
    );
}

fn retain_free_functions(methods: &mut Vec<&FunctionSource>, lines: &[&str]) {
    methods.sort_unstable_by_key(|method| method.line);
    let mut depth = 0i32;
    let mut scanned = 0;
    methods.retain(|f| {
        let Some(before) = lines.get(scanned..f.line - 1) else {
            return false;
        };
        for line in before {
            depth += line.matches('{').count() as i32 - line.matches('}').count() as i32;
        }
        scanned = f.line - 1;
        depth == 0
    });
}

// Derive macros can name callbacks inside attribute strings.
fn count_attribute_references(source: &str, code: &str, counts: &mut HashMap<&str, References>) {
    for (start, _) in code.match_indices("#[") {
        if let Some(end) = crate::trivial_wrappers::matching_delimiter(code, start + 1, b'[', b']')
        {
            count_names(&source[start..=end], counts);
        }
    }
}

fn eligible(f: &FunctionSource, lines: &[&str], java: bool) -> bool {
    let Some(line) = lines.get(f.line - 1) else {
        return false;
    };
    let previous = lines[..f.line - 1]
        .iter()
        .rev()
        .map(|line| line.trim())
        .find(|line| !line.is_empty())
        .unwrap_or_default();
    if java {
        return !previous.starts_with('@')
            && !previous.ends_with(')')
            && java_helper(line, &f.name);
    }
    line.starts_with("fn ") && !previous.starts_with("#[")
}

fn java_helper(line: &str, name: &str) -> bool {
    !matches!(
        name,
        "readObject" | "writeObject" | "readObjectNoData" | "readResolve" | "writeReplace" | "main"
    ) && JAVA_PRIVATE.captures(line).is_some_and(|c| &c[1] == name)
}

fn check_packages(
    context: &SourceAnalysisContext<'_>,
    packages: BTreeMap<&str, Vec<&FunctionSource>>,
    findings: &mut Vec<Finding>,
) {
    let mut counts = packages
        .iter()
        .map(|(&dir, functions)| (dir, counts_for(functions)))
        .collect::<BTreeMap<_, _>>();
    for (path, source) in context.sources() {
        if path.ends_with(".go")
            && let Some(names) = counts.get_mut(directory(path))
        {
            let code = crate::go_rules::go_structure(source);
            if path.ends_with("_test.go") {
                record_tests(path, &code, |_| true, names);
            } else {
                count_names(&code, names);
            }
        }
    }
    for (dir, functions) in packages {
        emit(&functions, &counts[dir], FUNCTION, findings);
    }
}

#[derive(Default)]
struct References {
    production: usize,
    test: Option<String>,
}

fn record_tests(
    path: &str,
    code: &str,
    selected: impl Fn(usize) -> bool,
    counts: &mut HashMap<&str, References>,
) {
    for (index, line) in code
        .lines()
        .enumerate()
        .filter(|(index, _)| selected(*index))
    {
        for token in NAME.find_iter(line) {
            let Some(references) = counts.get_mut(token.as_str()) else {
                continue;
            };
            let before = line[..token.start()].trim_end();
            if !is_test_reference(before, &line[token.end()..]) {
                continue;
            }
            references
                .test
                .get_or_insert_with(|| format!("{path}:{}", index + 1));
        }
    }
}

fn is_test_reference(before: &str, after: &str) -> bool {
    if before.ends_with('.')
        || matches!(
            before.split_whitespace().last(),
            Some("fn" | "func" | "let" | "var")
        )
    {
        return false;
    }
    let next = after.trim_start();
    next.starts_with('(') || next.starts_with("::") || before.ends_with(['=', '(', ',', '&'])
}

fn counts_for<'a>(functions: &[&'a FunctionSource]) -> HashMap<&'a str, References> {
    functions
        .iter()
        .map(|f| (f.name.as_str(), References::default()))
        .collect()
}

fn count_names(code: &str, counts: &mut HashMap<&str, References>) {
    for token in NAME.find_iter(code) {
        if let Some(n) = counts.get_mut(token.as_str()) {
            n.production += 1;
        }
    }
}

fn emit(
    functions: &[&FunctionSource],
    counts: &HashMap<&str, References>,
    rule: &str,
    findings: &mut Vec<Finding>,
) {
    let kind = if rule == METHOD {
        "private method"
    } else {
        "private function"
    };
    for f in functions {
        let refs = &counts[f.name.as_str()];
        if refs.production != 1 {
            continue;
        }
        if let Some(test) = &refs.test {
            let mut item = finding(
                TEST_ONLY,
                &f.path,
                f.line,
                f.end_line,
                format!(
                    "private function `{}` is referenced only by tests in selected sources",
                    f.name
                ),
            );
            item.related_files.push(test.clone());
            findings.push(item);
        } else {
            findings.push(finding(
                rule,
                &f.path,
                f.line,
                f.end_line,
                format!(
                    "{kind} `{}` has no visible references in selected sources",
                    f.name
                ),
            ));
        }
    }
}
