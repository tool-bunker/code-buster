use super::syntax::brace_delta;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

pub(super) fn record_test_modules(
    context: &super::SourceAnalysisContext<'_>,
    path: &str,
    file: &super::RustFile<'_>,
    test_modules: &mut BTreeMap<String, bool>,
) {
    // Production masks can blank an entire test-only module declaration.
    let raw = &context.raw_sources()[path];
    if !raw.contains("mod") || !raw.contains(';') {
        return;
    }
    let original;
    let masked = if raw == file.source {
        &file.masked
    } else {
        original = super::source_lexical_mask(raw);
        &original
    };
    let items = std::cell::LazyCell::new(|| super::test_scopes::test_items(raw, masked));
    visit_modules(context.raw_sources(), path, masked, |offset, child| {
        // A runtime declaration in a sibling crate root takes precedence.
        let test_only = items.iter().any(|item| item.contains(&offset));
        *test_modules.entry(child).or_insert(true) &= test_only;
    });
}

pub(super) fn visit_modules(
    sources: &BTreeMap<String, String>,
    path: &str,
    masked: &str,
    mut visit: impl FnMut(usize, String),
) {
    if !masked.contains("mod") {
        return;
    }
    if CUSTOM_MODULE_PATH.is_match(masked) {
        return;
    }
    let base = rust_module_directory(path);
    let mut previous = 0;
    let mut depth = 0;
    for capture in OUT_OF_LINE_MODULE.captures_iter(masked) {
        let declaration = capture.get(0).unwrap();
        depth += brace_delta(&masked[previous..declaration.start()]);
        previous = declaration.end();
        if depth != 0 {
            continue;
        }
        let module = &capture[1];
        let flat = module_candidate(base, &format!("{module}.rs"));
        let nested = module_candidate(base, &format!("{module}/mod.rs"));
        let child = match (sources.contains_key(&flat), sources.contains_key(&nested)) {
            (true, false) => flat,
            (false, true) => nested,
            _ => continue,
        };
        visit(declaration.start(), child);
    }
}

fn rust_module_directory(path: &str) -> &str {
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", path));
    if matches!(name, "lib.rs" | "main.rs" | "mod.rs") {
        directory
    } else {
        path.strip_suffix(".rs").unwrap_or(directory)
    }
}

pub(super) fn module_candidate(directory: &str, relative: &str) -> String {
    if directory.is_empty() {
        relative.to_owned()
    } else {
        format!("{directory}/{relative}")
    }
}

static OUT_OF_LINE_MODULE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bmod\s+(?:r#)?([A-Za-z_]\w*)\s*;").unwrap());

static CUSTOM_MODULE_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*\[\s*(?:path\b|cfg_attr\s*\([^]]*\bpath\b)").unwrap());
