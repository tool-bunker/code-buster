use super::policy::is_test_path;
use super::{FUNCTION, PythonFileAnalysis, add_finding};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) struct ImportedPythonSymbol {
    consumer_path: String,
    provider: String,
    symbol: String,
}

struct TestPythonImport {
    module_file: String,
    module_init: String,
    symbol: String,
}

pub(super) struct PythonMockTargets {
    path: String,
    imports: Vec<TestPythonImport>,
    patches: Vec<(String, usize)>,
}

pub(super) fn analyze_mock_targets(
    targets: &[PythonMockTargets],
    imported_symbols: &[ImportedPythonSymbol],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if imported_symbols.is_empty() {
        return;
    }
    for target in targets {
        for (symbol, line) in &target.patches {
            if patch_targets_provider(symbol, imported_symbols, &target.imports) {
                add_finding(
                    disabled,
                    findings,
                    &target.path,
                    "py-test-mocked-target-wrong",
                    *line,
                    "mock patches the provider instead of the importing consumer",
                );
            }
        }
    }
}

pub(super) fn collect_python_mock_facts(
    path: &str,
    code: &str,
    sanitized: &[String],
    analysis: &mut PythonFileAnalysis,
) {
    let test = is_test_path(path);
    if test && !PATCH_TARGET.is_match(code) || !test && !code.contains("from") {
        return;
    }
    let mut stripped = sanitized.join("\n");
    stripped.push('\n');
    if test {
        let imports = test_python_imports(code)
            .into_iter()
            .filter(|import| contains_python_call(&stripped, &import.symbol))
            .collect();
        let patches = PATCH_TARGET
            .captures_iter(code)
            .map(|patch| {
                let offset = patch.get(0).map_or(0, |matched| matched.start());
                (
                    patch[1].to_owned(),
                    code[..offset].bytes().filter(|byte| *byte == b'\n').count() + 1,
                )
            })
            .collect();
        analysis.mock_targets = Some(PythonMockTargets {
            path: path.to_owned(),
            imports,
            patches,
        });
    } else {
        for captures in FROM_IMPORT.captures_iter(code) {
            if contains_python_call(&stripped, &captures[2]) {
                analysis.imported_symbols.push(ImportedPythonSymbol {
                    consumer_path: path.to_owned(),
                    provider: captures[1].to_owned(),
                    symbol: captures[2].to_owned(),
                });
            }
        }
    }
}

fn test_python_imports(code: &str) -> Vec<TestPythonImport> {
    FROM_IMPORT
        .captures_iter(code)
        .map(|captures| {
            let module_path = captures[1].replace('.', "/");
            TestPythonImport {
                module_file: format!("{module_path}.py"),
                module_init: format!("{module_path}/__init__.py"),
                symbol: captures[2].to_owned(),
            }
        })
        .collect()
}

fn patch_targets_provider(
    target: &str,
    imported_symbols: &[ImportedPythonSymbol],
    test_imports: &[TestPythonImport],
) -> bool {
    imported_symbols.iter().any(|imported| {
        target_is_python_symbol(target, &imported.provider, &imported.symbol)
            && test_imports.iter().any(|test_import| {
                python_path_matches_module(
                    &imported.consumer_path,
                    &test_import.module_file,
                    &test_import.module_init,
                )
            })
    })
}

fn contains_python_call(source: &str, symbol: &str) -> bool {
    source.lines().any(|line| {
        if !line.contains(symbol) {
            return false;
        }
        let trimmed = line.trim();
        if FUNCTION
            .captures(trimmed)
            .is_some_and(|captures| &captures[1] == symbol)
        {
            return false;
        }
        line.match_indices(symbol).any(|(start, _)| {
            let separated_before = start == 0
                || line.as_bytes().get(start - 1).is_some_and(|byte| {
                    !byte.is_ascii_alphanumeric() && !matches!(byte, b'_' | b'.')
                });
            let after = &line[start + symbol.len()..];
            separated_before
                && after
                    .chars()
                    .next()
                    .is_none_or(|character| !character.is_ascii_alphanumeric() && character != '_')
                && after.trim_start().starts_with('(')
        })
    })
}

fn target_is_python_symbol(target: &str, module: &str, symbol: &str) -> bool {
    target
        .strip_prefix(module)
        .and_then(|suffix| suffix.strip_prefix('.'))
        == Some(symbol)
}

fn python_path_matches_module(path: &str, module_file: &str, module_init: &str) -> bool {
    [module_file, module_init].into_iter().any(|module_path| {
        path == module_path
            || (path.ends_with(module_path)
                && path
                    .as_bytes()
                    .get(path.len() - module_path.len() - 1)
                    .is_some_and(|separator| matches!(separator, b'/' | b'\\')))
    })
}

static FROM_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*from\s+([A-Za-z_][\w.]*)\s+import\s+([A-Za-z_]\w*)\b").unwrap()
});

static PATCH_TARGET: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:mock\.)?patch\s*\(\s*["']([A-Za-z_][\w.]*\.[A-Za-z_]\w*)["']"#).unwrap()
});
