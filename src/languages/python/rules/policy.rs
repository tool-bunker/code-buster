use super::PythonLine;
use super::syntax::code_before_comment;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;
use toml::Value;

#[derive(Default)]
pub(super) struct PythonProjectPolicy {
    pub(super) disabled: BTreeSet<&'static str>,
    pub(super) tar_data_filter_default: bool,
    pub(super) collect_mock_facts: bool,
}

pub(super) fn python_project_policy(context: &SourceAnalysisContext<'_>) -> PythonProjectPolicy {
    let Some(source) = context.auxiliary_files().get("pyproject.toml") else {
        return PythonProjectPolicy::default();
    };
    let Ok(document) = toml::from_str::<Value>(source) else {
        return PythonProjectPolicy::default();
    };
    let tar_data_filter_default = document
        .get("project")
        .and_then(|value| value.get("requires-python"))
        .and_then(Value::as_str)
        .is_some_and(requires_python_3_14_or_newer);
    let pylint = document
        .get("tool")
        .and_then(|value| value.get("pylint"))
        .and_then(|value| {
            value
                .get("messages_control")
                .or_else(|| value.get("MESSAGES CONTROL"))
        })
        .and_then(|value| value.get("disable"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    let ruff = document
        .get("tool")
        .and_then(|value| value.get("ruff"))
        .and_then(|value| value.get("lint"))
        .and_then(|value| value.get("ignore"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_ascii_uppercase)
        .collect::<BTreeSet<_>>();
    let mut disabled = BTreeSet::new();
    if pylint.contains("invalid-name") {
        disabled.insert("py-function-naming");
    }
    if pylint.contains("dangerous-default-value") {
        disabled.insert("py-mutable-default");
    }
    if pylint.contains("broad-exception-caught") || pylint.contains("broad-except") {
        disabled.insert("py-broad-except");
    }
    if pylint.contains("cell-var-from-loop") || ruff.contains("B023") {
        disabled.insert("py-loop-closure-capture");
    }
    if ruff.contains("E402") {
        disabled.insert("py-import-not-top");
    }
    if ruff.contains("E722") {
        disabled.insert("py-bare-except");
    }
    PythonProjectPolicy {
        disabled,
        tar_data_filter_default,
        collect_mock_facts: false,
    }
}

fn requires_python_3_14_or_newer(specifier: &str) -> bool {
    specifier
        .split(',')
        .filter_map(|constraint| constraint.trim().strip_prefix(">="))
        .filter_map(parse_python_version)
        .any(|(major, minor)| major > 3 || (major == 3 && minor >= 14))
}

fn parse_python_version(version: &str) -> Option<(u32, u32)> {
    let version = version.trim_start();
    let (major, minor) = version.split_once('.').unwrap_or((version, "0"));
    Some((major.parse().ok()?, numeric_prefix(minor)?))
}

fn numeric_prefix(value: &str) -> Option<u32> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    (digits > 0).then(|| value[..digits].parse().ok()).flatten()
}

pub(super) fn expression_has_noqa(lines: &[&str], current: &PythonLine<'_>, code: &str) -> bool {
    let start = current.expression_start.unwrap_or(current.index);
    lines[start..=current.index].iter().any(|raw| {
        let source = code_before_comment(raw);
        has_noqa_for(&raw[source.len()..], code)
    })
}

pub(super) fn is_test_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let name = normalized.rsplit('/').next().unwrap_or(&normalized);
    PYTHON_TEST_DIRECTORY.is_match(&normalized)
        || name.starts_with("test_")
        || name.ends_with("_test.py")
}

pub(super) fn is_package_init(path: &str) -> bool {
    path == "__init__.py" || path.ends_with("/__init__.py")
}

pub(super) fn has_noqa_for(comment: &str, code: &str) -> bool {
    let Some(directive) = NOQA.captures(comment) else {
        return false;
    };
    let Some(listed_codes) = directive.get(1) else {
        return true;
    };
    listed_codes
        .as_str()
        .split(|character: char| character.is_whitespace() || character == ',')
        .any(|listed| listed.eq_ignore_ascii_case(code))
}

pub(super) fn has_pylint_disable(comment: &str, codes: &[&str]) -> bool {
    let normalized = comment.to_ascii_lowercase();
    normalized
        .split("pylint:")
        .skip(1)
        .filter_map(|directive| directive.trim_start().strip_prefix("disable"))
        .map(|directive| {
            directive
                .trim_start()
                .strip_prefix('=')
                .unwrap_or(directive)
        })
        .flat_map(|directive| {
            directive.split(|character: char| character.is_whitespace() || character == ',')
        })
        .any(|listed| codes.contains(&listed))
}

static PYTHON_TEST_DIRECTORY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|/)(?:test|tests|__tests__)(?:/|$)").unwrap());

static NOQA: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)#\s*noqa\b(?:\s*:\s*([A-Z0-9_,\s]+))?").unwrap());
