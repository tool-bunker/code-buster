use regex::Regex;
use std::sync::LazyLock;

pub(super) fn mechanical_shell_completion(path: &str, source: &str) -> bool {
    path.split('/')
        .any(|segment| matches!(segment, "completion" | "completions"))
        && source.contains("COMPREPLY")
        && source.contains("COMP_WORDS")
        && source.contains("compgen")
}

pub(super) fn ambient_declaration_module(path: &str) -> bool {
    [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|suffix| path.ends_with(suffix))
}

pub(super) fn mostly_literal_data(lines: &[&str]) -> bool {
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

pub(super) fn mostly_case_labels(lines: &[&str]) -> bool {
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

pub(super) fn rust_trait_delegation(lines: &[&str]) -> bool {
    lines
        .iter()
        .filter(|line| line.contains("(**self)."))
        .count()
        >= 3
}

pub(super) fn historical_sql(source_path: &str) -> bool {
    let normalized = source_path.replace('\\', "/").to_ascii_lowercase();
    normalized.ends_with(".sql") && HISTORICAL_SQL.is_match(&normalized)
}

pub(super) fn mutually_exclusive_go_builds(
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

static HISTORICAL_SQL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|/)(?:migrations?|archive)(/|$)").expect("historical SQL regex must compile")
});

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

static RUST_LITERAL_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:\| )?(?:[A-Za-z_]\w*::)+[A-Za-z_]\w*(?: \| (?:[A-Za-z_]\w*::)+[A-Za-z_]\w*)*(?: => (?:true|false|[-+]?\d+(?:\.\d+)?|"(?:\\.|[^"\\])*"),)?$"#,
    )
    .expect("Rust literal pattern regex must compile")
});
