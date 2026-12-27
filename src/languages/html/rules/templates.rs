use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn template_conditions(lines: &[&str]) -> Vec<BTreeSet<String>> {
    let doxygen = doxygen_conditions(lines);
    let svelte = svelte_conditions(lines);
    doxygen
        .into_iter()
        .zip(svelte)
        .map(|(mut left, right)| {
            left.extend(right);
            left
        })
        .collect()
}

fn doxygen_conditions(lines: &[&str]) -> Vec<BTreeSet<String>> {
    let mut active = Vec::<String>::new();
    let mut result = Vec::with_capacity(lines.len());
    for line in lines {
        let mut conditions = active.iter().cloned().collect::<BTreeSet<_>>();
        for capture in DOXYGEN_MARKER.captures_iter(line) {
            let kind = capture.get(1).unwrap().as_str().to_ascii_uppercase();
            let condition = capture.get(2).unwrap().as_str().to_ascii_uppercase();
            if kind == "BEGIN" {
                active.push(condition.clone());
                conditions.insert(condition);
            } else if let Some(index) = active.iter().rposition(|value| value == &condition) {
                active.remove(index);
            }
        }
        result.push(conditions);
    }
    result
}

fn svelte_conditions(lines: &[&str]) -> Vec<BTreeSet<String>> {
    let mut active = Vec::<(usize, usize)>::new();
    let mut result = Vec::with_capacity(lines.len());
    let mut next_group = 0usize;
    for line in lines {
        let mut conditions = active
            .iter()
            .map(|(branch, group)| format!("@svelte:{group}:{branch}"))
            .collect::<BTreeSet<_>>();
        for capture in SVELTE_MARKER.captures_iter(line) {
            let kind = capture.get(1).unwrap().as_str();
            if kind == "#if" {
                let value = (0, next_group);
                next_group += 1;
                active.push(value);
                conditions.insert(format!("@svelte:{}:{}", value.1, value.0));
            } else if kind.starts_with(":else")
                && let Some(previous) = active.last_mut()
            {
                conditions.remove(&format!("@svelte:{}:{}", previous.1, previous.0));
                previous.0 += 1;
                conditions.insert(format!("@svelte:{}:{}", previous.1, previous.0));
            } else if kind == "/if" {
                active.pop();
            }
        }
        result.push(conditions);
    }
    result
}

pub(super) fn mutually_exclusive(left: &BTreeSet<String>, right: &BTreeSet<String>) -> bool {
    left.iter().any(|condition| {
        let opposite = condition
            .strip_prefix('!')
            .map_or_else(|| format!("!{condition}"), str::to_owned);
        right.contains(&opposite)
            || condition
                .strip_prefix("@svelte:")
                .and_then(|body| body.rfind(':'))
                .is_some_and(|separator| {
                    let separator = "@svelte:".len() + separator;
                    let group = &condition[..=separator];
                    right
                        .iter()
                        .any(|candidate| candidate.starts_with(group) && candidate != condition)
                })
    })
}

pub(super) fn has_markup_template_in_head(source: &str) -> bool {
    if HEAD_INCLUDE.is_match(source) {
        return true;
    }
    HEAD_BLOCK
        .captures(source)
        .and_then(|capture| capture.get(1))
        .is_some_and(|head| HEAD_TEMPLATE.is_match(head.as_str()))
}

pub(super) fn has_jekyll_seo_tag_in_head(source: &str) -> bool {
    HEAD_BLOCK
        .captures(source)
        .and_then(|capture| capture.get(1))
        .is_some_and(|head| JEKYLL_SEO.is_match(head.as_str()))
}

static DOXYGEN_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)<!--\s*(BEGIN|END)\s+(!?[A-Z0-9_]+)\s*-->").unwrap());
static SVELTE_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\{(#if\b|:else if\b|:else\b|/if\b)").unwrap());
static HEAD_INCLUDE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\{%\s*include\s+["']?(?:[^"'%\s]+[/\\])?head(?:\.[a-z0-9_-]+)?["']?\s*%\}"#)
        .unwrap()
});
static HEAD_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<head\b[^>]*>(.*?)</head>").unwrap());
static HEAD_TEMPLATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)<%-|\{\{\{\s*|\{\{\s*>|\{%\s*include\b|<\?(?:php)?\s*(?:include|require)\b")
        .unwrap()
});
static JEKYLL_SEO: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\{%\s*seo\b[^%]*%\}").unwrap());
