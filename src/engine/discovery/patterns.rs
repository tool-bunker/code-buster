use super::normalize_path;
use regex::Regex;

#[derive(Debug)]
pub(super) struct PathPattern {
    pub(super) normalized: String,
    wildcard: bool,
    pub(super) matcher: Regex,
}

pub(super) fn compile_patterns(patterns: &[String]) -> Result<Vec<PathPattern>, String> {
    patterns
        .iter()
        .filter_map(|raw| {
            let normalized = raw.trim().replace('\\', "/").trim_matches('/').to_owned();
            (!normalized.is_empty()).then_some(normalized)
        })
        .map(|normalized| {
            Ok(PathPattern {
                wildcard: normalized.contains('*'),
                matcher: compile_glob(&normalized)?,
                normalized,
            })
        })
        .collect()
}

pub(super) fn matches_prefixes(relative: &str, patterns: &[PathPattern]) -> bool {
    let normalized = normalize_path(relative);
    patterns.iter().any(|pattern| {
        if pattern.wildcard {
            pattern.matcher.is_match(&normalized)
        } else {
            normalized.starts_with(&pattern.normalized)
                || normalized.contains(&format!("/{}", pattern.normalized))
        }
    })
}

pub(super) fn compile_glob(pattern: &str) -> Result<Regex, String> {
    let mut expression = String::from("^");
    let characters = pattern.chars().collect::<Vec<_>>();
    let mut index = 0;
    while index < characters.len() {
        if characters[index] == '*' {
            if characters.get(index + 1) == Some(&'*') {
                if characters.get(index + 2) == Some(&'/') {
                    expression.push_str("(?:.*/)?");
                    index += 3;
                    continue;
                }
                expression.push_str(".*");
                index += 2;
                continue;
            }
            expression.push_str("[^/]*");
        } else {
            expression.push_str(&regex::escape(&characters[index].to_string()));
        }
        index += 1;
    }
    expression.push('$');
    Regex::new(&expression).map_err(|error| format!("invalid path pattern `{pattern}`: {error}"))
}
