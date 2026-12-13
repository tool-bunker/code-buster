use super::{normalize_path, patterns::compile_glob, relative_path};
use regex::Regex;
use std::{fs, path::Path};

pub(super) fn read_gitignore(
    root: &Path,
    file: &Path,
    rules: &mut Vec<GitIgnoreRule>,
) -> Result<(), String> {
    let source = fs::read_to_string(file)
        .map_err(|error| format!("failed to read {}: {error}", file.display()))?;
    let parent = file
        .parent()
        .ok_or_else(|| format!("gitignore path has no parent: {}", file.display()))?;
    let base = relative_path(root, parent)?;
    for raw_line in source.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let negated = line.starts_with('!');
        let without_negation = line.strip_prefix('!').unwrap_or(line);
        let anchored = without_negation.starts_with('/');
        let directory_only = without_negation.ends_with('/');
        let pattern = without_negation.trim_matches('/').to_owned();
        rules.push(GitIgnoreRule {
            base: if base == "." {
                String::new()
            } else {
                base.clone()
            },
            matcher: compile_glob(&pattern)?,
            pattern,
            negated,
            directory_only,
            anchored,
        });
    }
    Ok(())
}

pub(super) struct GitIgnoreRule {
    base: String,
    pattern: String,
    matcher: Regex,
    negated: bool,
    directory_only: bool,
    anchored: bool,
}

pub(super) fn is_git_ignored(relative: &str, is_directory: bool, rules: &[GitIgnoreRule]) -> bool {
    let normalized = normalize_path(relative);
    let normalized = normalized.trim_end_matches('/');
    applicable_git_ignore_rules(normalized, rules).fold(false, |ignored, (rule, local)| {
        evaluate_git_ignore_rule(rule, local, is_directory).unwrap_or(ignored)
    })
}

fn applicable_git_ignore_rules<'path, 'rules>(
    relative: &'path str,
    rules: &'rules [GitIgnoreRule],
) -> impl Iterator<Item = (&'rules GitIgnoreRule, &'path str)> {
    rules.iter().filter_map(move |rule| {
        path_relative_to_gitignore(relative, &rule.base).map(|local| (rule, local))
    })
}

fn path_relative_to_gitignore<'a>(relative: &'a str, base: &str) -> Option<&'a str> {
    if base.is_empty() {
        return Some(relative);
    }
    if relative == base {
        return Some("");
    }
    relative.strip_prefix(base)?.strip_prefix('/')
}

fn evaluate_git_ignore_rule(rule: &GitIgnoreRule, local: &str, is_directory: bool) -> Option<bool> {
    git_ignore_rule_matches(rule, local, is_directory).then_some(!rule.negated)
}

fn git_ignore_rule_matches(rule: &GitIgnoreRule, local: &str, is_directory: bool) -> bool {
    let wildcard = rule.pattern.contains('*');
    let matches = git_ignore_pattern_matches(rule, local, wildcard)
        || (!rule.anchored
            && local
                .split('/')
                .any(|segment| git_ignore_pattern_matches(rule, segment, wildcard)));
    matches && (!rule.directory_only || is_directory || path_is_below_pattern(local, &rule.pattern))
}

fn git_ignore_pattern_matches(rule: &GitIgnoreRule, candidate: &str, wildcard: bool) -> bool {
    if wildcard {
        rule.matcher.is_match(candidate)
    } else {
        candidate == rule.pattern || path_is_below_pattern(candidate, &rule.pattern)
    }
}

fn path_is_below_pattern(path: &str, pattern: &str) -> bool {
    path.strip_prefix(pattern)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

pub(super) fn is_explicitly_git_included(relative: &str, rules: &[GitIgnoreRule]) -> bool {
    let normalized = normalize_path(relative);
    rules.iter().rev().any(|rule| {
        if !rule.negated
            || (!rule.base.is_empty()
                && normalized != rule.base
                && !normalized.starts_with(&format!("{}/", rule.base)))
        {
            return false;
        }
        let local = if rule.base.is_empty() {
            normalized.as_ref()
        } else if normalized == rule.base {
            ""
        } else {
            &normalized[rule.base.len() + 1..]
        };
        rule.matcher.is_match(local)
            || local
                .split('/')
                .any(|segment| rule.matcher.is_match(segment))
    })
}
