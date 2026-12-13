use super::syntax::{
    call_arguments, call_openings, is_static_string_literal, is_static_template_from_bindings,
    split_top_level, top_level_static_operators, unwrapped_static_expression,
};
use super::{finding, line_number};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
enum ChildProcessApi {
    Exec,
    Spawn,
}

#[derive(Default)]
struct ChildProcessBindings {
    exec: BTreeSet<String>,
    spawn: BTreeSet<String>,
    namespaces: BTreeSet<String>,
}

pub(super) fn child_process_shell_findings(path: &str, source: &str) -> Vec<Finding> {
    let static_commands = static_command_bindings(source);
    let bindings = child_process_bindings(source);
    let mut calls = Vec::new();
    for name in &bindings.exec {
        calls.extend(call_openings(source, name).map(|open| (open, ChildProcessApi::Exec)));
    }
    for name in &bindings.spawn {
        calls.extend(call_openings(source, name).map(|open| (open, ChildProcessApi::Spawn)));
    }
    for namespace in &bindings.namespaces {
        for api in ["exec", "execSync"] {
            let callable = format!("{namespace}.{api}");
            calls
                .extend(call_openings(source, &callable).map(|open| (open, ChildProcessApi::Exec)));
        }
        for api in ["spawn", "spawnSync"] {
            let callable = format!("{namespace}.{api}");
            calls.extend(
                call_openings(source, &callable).map(|open| (open, ChildProcessApi::Spawn)),
            );
        }
    }
    calls.sort_by_key(|(open, _)| *open);
    calls.dedup_by_key(|(open, _)| *open);
    calls
        .into_iter()
        .filter_map(|(open, api)| {
            let arguments = call_arguments(source, open)?;
            let risky = match api {
                ChildProcessApi::Exec => arguments.first().is_some_and(|command| {
                    !is_static_command_expression(command)
                        && !is_static_template_from_bindings(command, &static_commands)
                        && !static_commands.contains(command.trim())
                        && !is_allowlist_guarded_command(source, open, command)
                }),
                ChildProcessApi::Spawn => spawn_uses_dynamic_shell_input(&arguments),
            };
            risky.then(|| {
                let line = line_number(source, open);
                finding(
                    "js-child-process-shell-interpolation",
                    path,
                    line,
                    line,
                    "dynamic data reaches a child-process shell command",
                    "high",
                )
            })
        })
        .collect()
}

fn child_process_bindings(source: &str) -> ChildProcessBindings {
    let mut bindings = ChildProcessBindings::default();
    for captures in CHILD_PROCESS_IMPORT.captures_iter(source) {
        if let Some(list) = captures.get(1) {
            collect_child_process_names(list.as_str(), false, &mut bindings);
        }
    }
    for captures in CHILD_PROCESS_REQUIRE_DESTRUCTURE.captures_iter(source) {
        if let Some(list) = captures.get(1) {
            collect_child_process_names(list.as_str(), true, &mut bindings);
        }
    }
    for captures in CHILD_PROCESS_NAMESPACE.captures_iter(source) {
        if let Some(namespace) = captures.get(1) {
            bindings.namespaces.insert(namespace.as_str().to_owned());
        }
    }
    for captures in CHILD_PROCESS_REQUIRE_NAMESPACE.captures_iter(source) {
        if let Some(namespace) = captures.get(1) {
            bindings.namespaces.insert(namespace.as_str().to_owned());
        }
    }
    bindings
}

fn static_command_bindings(source: &str) -> BTreeSet<String> {
    STATIC_COMMAND_BINDING
        .captures_iter(source)
        .filter_map(|captures| {
            let name = captures.get(1)?.as_str();
            let expression = captures.get(2)?.as_str().trim();
            is_static_command_expression(expression).then(|| name.to_owned())
        })
        .collect()
}

fn collect_child_process_names(list: &str, common_js: bool, bindings: &mut ChildProcessBindings) {
    for entry in list
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
    {
        let (imported, local) = if common_js {
            entry
                .split_once(':')
                .map_or((entry, entry), |(imported, alias)| {
                    (imported.trim(), alias.trim())
                })
        } else {
            let mut parts = entry.split_whitespace();
            let Some(imported) = parts.next() else {
                continue;
            };
            let local = match (parts.next(), parts.next()) {
                (Some("as"), Some(alias)) => alias,
                _ => imported,
            };
            (imported, local)
        };
        match imported {
            "exec" | "execSync" => {
                bindings.exec.insert(local.to_owned());
            }
            "spawn" | "spawnSync" => {
                bindings.spawn.insert(local.to_owned());
            }
            _ => {}
        }
    }
}

fn spawn_uses_dynamic_shell_input(arguments: &[&str]) -> bool {
    let Some(options) = arguments
        .iter()
        .find(|argument| CHILD_PROCESS_SHELL_TRUE.is_match(argument))
    else {
        return false;
    };
    arguments
        .iter()
        .take_while(|argument| *argument != options)
        .any(|argument| !is_static_spawn_input(argument))
}

fn is_static_spawn_input(expression: &str) -> bool {
    if is_static_command_expression(expression) {
        return true;
    }
    let expression = expression.trim();
    if !(expression.starts_with('[') && expression.ends_with(']')) {
        return false;
    }
    split_top_level(&expression[1..expression.len() - 1])
        .is_some_and(|items| items.iter().all(|item| is_static_command_expression(item)))
}

fn is_static_command_expression(source: &str) -> bool {
    let source = unwrapped_static_expression(source);
    if is_static_string_literal(source) {
        return true;
    }
    let operators = top_level_static_operators(source);
    let pluses = operators
        .into_iter()
        .filter(|offset| source.as_bytes()[*offset] == b'+')
        .collect::<Vec<_>>();
    if pluses.is_empty() {
        return false;
    }
    let mut start = 0;
    for plus in pluses {
        if !is_static_string_literal(source[start..plus].trim()) {
            return false;
        }
        start = plus + 1;
    }
    is_static_string_literal(source[start..].trim())
}

fn is_allowlist_guarded_command(source: &str, open: usize, command: &str) -> bool {
    let roots = SHELL_TEMPLATE_ROOT
        .captures_iter(command)
        .filter_map(|capture| capture.get(1).map(|name| name.as_str()))
        .collect::<BTreeSet<_>>();
    if roots.is_empty() {
        return false;
    }
    let prefix = &source[..open];
    let scope = prefix
        .rfind("function ")
        .map_or(prefix, |start| &prefix[start..]);
    let guarded = SHELL_ALLOWLIST_GUARD
        .captures_iter(scope)
        .filter_map(|capture| capture.get(1).map(|name| name.as_str()))
        .collect::<BTreeSet<_>>();
    roots.is_subset(&guarded)
}

static CHILD_PROCESS_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\bimport\s*\{([^}]*)\}\s*from\s*["'](?:node:)?child_process["']"#)
        .expect("child process import regex must compile")
});

static CHILD_PROCESS_REQUIRE_DESTRUCTURE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\b(?:const|let|var)\s*\{([^}]*)\}\s*=\s*require\s*\(\s*["'](?:node:)?child_process["']\s*\)"#,
    )
    .expect("child process destructuring regex must compile")
});

static CHILD_PROCESS_NAMESPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\bimport\s*\*\s*as\s+([A-Za-z_$][\w$]*)\s*from\s*["'](?:node:)?child_process["']"#,
    )
    .expect("child process namespace regex must compile")
});

static CHILD_PROCESS_REQUIRE_NAMESPACE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*require\s*\(\s*["'](?:node:)?child_process["']\s*\)"#,
    )
    .expect("child process require regex must compile")
});

static STATIC_COMMAND_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*([^;\r\n]+)")
        .expect("static command binding regex must compile")
});

static SHELL_TEMPLATE_ROOT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\$\{\s*([A-Za-z_$][\w$]*)")
        .expect("shell template interpolation regex must compile")
});

static SHELL_ALLOWLIST_GUARD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)if\s*\(\s*!\s*/\^[^/\r\n]+\$/[a-z]*\.test\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\)\s*\{[^{}]*\b(?:throw|return)\b"#,
    )
    .expect("shell allowlist guard regex must compile")
});

static CHILD_PROCESS_SHELL_TRUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?s)(?:^|[,{])\s*shell\s*:\s*true\b")
        .expect("child process shell option regex must compile")
});
