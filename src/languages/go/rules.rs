use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{CodeFlowStep, Finding, Severity};
use crate::function_sources;
use crate::languages::looks_like_credential;
use crate::rule_catalog;

mod copy_lock_receiver;
mod declarations;
mod lexical;
mod resources;
#[cfg(test)]
mod tests;
pub(crate) use declarations::{import_paths, top_level_declarations};
pub(crate) use lexical::go_structure;
use lexical::{go_matching_brace, mask_non_code};

pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let go_sources = sources
        .iter()
        .filter(|(path, _)| path.ends_with(".go"))
        .map(|(path, source)| (path.clone(), source.clone()))
        .collect::<BTreeMap<_, _>>();
    let functions = function_sources::extract(&go_sources);
    let mut findings = Vec::new();
    findings.extend(copy_lock_receiver::analyze(&go_sources));
    findings.extend(defer_in_loop(&go_sources));
    findings.extend(resources::deferred_close_before_error_check(&functions));
    findings.extend(resources::derived_context_cancel(&functions));
    findings.extend(source_pattern(
        &go_sources,
        "go-http-client-no-timeout",
        &HTTP_CLIENT_NO_TIMEOUT,
        "HTTP client has no timeout",
        false,
        None,
    ));
    findings.extend(source_pattern(
        &go_sources,
        "go-insecure-tls",
        &INSECURE_TLS,
        "TLS certificate verification is disabled",
        false,
        Some("TLS verification disabled here"),
    ));
    findings.extend(resources::response_body_not_closed(&go_sources, &functions));
    findings.extend(source_pattern(
        &go_sources,
        "go-shell-command",
        &SHELL_COMMAND,
        "shell command execution with -c expands an injection boundary",
        true,
        Some("shell command execution sink"),
    ));
    findings.extend(resources::sql_rows_error(&functions));
    findings.extend(world_writable(&go_sources));
    findings.extend(waitgroup_add_in_goroutine(&go_sources));
    findings.extend(regexp_compiled_in_loop(&go_sources));
    findings.extend(hardcoded_secrets(&go_sources));
    findings.extend(math_rand_security(&go_sources));
    findings
}

fn source_pattern(
    sources: &BTreeMap<String, String>,
    code: &str,
    pattern: &Regex,
    message: &str,
    include_comments_and_strings: bool,
    code_flow_message: Option<&str>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let mut in_block_comment = false;
        for (index, line) in source.split('\n').enumerate() {
            let masked = mask_non_code(line, &mut in_block_comment);
            let inspected = if include_comments_and_strings {
                line
            } else {
                &masked
            };
            if pattern.is_match(inspected) {
                let line = index + 1;
                let code_flow = code_flow_message.map_or_else(Vec::new, |message| {
                    vec![CodeFlowStep {
                        path: path.clone(),
                        line,
                        message: message.to_owned(),
                    }]
                });
                findings.push(finding(code, path, line, message.to_owned(), code_flow));
            }
        }
    }
    findings
}

fn defer_in_loop(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let structure = go_structure(source);
        let lines = structure.split('\n').collect::<Vec<_>>();
        scan_loop_defers(path, &lines, &mut findings);
    }
    findings
}

fn scan_loop_defers(path: &str, lines: &[&str], findings: &mut Vec<Finding>) {
    let mut scopes = Vec::<GoScope>::new();
    for (index, line) in lines.iter().enumerate() {
        if defer_accumulates_in_loop(lines, index, line, &scopes) {
            findings.push(finding(
                "go-defer-in-loop",
                path,
                index + 1,
                "defer inside a loop accumulates until the surrounding function returns".to_owned(),
                Vec::new(),
            ));
        }
        update_go_scopes(line, &mut scopes);
    }
}

fn defer_accumulates_in_loop(
    lines: &[&str],
    line_index: usize,
    line: &str,
    scopes: &[GoScope],
) -> bool {
    let Some(first_code) = line.find(|character: char| !character.is_whitespace()) else {
        return false;
    };
    let Some(defer_match) = DEFER_WORD.find(line) else {
        return false;
    };
    if defer_match.start() != first_code {
        return false;
    }
    let Some(loop_index) = scopes.iter().rposition(|scope| *scope == GoScope::Loop) else {
        return false;
    };
    let function_index = scopes.iter().rposition(|scope| *scope == GoScope::Function);
    function_index.is_none_or(|function| loop_index > function)
        && !exits_loop_after(lines, line_index, scopes.len() - loop_index - 1)
}

fn update_go_scopes(line: &str, scopes: &mut Vec<GoScope>) {
    let mut segment_start = 0;
    for (offset, byte) in line.bytes().enumerate() {
        match byte {
            b'}' => {
                scopes.pop();
                segment_start = offset + 1;
            }
            b'{' => {
                let prefix = &line[segment_start..offset];
                scopes.push(if FOR_SCOPE.is_match(prefix) {
                    GoScope::Loop
                } else if ANONYMOUS_FUNCTION.is_match(prefix) {
                    GoScope::Function
                } else {
                    GoScope::Block
                });
                segment_start = offset + 1;
            }
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum GoScope {
    Block,
    Function,
    Loop,
}

fn exits_loop_after(lines: &[&str], defer_line: usize, nested_block_depth: usize) -> bool {
    let mut depth = nested_block_depth;
    for (index, line) in lines.iter().enumerate().skip(defer_line) {
        let start = if index == defer_line {
            DEFER_WORD.find(line).map_or(0, |matched| matched.end())
        } else {
            0
        };
        if depth <= nested_block_depth && LOOP_EXIT.is_match(line) {
            return true;
        }
        for byte in line.as_bytes()[start..].iter().copied() {
            match byte {
                b'{' => depth += 1,
                b'}' if depth == 0 => return false,
                b'}' => depth -= 1,
                _ => {}
            }
        }
    }
    false
}

fn world_writable(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        for matched in PERMISSION_CALL.captures_iter(source) {
            let complete = matched.get(0).unwrap();
            if let Some(flags) = matched.name("flags")
                && !creates_file(flags.as_str(), source)
            {
                continue;
            }
            findings.push(finding(
                "go-world-writable",
                path,
                1 + newline_count(&source[..complete.start()]),
                "world-writable file permission used".to_owned(),
                Vec::new(),
            ));
        }
    }
    findings
}

fn creates_file(flags: &str, source: &str) -> bool {
    if CREATE_FLAG.is_match(flags) {
        return true;
    }
    let identifier = flags.trim();
    if !IDENTIFIER.is_match(identifier) {
        return false;
    }
    Regex::new(&format!(
        r"\b{}\s*:?=\s*[^\n]*\bos\.O_CREATE\b",
        regex::escape(identifier)
    ))
    .unwrap()
    .is_match(source)
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: String,
    code_flow: Vec<CodeFlowStep>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Go rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("Go rule severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message,
        confidence: "high".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow,
    }
}

fn waitgroup_add_in_goroutine(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let structure = go_structure(source);
        for goroutine in GO_FUNC_START.find_iter(&structure) {
            let Some(open_brace) = structure[goroutine.start()..]
                .find('{')
                .map(|rel| goroutine.start() + rel)
            else {
                continue;
            };
            let Some(close_brace) = go_matching_brace(&structure, open_brace) else {
                continue;
            };
            let body = &structure[open_brace + 1..close_brace];
            for wg_add in WAITGROUP_ADD.captures_iter(body) {
                let receiver = &wg_add["receiver"];
                let before = &structure[..goroutine.start()];
                let declared_outside = Regex::new(&format!(
                    r"\b{}\s*(?::=\s*&?\s*sync\.WaitGroup|var\s+{}\s+sync\.WaitGroup|\b{}\s+\*?sync\.WaitGroup)",
                    regex::escape(receiver),
                    regex::escape(receiver),
                    regex::escape(receiver),
                ))
                .ok()
                .is_some_and(|pattern| pattern.is_match(before))
                    || before.contains(&format!("{receiver}.Wait("))
                    || structure[close_brace..].contains(&format!("{receiver}.Wait("));
                if !declared_outside {
                    continue;
                }
                let matched = wg_add.get(0).unwrap();
                let line = 1 + newline_count(&structure[..open_brace + 1 + matched.start()]);
                findings.push(finding(
                    "go-waitgroup-add-in-goroutine",
                    path,
                    line,
                    format!("`{receiver}.Add(...)` is called inside a spawned goroutine instead of before `go func`"),
                    Vec::new(),
                ));
            }
        }
    }
    findings
}

fn regexp_compiled_in_loop(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let structure = go_structure(source);
        let struct_lines = structure.split('\n').collect::<Vec<_>>();
        let raw_lines = source.split('\n').collect::<Vec<_>>();
        let mut scopes = Vec::<GoScope>::new();
        for (index, struct_line) in struct_lines.iter().enumerate() {
            let in_loop = scopes
                .iter()
                .rposition(|scope| *scope == GoScope::Loop)
                .is_some_and(|loop_idx| {
                    scopes
                        .iter()
                        .rposition(|scope| *scope == GoScope::Function)
                        .is_none_or(|fn_idx| loop_idx > fn_idx)
                });
            if in_loop
                && REGEXP_COMPILE_CALL.is_match(struct_line)
                && CONSTANT_GO_REGEXP.is_match(raw_lines[index])
            {
                findings.push(finding(
                    "go-regexp-compile-in-loop",
                    path,
                    index + 1,
                    "constant regular expression is compiled inside a loop".to_owned(),
                    Vec::new(),
                ));
            }
            update_go_scopes(struct_line, &mut scopes);
        }
    }
    findings
}

fn hardcoded_secrets(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let code = go_structure(source);
        for (index, (raw, masked)) in source.lines().zip(code.lines()).enumerate() {
            let Some(captures) = GO_SECRET_ASSIGNMENT.captures_iter(raw).find(|m| {
                m.get(1)
                    .is_some_and(|id| masked.get(id.range()) == Some(id.as_str()))
            }) else {
                continue;
            };
            if is_go_secret_candidate(&captures[1], &captures[2]) {
                findings.push(finding(
                    "go-hardcoded-secret",
                    path,
                    index + 1,
                    "credential-like literal assigned in Go source".to_owned(),
                    Vec::new(),
                ));
            }
        }
    }
    findings
}

// A template selector often repeats its identifier as a slug.
fn is_template_selector(lower_id: &str, lower_val: &str) -> bool {
    lower_id.contains("template")
        && lower_val
            .bytes()
            .all(|b| b.is_ascii_alphabetic() || matches!(b, b'-' | b'_'))
        && lower_id
            .replace('_', "")
            .contains(&lower_val.replace(['-', '_'], ""))
}

fn is_go_secret_candidate(identifier: &str, literal: &str) -> bool {
    const NON_SECRET_ID_PARTS: &[&str] = &["header", "env", "name", "path", "url"];
    let lower_id = identifier.to_ascii_lowercase();
    let lower_val = literal.to_ascii_lowercase();
    !NON_SECRET_ID_PARTS
        .iter()
        .any(|part| lower_id.contains(part))
        && looks_like_credential(&lower_val)
        && !is_template_selector(&lower_id, &lower_val)
}

fn math_rand_security(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources {
        let structure = go_structure(source);
        if !MATH_RAND_IMPORT.is_match(source) || CRYPTO_RAND_IMPORT.is_match(source) {
            continue;
        }
        for (index, line) in structure.split('\n').enumerate() {
            if MATH_RAND_CALL.is_match(line) && GO_SECURITY_IDENTIFIER.is_match(line) {
                findings.push(finding(
                    "go-math-rand-security",
                    path,
                    index + 1,
                    "math/rand is used to generate a security-sensitive token, secret, or nonce"
                        .to_owned(),
                    Vec::new(),
                ));
            }
        }
    }
    findings
}

fn newline_count(source: &str) -> usize {
    source.bytes().filter(|byte| *byte == b'\n').count()
}

static HTTP_CLIENT_NO_TIMEOUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"http\.Client\s*\{\s*\}").unwrap());
static INSECURE_TLS: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"InsecureSkipVerify\s*:\s*true").unwrap());
static SHELL_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"exec\.Command(?:Context)?\s*\((?:[^,\n]+,\s*)?["'](?:/bin/)?(?:ba|z|da|k)?sh["']\s*,\s*["']-c["']"#,
    )
    .unwrap()
});
static DEFER_WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bdefer\b").unwrap());
static FOR_SCOPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^|\W)for(?:\s|$)").unwrap());
static ANONYMOUS_FUNCTION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bfunc\s*\(").unwrap());
static LOOP_EXIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?:return\b|break\b|continue\b|goto\b)").unwrap());
static PERMISSION_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"os\.(?:Chmod\s*\([^,\n]+|WriteFile\s*\([^,\n]+,[^,\n]+|OpenFile\s*\([^,\n]+,\s*(?P<flags>[^,\n]+))\s*,\s*(?:0[oO]|0)?[0-7]*[2367]\b").unwrap()
});
static CREATE_FLAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bos\.O_CREATE\b").unwrap());
static GO_FUNC_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bgo\s+func\s*\(").unwrap());
static WAITGROUP_ADD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?P<receiver>[A-Za-z_]\w*)\.Add\s*\(").unwrap());
static REGEXP_COMPILE_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bregexp\.(?:Compile|CompilePOSIX|MustCompile|MustCompilePOSIX)\s*\(").unwrap()
});
static CONSTANT_GO_REGEXP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\bregexp\.(?:Compile|CompilePOSIX|MustCompile|MustCompilePOSIX)\s*\(\s*(?:`[^`]+`|"(?:\\.|[^"\\])+")\s*\)"#,
    )
    .unwrap()
});
static GO_SECRET_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b((?:[A-Za-z_]\w*)?(?:secret|apiKey|api_key|authToken|auth_token|accessToken|access_token|privateKey|private_key|password|passwd)\w*)\s*:?=\s*"([^"\\\r\n]{12,})""#,
    )
    .unwrap()
});
static MATH_RAND_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""math/rand(?:/v2)?""#).unwrap());
static CRYPTO_RAND_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""crypto/rand""#).unwrap());
static MATH_RAND_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\brand\.(?:Int|Intn|Int63|Int63n|Uint32|Uint64|Read|Seed|New)\b").unwrap()
});
static GO_SECURITY_IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b\w*(?:token|secret|nonce|salt|csrf|session|password|api_?key)\w*\b").unwrap()
});
static IDENTIFIER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*$").unwrap());
