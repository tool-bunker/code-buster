pub(super) mod imports;

use std::sync::LazyLock;

use regex::Regex;

use super::{execution_source, finding};
use crate::findings::{CodeFlowStep, Finding};
use crate::languages::bracket_delta;

pub(super) fn model_output_executions(candidates: &[(&str, &str)]) -> Vec<Finding> {
    let mut findings = Vec::new();
    for &(path, source) in candidates {
        if !MODEL_OUTPUT_ASSIGNMENT.is_match(source) {
            continue;
        }
        let code = execution_source(path, source);
        let language = crate::trivial_wrappers::source_language(path);
        let track_writes = matches!(
            language,
            Some("python" | "javascript" | "typescript" | "dart" | "java")
        );
        let mut offset = 0;
        let mut raw = source;
        for (index, masked) in code.split_inclusive('\n').enumerate() {
            let (line, following) = raw.split_once('\n').unwrap_or((raw, ""));
            raw = following;
            offset += masked.len();
            let Some((variable, rhs)) = assignment(masked) else {
                continue;
            };
            let rest = &code[offset..];
            if track_writes
                && line.get(rhs..).is_some_and(|raw| {
                    fixed_value(
                        raw,
                        &masked[rhs..],
                        rest,
                        variable,
                        language == Some("python"),
                    )
                })
            {
                continue;
            }
            let write = track_writes.then(|| Write {
                indent: indentation(line),
                depth: bracket_delta(&masked[rhs..]),
            });
            let Some(call) = execution_call(rest, raw, variable, write, |args, name| {
                WORD.find_iter(args).any(|word| word.as_str() == name)
            }) else {
                continue;
            };
            findings.push(finding(
                "ai-model-output-to-execution",
                path,
                index + 1,
                format!(
                    "AI model output `{variable}` reaches command execution without evident validation"
                ),
                "high",
                line.trim().to_owned(),
                call.flow(path, index + 1, variable),
            ));
        }
    }
    findings
}

fn assignment(code: &str) -> Option<(&str, usize)> {
    let capture = MODEL_OUTPUT_ASSIGNMENT.captures(code)?;
    let rhs = capture.get(0)?.end();
    (!code[rhs..].starts_with(['=', '>'])).then_some((capture.get(1)?.as_str(), rhs))
}

fn fixed_value(raw: &str, masked: &str, rest: &str, variable: &str, python: bool) -> bool {
    let (value, terminated) = match masked.split_once(';') {
        Some((_, tail)) if assignment(tail).is_some_and(|(name, _)| name == variable) => {
            return false;
        }
        Some((value, _)) => (value, true),
        None => (masked, false),
    };
    if !terminated && rest.trim_start().starts_with(['+', '.']) {
        return false;
    }
    // A masked string must also close on this line. Interpolation expressions
    // and concatenation operators remain visible in the executable source.
    let value = value.trim();
    let constant = if python {
        matches!(value, "None" | "True" | "False")
    } else {
        matches!(value, "null" | "true" | "false")
    };
    constant || (value.is_empty() && QUOTED_VALUE.is_match(raw))
}

struct Write {
    indent: usize,
    depth: isize,
}

fn indentation(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn reaches_call(prefix: &str, variable: &str, write: &Write) -> bool {
    // Only completed statements can replace the value. In particular, a
    // command inside a replacement's right-hand side reads the old value.
    let complete = prefix
        .rsplit_once(['\n', ';'])
        .map_or("", |(lines, _)| lines);
    let mut depth = write.depth.max(0);
    let mut initialized = depth == 0;
    let mut replacing = false;
    let mut guarded = false;
    for line in complete.lines().filter(|line| !line.trim().is_empty()) {
        if depth == 0 && !guarded && direct_write(line, variable, write.indent) {
            replacing = true;
        }
        depth += bracket_delta(line);
        if depth == 0 {
            initialized = true;
            if replacing {
                return false;
            }
        }
        guarded = CONTROL_HEADER.is_match(line.trim_start());
    }
    initialized
}

fn direct_write(line: &str, variable: &str, indent: usize) -> bool {
    if indentation(line) != indent {
        return false;
    }
    let Some(tail) = line.trim_start().strip_prefix(variable) else {
        return false;
    };
    tail.trim_start()
        .strip_prefix('=')
        .is_some_and(|rhs| !rhs.starts_with(['=', '>']))
}

struct Execution<'a> {
    line: usize,
    alias: Option<(usize, &'a str)>,
}

impl Execution<'_> {
    fn flow(&self, path: &str, source: usize, variable: &str) -> Vec<CodeFlowStep> {
        let step = |line, message| CodeFlowStep {
            path: path.to_owned(),
            line,
            message,
        };
        let mut flow = vec![step(
            source,
            format!("model output assigned to `{variable}`"),
        )];
        if let Some((line, name)) = self.alias {
            flow.push(step(source + 1 + line, format!("value copied to `{name}`")));
        }
        flow.push(step(
            source + 1 + self.line,
            "value passed to command execution".to_owned(),
        ));
        flow
    }
}

fn direct_copy<'a>(raw: &'a str, code: &str, variable: &str) -> Option<&'a str> {
    // Check both views. A masked interpolation can resemble a bare identifier,
    // while a raw assignment can be inside documentation or a block comment.
    let copy = COPY.captures(raw)?;
    let name = copy.get(1)?.as_str();
    let (_, value) = code.split_once('=')?;
    // A model-named destination is already analyzed as its own source.
    if value.trim().trim_end_matches(';').trim_end() != variable
        || MODEL_OUTPUT_ASSIGNMENT.is_match(code)
    {
        return None;
    }
    Some(name)
}

fn alias_used(args: &str, name: &str) -> bool {
    WORD.find_iter(args).any(|word| {
        word.as_str() == name
            && !args[..word.start()].trim_end().ends_with(['.', '$'])
            && !args[word.end()..].trim_start().starts_with(['=', ':'])
    })
}

fn same_scope(prefix: &str, write: &Write) -> bool {
    let mut depth = write.depth.max(0);
    for line in prefix.split('\n') {
        let statement = line.trim_start();
        if statement.starts_with("def ") || statement.starts_with("async def ") {
            return false;
        }
        if depth == 0 && !statement.is_empty() && indentation(line) < write.indent {
            return false;
        }
        depth += bracket_delta(line);
        if depth < 0 {
            return false;
        }
    }
    depth == 0
}

fn copied_argument<'a>(
    prefix: &str,
    raw: &'a str,
    args: &str,
    variable: &str,
    write: &Write,
) -> Option<(usize, &'a str)> {
    let (complete, sink) = prefix.rsplit_once('\n')?;
    if indentation(sink) < write.indent || !same_scope(complete, write) {
        return None;
    }
    let mut offset = 0;
    for (index, (line, text)) in prefix.split_inclusive('\n').zip(raw.lines()).enumerate() {
        let start = offset;
        offset += line.len();
        if !line.ends_with('\n') || indentation(line) != write.indent {
            continue;
        }
        let Some(name) = direct_copy(text, line, variable) else {
            continue;
        };
        let before = &prefix[..start];
        let copy = Write {
            indent: write.indent,
            depth: 0,
        };
        if alias_used(args, name)
            && write.depth + bracket_delta(before) == 0
            && reaches_call(before, variable, write)
            && reaches_call(&prefix[offset..], name, &copy)
        {
            return Some((index, name));
        }
    }
    None
}

// Search only the next twelve physical lines. Match the variable inside a
// balanced call, including nested expressions, and anchor evidence at the sink.
fn execution_call<'a>(
    code: &str,
    raw: &'a str,
    variable: &str,
    write: Option<Write>,
    used: fn(&str, &str) -> bool,
) -> Option<Execution<'a>> {
    let end = code
        .split_inclusive('\n')
        .take(12)
        .map(str::len)
        .sum::<usize>();
    let window = &code[..end];
    if !window.contains(variable) || !EXECUTION_SINK.is_match(window) {
        return None;
    }
    EXECUTION_SINK.find_iter(window).find_map(|call| {
        let open = call.end() - 1;
        let close = crate::trivial_wrappers::matching_delimiter(window, open, b'(', b')')?;
        let prefix = &window[..call.start()];
        let args = &window[open + 1..close];
        let direct = used(args, variable)
            && write
                .as_ref()
                .is_none_or(|write| reaches_call(prefix, variable, write));
        let alias = if direct {
            None
        } else {
            Some(copied_argument(
                prefix,
                raw,
                args,
                variable,
                write.as_ref()?,
            )?)
        };
        Some(Execution {
            line: prefix.matches('\n').count(),
            alias,
        })
    })
}

static COPY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:const|let|var|final(?:\s+String)?|String)\s+)?([A-Za-z_]\w*)\s*(?::\s*(?:str|string|String)\s*)?=\s*[A-Za-z_]\w*\s*;?\s*(?:(?://|#).*)?$").unwrap()
});
static WORD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\w+").unwrap());
static QUOTED_VALUE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*(?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`)\s*(?:$|;|#|//|/\*)"#,
    )
    .unwrap()
});
static CONTROL_HEADER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:if|else|for|while|do)\b").unwrap());
static MODEL_OUTPUT_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b((?:response|completion|modelOutput|model_output|assistantOutput|assistant_output|llmOutput|llm_output)\w*|[A-Za-z_]\w*(?:Response|Completion|ModelOutput|AssistantOutput|LlmOutput)\w*)\s*=").unwrap()
});
static EXECUTION_SINK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:Process\.(?:run|start)(?:Sync)?|Runtime\.getRuntime\(\)\.exec|subprocess\.(?:run|Popen|call)|os\.system|(?:child_process\.execFile|exec|spawn)(?:Sync)?)\s*\(").unwrap()
});
