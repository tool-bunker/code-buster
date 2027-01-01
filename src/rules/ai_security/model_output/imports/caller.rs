use super::super::{WORD, Write, execution_call, finding, indentation, same_scope};
use super::{EXECUTION_SINK, Finding, LazyLock, Regex, provider::Origin};
use crate::findings::CodeFlowStep;

pub(super) fn check(
    path: &str,
    source: &str,
    code: &str,
    local: &str,
    origin: &Origin,
    findings: &mut Vec<Finding>,
) {
    // Require a single binding and call. Additional uses could shadow or
    // replace the import, including a same-named function parameter.
    if WORD
        .find_iter(code)
        .filter(|word| word.as_str() == local)
        .take(3)
        .count()
        != 2
    {
        return;
    }
    let mut offset = 0;
    for (index, (line, raw)) in code.split_inclusive('\n').zip(source.lines()).enumerate() {
        offset += line.len();
        if !line.contains(local) {
            continue;
        }
        let Some(mut flow) = caller_flow(
            path,
            index + 1,
            line,
            &code[offset..],
            &source[offset..],
            local,
            origin,
        ) else {
            continue;
        };
        let Some(end) = flow.last().map(|step| step.line) else {
            continue;
        };
        if findings.iter().any(|f| {
            f.path == path && f.code == "ai-model-output-to-execution" && f.end_line == end
        }) {
            continue;
        }
        flow.splice(0..0, origin.steps.clone());
        findings.push(finding(
            "ai-model-output-to-execution", path, index+1,
            format!("AI model output returned by `{local}` reaches command execution without evident validation"),
            "high",raw.trim().to_owned(),flow,
        ));
    }
}

fn caller_flow(
    path: &str,
    number: usize,
    line: &str,
    rest: &str,
    raw: &str,
    local: &str,
    origin: &Origin,
) -> Option<Vec<CodeFlowStep>> {
    if let Some(sink) = EXECUTION_SINK.find(line)
        && let Some(args) = line[sink.end()..]
            .trim()
            .trim_end_matches(';')
            .trim_end()
            .strip_suffix(')')
        && calls(args, local, origin)
    {
        return Some(vec![CodeFlowStep {
            path: path.to_owned(),
            line: number,
            message: "returned value passed to command execution".to_owned(),
        }]);
    }
    let parts = ASSIGN.captures(line)?;
    if !calls(&parts[2], local, origin) {
        return None;
    }
    let name = &parts[1];
    let write = || Write {
        indent: indentation(line),
        depth: 0,
    };
    let call = execution_call(rest, raw, name, Some(write()), super::super::alias_used)?;
    let before = rest
        .split_inclusive('\n')
        .take(call.line)
        .map(str::len)
        .sum::<usize>();
    if !same_scope(&rest[..before], &write()) || indentation(&rest[before..]) < indentation(line) {
        return None;
    }
    Some(call.flow(path, number, name))
}

fn calls(expression: &str, local: &str, origin: &Origin) -> bool {
    let value = expression.trim();
    let awaited = value.strip_prefix("await ");
    if origin.asynchronous && awaited.is_none() {
        return false;
    }
    awaited
        .unwrap_or(value)
        .trim_start()
        .strip_prefix(local)
        .is_some_and(|tail| ARGUMENTS.is_match(tail))
}

static ARGUMENTS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\([^()]*\)$").unwrap());
static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:let|const|var)\s+)?(\w+)\s*=\s*([^;]+?)\s*;?\s*$").unwrap()
});
