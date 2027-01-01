use super::super::assignment;
use super::{BTreeMap, LazyLock, Regex, source_language};
use crate::findings::CodeFlowStep;

pub(super) struct Origin {
    pub steps: Vec<CodeFlowStep>,
    pub asynchronous: bool,
}

pub(super) fn functions(path: &str, code: &str) -> BTreeMap<String, Origin> {
    let python = source_language(path) == Some("python");
    let header = if python { &PYTHON } else { &SCRIPT };
    let mut exports = BTreeMap::new();
    for declaration in header.captures_iter(code) {
        let name = &declaration[2];
        let Some(header) = declaration.get(0) else {
            continue;
        };
        let start = header.end();
        let body = &code[start..];
        let Some(flow) = returned(body, python) else {
            continue;
        };
        if !unique_declaration(code, name, header.start()) {
            continue;
        }
        let mut steps = Vec::new();
        for (offset, message) in flow {
            steps.push(CodeFlowStep {
                path: path.to_owned(),
                line: 1 + code[..start + offset].matches('\n').count(),
                message,
            });
        }
        exports.insert(
            name.to_owned(),
            Origin {
                steps,
                asynchronous: declaration.get(1).is_some(),
            },
        );
    }
    exports
}

fn unique_declaration(code: &str, name: &str, start: usize) -> bool {
    if code[..start]
        .trim_end()
        .lines()
        .next_back()
        .is_some_and(|line| line.starts_with('@'))
    {
        return false;
    }
    super::super::WORD
        .find_iter(code)
        .filter(|word| word.as_str() == name && !code[..word.start()].trim_end().ends_with('.'))
        .take(2)
        .count()
        == 1
}

fn returned(body: &str, python: bool) -> Option<Vec<(usize, String)>> {
    let body_start = body.trim_start();
    let first = body.len() - body_start.len();
    let mut steps = Vec::new();
    let (value, offset) = if body_start.starts_with("return ") {
        (None, first)
    } else {
        let statement = body_start.split([';', '\n']).next()?;
        let (name, rhs) = assignment(statement)?;
        let prefix = statement.split_once('=')?.0.trim();
        if !matches!(
            prefix.strip_suffix(name)?.trim(),
            "" | "const" | "let" | "var"
        ) || !MODEL_CALL.is_match(&statement[rhs..])
        {
            return None;
        }
        steps.push((first, format!("model output assigned to `{name}`")));
        let tail = body_start[statement.len()..]
            .trim_start_matches(';')
            .trim_start();
        (Some(name), body.len() - tail.len())
    };
    let expression = body[offset..].strip_prefix("return ")?;
    let line = expression.split([';', '\n', '}']).next()?;
    if !python
        && !expression[line.len()..]
            .trim_start()
            .starts_with([';', '}'])
    {
        return None;
    }
    let result = line.trim();
    if !value.map_or_else(|| MODEL_CALL.is_match(result), |name| result == name) {
        return None;
    }
    if python && (indent(body, first) == 0 || indent(body, first) != indent(body, offset)) {
        return None;
    }
    steps.push((offset, "model output returned to caller".to_owned()));
    Some(steps)
}

fn indent(body: &str, offset: usize) -> usize {
    body[..offset].rsplit('\n').next().map_or(0, str::len)
}

static PYTHON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^(async\s+)?def\s+(\w+)\s*\([^()\n]*\)\s*(?:->\s*\w+\s*)?:").unwrap()
});
static SCRIPT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^export\s+(async\s+)?function\s+(\w+)\s*\([^()\n]*\)\s*(?::\s*[\w<>]+\s*)?\{")
        .unwrap()
});
static MODEL_CALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
    r"(?i)^\s*(?:await\s+)?(?:llm|(?:llm|client|model|openai|anthropic)\.(?:generate|invoke|generate_content|generateContent|chat\.completions\.create|responses\.create|messages\.create))\s*\([^()]*\)\s*$"
).unwrap()
});
