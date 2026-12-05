use super::{
    BTreeSet, COMPOUND_HEADER, Cow, Finding, Range, add_finding, first_call_argument,
    identifier_token_occurs, leading_indent, python_call_arguments,
    suffix_after_matching_delimiter,
};

const RULE: &str = "py-return-closed-resource";

pub(super) struct Statement<'a> {
    pub(super) line: usize,
    pub(super) indent: usize,
    pub(super) code: Cow<'a, str>,
    pub(super) scope: usize,
}

pub(super) struct Scope {
    pub(super) parent: Option<usize>,
    indent: usize,
    pub(super) function: bool,
    shadows_open: bool,
}

struct Resource<'a> {
    name: &'a str,
    indent: usize,
    id: usize,
    scope: usize,
}

pub(super) fn report(
    path: &str,
    raw: &[&str],
    sanitized: &[String],
    continuations: &[bool],
    declarations: &[(usize, Range<usize>)],
    disabled: &BTreeSet<&'static str>,
    findings: &mut Vec<Finding>,
) {
    if disabled.contains(RULE) || declarations.is_empty() {
        return;
    }
    if !sanitized.iter().any(|line| line.contains("open"))
        || !sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("with"))
    {
        return;
    }
    let mut statements = logical_statements(raw, sanitized, continuations);
    let (scopes, escaped_bindings) = index_scopes(&mut statements, declarations);
    let mut resources: Vec<Resource<'_>> = Vec::new();
    let mut valid_resources = Vec::new();
    // Delay reporting until the suite ends: a later loop iteration can reach
    // an earlier return after a textual rebinding below it.
    let mut returns = Vec::new();
    for statement in &statements {
        let code = statement.code.trim();
        resources.retain(|resource| statement.indent > resource.indent);
        let binding_scope = if is_scope_header(code) {
            scopes[statement.scope].parent.unwrap_or(statement.scope)
        } else {
            statement.scope
        };
        resources.retain(|resource| {
            let rebound = resource.scope == binding_scope && may_bind_name(code, resource.name);
            if rebound {
                valid_resources[resource.id] = false;
            }
            !rebound
        });
        if !scopes[statement.scope].function {
            continue;
        }
        if let Some(name) = returned_identifier(code) {
            for resource in &resources {
                if resource.scope == statement.scope && resource.name == name {
                    returns.push((resource.id, statement.line + 1));
                    break;
                }
            }
        }
        if !builtin_open_visible(&scopes, statement.scope) {
            continue;
        }
        let Some(contexts) = with_contexts(code) else {
            continue;
        };
        for context in python_call_arguments(contexts) {
            // Later context managers can overwrite an earlier target.
            resources.retain(|resource| {
                let rebound = resource.scope == statement.scope
                    && (context_binds_name(context, resource.name)
                        || assignment_binds_name(context, resource.name));
                if rebound {
                    valid_resources[resource.id] = false;
                }
                !rebound
            });
            if let Some(name) = open_context_target(context)
                && !escaped_bindings.contains(name)
            {
                resources.push(Resource {
                    name,
                    indent: statement.indent,
                    scope: statement.scope,
                    id: valid_resources.len(),
                });
                valid_resources.push(true);
            }
        }
    }
    for (resource, line) in returns {
        if valid_resources[resource] {
            add_finding(
                disabled,
                findings,
                path,
                RULE,
                line,
                "returned file handle is closed when its with block exits",
            );
        }
    }
}

pub(super) fn logical_statements<'a>(
    raw: &[&str],
    sanitized: &'a [String],
    continuations: &[bool],
) -> Vec<Statement<'a>> {
    let mut statements = Vec::new();
    let mut index = 0;
    while index < sanitized.len() {
        let start = index;
        let mut end = index + 1;
        while end < sanitized.len()
            && (continuations[end] || sanitized[end - 1].trim_end().ends_with('\\'))
        {
            end += 1;
        }
        let code = if end == start + 1 {
            let line = sanitized[start].trim();
            if line.contains(['\t', '\r', '\x0c']) {
                Cow::Owned(line.replace(['\t', '\r', '\x0c'], " "))
            } else {
                Cow::Borrowed(line)
            }
        } else {
            let mut code = String::new();
            for line in &sanitized[start..end] {
                code.extend(line.trim().trim_end_matches('\\').chars().map(|character| {
                    if matches!(character, '\t' | '\r' | '\x0c') {
                        ' '
                    } else {
                        character
                    }
                }));
                code.push(' ');
            }
            Cow::Owned(code)
        };
        if !code.trim().is_empty() {
            statements.push(Statement {
                line: start,
                indent: leading_indent(raw[start]),
                code,
                scope: 0,
            });
        }
        index = end;
    }
    statements
}

pub(super) fn index_scopes(
    statements: &mut [Statement<'_>],
    declarations: &[(usize, Range<usize>)],
) -> (Vec<Scope>, BTreeSet<String>) {
    let mut scopes = vec![Scope {
        parent: None,
        indent: 0,
        function: false,
        shadows_open: false,
    }];
    let mut active_scope = 0;
    let mut escaped_bindings = BTreeSet::new();
    let mut declarations = declarations.iter().peekable();
    for statement in statements {
        while let Some(parent) = scopes[active_scope].parent {
            if statement.indent > scopes[active_scope].indent {
                break;
            }
            active_scope = parent;
        }
        while declarations
            .peek()
            .is_some_and(|(line, _)| *line < statement.line)
        {
            declarations.next();
        }
        let declaration = declarations
            .peek()
            .filter(|(line, _)| *line == statement.line)
            .map(|(_, name)| name.clone());
        let code = statement.code.trim();
        let parent = active_scope;
        let class_name = code
            .strip_prefix("class ")
            .map(|header| header.split(['(', ':', '[', ' ']).next().unwrap_or(""));
        if declaration.is_some() || class_name.is_some() {
            let name = declaration
                .as_ref()
                .and_then(|range| code.get(range.clone()))
                .or(class_name);
            if name == Some("open") {
                scopes[parent].shadows_open = true;
            }
            statement.scope = scopes.len();
            active_scope = statement.scope;
            scopes.push(Scope {
                parent: Some(parent),
                indent: statement.indent,
                function: declaration.is_some(),
                // Parameters are local bindings even if the assignment occurs later.
                // Ambiguous annotations/defaults intentionally abstain as well.
                shadows_open: declaration.is_some() && identifier_token_occurs(code, "open"),
            });
        } else {
            statement.scope = parent;
            if may_bind_name(code, "open") || wildcard_import(code) || dynamic_execution(code) {
                scopes[parent].shadows_open = true;
            }
        }
        if let Some(names) = code
            .strip_prefix("global ")
            .or_else(|| code.strip_prefix("nonlocal "))
        {
            // Calls into nested functions may rebind an enclosing resource. Do not
            // assume those calls preserve a global/nonlocal binding's ownership.
            for name in names.split(',').map(str::trim) {
                escaped_bindings.insert(name.to_owned());
                if name == "open" {
                    scopes[0].shadows_open = true;
                }
            }
        }
    }
    (scopes, escaped_bindings)
}

fn builtin_open_visible(scopes: &[Scope], mut scope: usize) -> bool {
    loop {
        if scopes[scope].shadows_open {
            return false;
        }
        let Some(parent) = scopes[scope].parent else {
            return true;
        };
        scope = parent;
    }
}

fn wildcard_import(code: &str) -> bool {
    code.starts_with("from ") && code.contains('*')
}

pub(super) fn dynamic_execution(code: &str) -> bool {
    ["exec", "globals", "locals"]
        .iter()
        .any(|name| identifier_token_occurs(code, name) && code.contains('('))
}

fn with_contexts(code: &str) -> Option<&str> {
    let contexts = code.strip_prefix("with ")?.strip_suffix(':')?.trim();
    Some(strip_parentheses(contexts))
}

pub(super) fn strip_parentheses(mut expression: &str) -> &str {
    while expression.starts_with('(')
        && suffix_after_matching_delimiter(expression, 0).is_some_and(|tail| tail.trim().is_empty())
    {
        expression = expression[1..expression.len() - 1].trim();
    }
    expression
}

pub(super) fn is_scope_header(code: &str) -> bool {
    code.starts_with("def ") || code.starts_with("async def ") || code.starts_with("class ")
}

fn open_context_target(context: &str) -> Option<&str> {
    let call = context.trim().strip_prefix("open")?.trim_start();
    if !call.starts_with('(') {
        return None;
    }
    let target = suffix_after_matching_delimiter(call, 0)?
        .trim()
        .strip_prefix("as ")?
        .trim();
    is_identifier(target).then_some(target)
}

pub(super) fn returned_identifier(code: &str) -> Option<&str> {
    let expression = code.strip_prefix("return")?;
    if !expression.starts_with(char::is_whitespace) && !expression.starts_with('(') {
        return None;
    }
    let expression = strip_parentheses(expression.trim());
    is_identifier(expression).then_some(expression)
}

pub(super) fn is_identifier(code: &str) -> bool {
    let mut bytes = code.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn context_binds_name(context: &str, name: &str) -> bool {
    context.split(" as ").skip(1).any(|tail| {
        identifier_token_occurs(first_call_argument(tail).trim_end_matches(':').trim(), name)
    })
}

pub(super) fn may_bind_name(code: &str, name: &str) -> bool {
    if !identifier_token_occurs(code, name) {
        return false;
    }
    if code.starts_with("import ") || code.starts_with("from ") || code.contains(';') {
        return true;
    }
    if ["del ", "global ", "nonlocal ", "case "]
        .iter()
        .any(|prefix| code.starts_with(prefix))
    {
        return true;
    }
    if let Some(header) = code
        .strip_prefix("for ")
        .or_else(|| code.strip_prefix("async for "))
        && header
            .split_once(" in ")
            .is_some_and(|(target, _)| identifier_token_occurs(target, name))
    {
        return true;
    }
    if (code.starts_with("with ") || code.starts_with("async with ") || code.starts_with("except"))
        && context_binds_name(code, name)
    {
        return true;
    }
    if let Some(header) = code
        .strip_prefix("def ")
        .or_else(|| code.strip_prefix("async def "))
        .or_else(|| code.strip_prefix("class "))
        && header.strip_prefix(name).is_some_and(|tail| {
            tail.starts_with('(')
                || tail.starts_with(':')
                || tail.starts_with('[')
                || tail.starts_with(char::is_whitespace)
        })
    {
        return true;
    }
    assignment_binds_name(code, name)
}

pub(super) fn inline_statement(code: &str) -> Option<&str> {
    if !COMPOUND_HEADER.is_match(code)
        && ![
            "elif ",
            "else:",
            "else ",
            "with ",
            "async with ",
            "async for ",
        ]
        .iter()
        .any(|prefix| code.starts_with(prefix))
    {
        return None;
    }
    let mut depth = 0_isize;
    let mut lambda_headers = 0;
    let bytes = code.as_bytes();
    for (offset, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'l' if depth == 0
                && code[offset..].starts_with("lambda")
                && offset.checked_sub(1).is_none_or(|previous| {
                    !bytes[previous].is_ascii_alphanumeric() && bytes[previous] != b'_'
                })
                && bytes
                    .get(offset + 6)
                    .is_none_or(|next| !next.is_ascii_alphanumeric() && *next != b'_') =>
            {
                lambda_headers += 1;
            }
            b':' if depth == 0 && bytes.get(offset + 1) != Some(&b'=') => {
                if lambda_headers > 0 {
                    lambda_headers -= 1;
                } else {
                    let suite = code[offset + 1..].trim();
                    return (!suite.is_empty()).then_some(suite);
                }
            }
            _ => {}
        }
    }
    None
}

fn assignment_binds_name(code: &str, name: &str) -> bool {
    // Walrus assignments can bind inside a nested expression. For ordinary
    // assignments only top-level '=' is a write; keyword arguments are reads.
    if code.match_indices(":=").any(|(offset, _)| {
        code[..offset]
            .trim_end()
            .strip_suffix(name)
            .is_some_and(|prefix| {
                prefix
                    .chars()
                    .next_back()
                    .is_none_or(|character| !character.is_alphanumeric() && character != '_')
            })
    }) {
        return true;
    }
    // Only compound statements own an inline suite. Return after visiting it
    // once; expression and annotation colons must not recursively scan suffixes.
    if let Some(suite) = inline_statement(code) {
        return may_bind_name(suite, name);
    }
    let mut depth = 0_isize;
    let mut target_start = 0;
    let bytes = code.as_bytes();
    for (offset, byte) in bytes.iter().copied().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            b'l' if depth == 0
                && code[offset..].strip_prefix("lambda").is_some_and(|tail| {
                    tail.starts_with(':') || tail.starts_with(char::is_whitespace)
                })
                && offset.checked_sub(1).is_none_or(|previous| {
                    !bytes[previous].is_ascii_alphanumeric() && bytes[previous] != b'_'
                }) =>
            {
                // Lambda parameters and their defaults belong to another scope.
                // Its body is an expression; walrus writes were checked above.
                return false;
            }
            b'=' if depth == 0
                && !matches!(
                    bytes.get(offset.wrapping_sub(1)),
                    Some(b'=' | b'!' | b'<' | b'>')
                )
                && bytes.get(offset + 1) != Some(&b'=') =>
            {
                if identifier_token_occurs(&code[target_start..offset], name) {
                    return true;
                }
                target_start = offset + 1;
            }
            b':' if depth == 0 => {
                // Annotation-only declarations also make a function name local.
                if code[..offset].trim() == name {
                    return true;
                }
                // Other colons belong to annotations or lambda expressions.
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::RULE;
    use crate::findings::{Finding, Severity};
    use crate::languages::python::rules::analyze_with_functions;
    use crate::source_analysis_context::SourceAnalysisContext;

    fn findings(source: &str) -> Vec<Finding> {
        let sources = BTreeMap::from([("resource.py".to_owned(), source.to_owned())]);
        analyze_with_functions(&SourceAnalysisContext::unchanged(&sources), &[], Some(RULE))
    }

    fn lines(source: &str) -> Vec<usize> {
        findings(source)
            .into_iter()
            .map(|finding| finding.line)
            .collect()
    }

    #[test]
    fn reports_each_direct_return_with_stable_source_evidence() {
        let source = "def load(path):\n    with open(path) as file:\n        if ready:\n            return file\n        return (file)\n";
        let findings = findings(source);
        assert_eq!(findings.len(), 2);
        for (finding, line) in findings.iter().zip([4, 5]) {
            assert_eq!(finding.code, RULE);
            assert_eq!(finding.path, "resource.py");
            assert_eq!(finding.line, line);
            assert_eq!(finding.end_line, line);
            assert_eq!(finding.severity, Severity::Warn);
            assert_eq!(finding.confidence, "medium");
            assert!(finding.related_files.is_empty());
        }
    }

    #[test]
    fn handles_multiline_declarations_context_items_and_returns() {
        let source = r#"def load(
    path,
):
    with (
        open(
            path,
            encoding="utf-8",
        ) as file,
        lock(),
    ):
        if ready:
            return (
                file
            )
"#;
        assert_eq!(lines(source), [12]);
        assert_eq!(
            lines(
                "def load(path):\n    with open(path) \\\n            as file:\n        return file\n"
            ),
            [4],
        );
        assert_eq!(
            lines("async def load(path):\n    with open(path) as file:\n        return(file)\n"),
            [3],
        );
    }

    #[test]
    fn retains_context_ownership_across_nested_blocks() {
        assert_eq!(
            lines(
                "def load(path):\n    with lock():\n        with open(path) as file:\n            for item in values:\n                if item:\n                    return file\n"
            ),
            [6],
        );
        assert_eq!(
            lines(
                "def load(path):\n    with open(path) as first, open(path) as second:\n        if ready:\n            return first\n        return second\n"
            ),
            [4, 5],
        );
    }

    #[test]
    fn accepts_contents_attributes_copies_and_valid_contextmanager_yields() {
        for expression in [
            "file.read()",
            "file.name",
            "list(file)",
            "file.readlines()",
            "file or fallback",
            "wrapper(file)",
            "(file,)",
        ] {
            let source = format!(
                "def load(path):\n    with open(path) as file:\n        return {expression}\n"
            );
            assert!(findings(&source).is_empty(), "{expression}");
        }
        for source in [
            "from contextlib import contextmanager\n@contextmanager\ndef load(path):\n    with open(path) as file:\n        yield file\n",
            "def load(path):\n    with open(path) as file:\n        consume(file)\n    return file\n",
            "def load(path):\n    with custom_open(path) as file:\n        return file\n",
            "import io\ndef load(path):\n    with io.open(path) as file:\n        return file\n",
            "def load(path):\n    with open(path) as file:\n        alias = file\n        return alias\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
    }

    #[test]
    fn separates_nested_function_returns_and_reuses_outer_binding_afterward() {
        let source = r#"def load(path):
    with open(path) as file:
        def deferred():
            return file
        def nested():
            with open(path) as inner:
                return inner
        if ready:
            return file
        return deferred
"#;
        assert_eq!(lines(source), [7, 9]);
        assert!(
            findings("def load(path):\n    with open(path) as file:\n        def deferred(file):\n            return file\n        return deferred\n").is_empty()
        );
    }

    #[test]
    fn rejects_shadowed_or_ambiguous_open_bindings() {
        for source in [
            "def open(path):\n    return custom(path)\ndef load(path):\n    with open(path) as file:\n        return file\n",
            "from custom import open\ndef load(path):\n    with open(path) as file:\n        return file\n",
            "from custom import *\ndef load(path):\n    with open(path) as file:\n        return file\n",
            "open = custom\ndef load(path):\n    with open(path) as file:\n        return file\n",
            "def load(path, open):\n    with open(path) as file:\n        return file\n",
            "def load(\n    path,\n    open,\n):\n    with open(path) as file:\n        return file\n",
            "def load(path):\n    open = custom\n    with open(path) as file:\n        return file\n",
            "def load(path):\n    with open(path) as file:\n        return file\n    open = custom\n",
            "def outer(open):\n    def load(path):\n        with open(path) as file:\n            return file\n",
            "def load(path):\n    for open in factories:\n        with open(path) as file:\n            return file\n",
            "def load(path):\n    with factory() as open:\n        with open(path) as file:\n            return file\n",
            "def load(path):\n    match factory:\n        case open:\n            with open(path) as file:\n                return file\n",
            "def load(path):\n    exec(code)\n    with open(path) as file:\n        return file\n",
        ] {
            assert!(findings(source).is_empty(), "{source}");
        }
        assert_eq!(
            lines(
                "def custom(open):\n    return open(path)\ndef load(path):\n    with open(path) as file:\n        return file\n"
            ),
            [5],
        );
    }

    #[test]
    fn rejects_rebound_handles_and_nested_ownership_mutation() {
        for body in [
            "        file = other\n        return file\n",
            "        file: object = other\n        return file\n",
            "        (file, other) = values\n        return file\n",
            "        for file in values:\n            return file\n",
            "        for file\tin values:\n            return file\n",
            "        with custom() as file:\n            return file\n",
            "        with custom() as file, lock() as guard:\n            return file\n",
            "        with custom() as\tfile:\n            return file\n",
            "        if (file := replacement):\n            return file\n",
            "        del file\n        return file\n",
            "        if ready: del file\n        return file\n",
            "        consume(); del file\n        return file\n",
            "        def file():\n            pass\n        return file\n",
            "        class file:\n            pass\n        return file\n",
            "        try:\n            run()\n        except Error as file:\n            return file\n",
            "        def replace():\n            nonlocal file\n            file = other\n        replace()\n        return file\n",
            "        for value in values:\n            if value:\n                return file\n            file = replacement\n",
        ] {
            let source = format!("def load(path):\n    with open(path) as file:\n{body}");
            assert!(findings(&source).is_empty(), "{source}");
        }
        assert_eq!(
            lines(
                "def load(path):\n    with open(path) as file:\n        with open(path) as file:\n            return file\n"
            ),
            [4],
        );
    }

    #[test]
    fn lifetime_rules_route_through_python_for_framework_projects() {
        for rule in [RULE, "py-loop-closure-capture"] {
            let metadata = crate::rule_catalog::RULE_METADATA
                .iter()
                .find(|metadata| metadata.id == rule)
                .unwrap();
            assert_eq!(metadata.packs, ["python"]);
        }
        let source = "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/resource')\ndef load(path):\n    with open(path) as file:\n        return file\n\ndef make():\n    callbacks = []\n    for item in ['a', 'b']:\n        callbacks.append(lambda: item)\n    return callbacks\n";
        let sources = BTreeMap::from([("app.py".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        for (rule, line) in [(RULE, 6), ("py-loop-closure-capture", 11)] {
            let results = analyze_with_functions(&context, &[], Some(rule));
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].code, rule);
            assert_eq!(results[0].path, "app.py");
            assert_eq!(results[0].line, line);
        }
    }

    #[test]
    fn distinguishes_later_context_walrus_rebinding_from_handle_reads() {
        for context in [
            "nullcontext(file := replacement)",
            "nullcontext(transform(value=(file := replacement)))",
            "open(other_path := path) as other, nullcontext(file := replacement)",
        ] {
            let source = format!(
                "def load(path):\n    with open(path) as file, {context}:\n        return file\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
        for context in [
            "nullcontext(file)",
            "nullcontext(value=file)",
            "nullcontext(other_file := file)",
            "nullcontext('file := replacement')",
            "nullcontext(file == replacement)",
            "nullcontext(file := replacement), open(path) as file",
        ] {
            let source = format!(
                "def load(path):\n    with open(path) as file, {context}:\n        return file\n"
            );
            assert_eq!(lines(&source), [3], "{source}");
        }
        let source = "def load(path):\n    with (\n        open(path) as file,\n        nullcontext(\n            file := replacement,\n        ),\n    ):\n        return file\n";
        assert!(findings(source).is_empty());
    }

    #[test]
    fn ignores_comments_and_quoted_examples_without_moving_locations() {
        let source = r#"# def example():
#     with open(path) as file:
#         return file
example = '''def example():
    with open(path) as file:
        return file
'''
def load(path):
    text = "with open(path) as file: return file"
    with open("return file # not a comment") as file:
        note = "return file"
        # return file
        return file  # the actual return
"#;
        assert_eq!(lines(source), [13]);
    }

    #[test]
    fn respects_selected_rule_without_changing_unclosed_resource_results() {
        let source = "def load(path):\n    with open(path) as file:\n        return file\n\ndef leaked(path):\n    handle = open(path)\n    consume(handle)\n";
        let sources = BTreeMap::from([("resource.py".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let all = analyze_with_functions(&context, &[], None);
        for rule in [RULE, "py-resource-not-closed"] {
            let selected = analyze_with_functions(&context, &[], Some(rule));
            assert_eq!(
                selected,
                all.iter()
                    .filter(|finding| finding.code == rule)
                    .cloned()
                    .collect::<Vec<_>>(),
            );
            assert_eq!(selected.len(), 1);
        }
        assert_eq!(
            analyze_with_functions(&context, &[], Some("py-resource-not-closed"))[0].line,
            6,
        );
    }

    #[test]
    fn distinguishes_inline_rebinding_from_lambda_and_mapping_colons() {
        for statement in [
            "note = lambda: file",
            "note = lambda: lambda: file",
            "note = lambda file=replacement: file",
            "note: Callable = lambda: file",
            "note = {'entry': file}",
            "note: dict[str, file]",
            "consume(value=file)",
            "if check({'entry': file}): consume(value=file)",
            "if (lambda: file)(): consume(value=file)",
            "if lambda: file: consume(value=file)",
        ] {
            let source = format!(
                "def load(path):\n    with open(path) as file:\n        {statement}\n        return file\n"
            );
            let results = findings(&source);
            assert_eq!(results.len(), 1, "{source}");
            assert_eq!(results[0].code, RULE);
            assert_eq!(results[0].path, "resource.py");
            assert_eq!(results[0].line, 4);
            assert_eq!(results[0].confidence, "medium");
        }
        for statement in [
            "if ready: file = replacement",
            "if check({'entry': file}): file = replacement",
            "if (lambda: file)(): file = replacement",
            "if lambda: file: file = replacement",
            "if ready: file: object",
            "if ready: del file",
            "if ready: consume(file := replacement)",
            "while ready: file = replacement",
            "with lock(): file = replacement",
        ] {
            let source = format!(
                "def load(path):\n    with open(path) as file:\n        {statement}\n        return file\n"
            );
            assert!(findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn nested_lambda_expressions_preserve_builtin_open_and_resource_evidence() {
        // A small fixed nesting depth exercises suffix traversal without timing
        // assertions or an unbounded adversarial fixture.
        let nested = format!("{}open", "lambda: ".repeat(24));
        let source = format!(
            "def load(path):\n    factory = {nested}\n    parameter = lambda open=None: open\n    with open(path) as file:\n        observer = {nested}\n        return file\n"
        );
        let results = findings(&source);
        assert_eq!(results.len(), 1);
        let result = &results[0];
        assert_eq!(result.code, RULE);
        assert_eq!(result.path, "resource.py");
        assert_eq!(result.line, 6);
        assert_eq!(result.confidence, "medium");
        assert!(result.related_files.is_empty());
    }

    #[test]
    fn distinguishes_assignment_targets_from_expression_reads() {
        for code in [
            "file = other",
            "file = target = other",
            "target = file = other",
            "(file, other) = values",
            "file: object",
            "file: object = other",
            "if ready: file = other",
            "if ready: del file",
            "if (file := other):",
            "consume(file := other)",
        ] {
            assert!(super::may_bind_name(code, "file"), "{code}");
        }
        for code in [
            "target = file",
            "consume(file=other)",
            "consume(value=file)",
            "file == other",
            "other != file",
            "other <= file",
            "other >= file",
            "if ready: consume(file=other)",
            "other_file := file",
            "consume(other_file := file)",
        ] {
            assert!(!super::may_bind_name(code, "file"), "{code}");
        }
    }
}
