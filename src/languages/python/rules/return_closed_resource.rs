use super::syntax::{
    first_call_argument, identifier_token_occurs, is_python_token_boundary, leading_indent,
    python_call_arguments, suffix_after_matching_delimiter,
};
use super::{BTreeSet, COMPOUND_HEADER, Cow, Finding, Range, finding};

const RULE: &str = "py-return-closed-resource";

pub(super) struct Statement<'a> {
    pub(super) line: usize,
    pub(super) indent: usize,
    pub(super) code: Cow<'a, str>,
    pub(super) scope: usize,
    pub(super) binding_scope: usize,
}

pub(super) struct Scope {
    pub(super) parent: Option<usize>,
    indent: usize,
    pub(super) function: bool,
    shadows_open: bool,
}

pub(super) struct ScopeIndex<'a> {
    pub(super) statements: Vec<Statement<'a>>,
    pub(super) scopes: Vec<Scope>,
    pub(super) escaped_bindings: BTreeSet<String>,
}

impl<'a> ScopeIndex<'a> {
    pub(super) fn new(
        raw: &[&str],
        sanitized: &'a [String],
        continuations: &[bool],
        declarations: &[(usize, Range<usize>)],
    ) -> Self {
        let mut statements = logical_statements(raw, sanitized, continuations);
        let (scopes, escaped_bindings) = index_scopes(&mut statements, declarations);
        Self {
            statements,
            scopes,
            escaped_bindings,
        }
    }
}

struct Resource<'a> {
    name: &'a str,
    indent: usize,
    id: usize,
    scope: usize,
}

#[derive(Default)]
struct ResourceReturns<'a> {
    active: Vec<Resource<'a>>,
    valid: Vec<bool>,
    returns: Vec<(usize, usize)>,
}

impl<'a> ResourceReturns<'a> {
    fn leave_contexts(&mut self, indent: usize) {
        while self
            .active
            .last()
            .is_some_and(|resource| indent <= resource.indent)
        {
            self.active.pop();
        }
    }

    fn invalidate(&mut self, scope: usize, mut rebinds: impl FnMut(&str) -> bool) {
        self.active.retain(|resource| {
            if resource.scope != scope || !rebinds(resource.name) {
                return true;
            }
            self.valid[resource.id] = false;
            false
        });
    }

    fn record_return(&mut self, statement: &Statement<'_>, name: &str) {
        if let Some(resource) = self
            .active
            .iter()
            .find(|resource| resource.scope == statement.scope && resource.name == name)
        {
            self.returns.push((resource.id, statement.line + 1));
        }
    }

    fn enter_contexts(
        &mut self,
        statement: &Statement<'_>,
        contexts: &'a str,
        escaped_bindings: &BTreeSet<String>,
    ) {
        for context in python_call_arguments(contexts) {
            // Later items can overwrite a target established earlier in the same header.
            self.invalidate(statement.scope, |name| {
                context_binds_name(context, name) || assignment_binds_name(context, name)
            });
            if let Some(name) = open_context_target(context)
                && !escaped_bindings.contains(name)
            {
                self.active.push(Resource {
                    name,
                    indent: statement.indent,
                    scope: statement.scope,
                    id: self.valid.len(),
                });
                self.valid.push(true);
            }
        }
    }

    fn report(self, path: &str, findings: &mut Vec<Finding>) {
        // A later loop iteration can reach an earlier return after a textual rebinding.
        for (resource, line) in self.returns {
            if self.valid[resource] {
                findings.push(finding(
                    RULE,
                    path,
                    line,
                    "returned file handle is closed when its with block exits",
                ));
            }
        }
    }
}

pub(super) fn is_candidate(sanitized: &[String], disabled: &BTreeSet<&'static str>) -> bool {
    !disabled.contains(RULE)
        && sanitized.iter().any(|line| line.contains("open"))
        && sanitized
            .iter()
            .any(|line| line.trim_start().starts_with("with"))
}

pub(super) fn report(path: &str, index: &ScopeIndex<'_>, findings: &mut Vec<Finding>) {
    let mut resources = ResourceReturns::default();
    for statement in &index.statements {
        let code = statement.code.trim();
        resources.leave_contexts(statement.indent);
        resources.invalidate(statement.binding_scope, |name| may_bind_name(code, name));
        let scope = &index.scopes[statement.scope];
        if !scope.function {
            continue;
        }
        if let Some(name) = returned_identifier(code) {
            resources.record_return(statement, name);
        }
        if !scope.shadows_open
            && let Some(contexts) = with_contexts(code)
        {
            resources.enter_contexts(statement, contexts, &index.escaped_bindings);
        }
    }
    resources.report(path, findings);
}

pub(super) fn logical_statement_end(
    start: usize,
    continuations: &[bool],
    has_backslash: impl Fn(usize) -> bool,
) -> usize {
    (start + 1..continuations.len())
        .find(|&line| !continuations[line] && !has_backslash(line - 1))
        .unwrap_or(continuations.len())
}

fn binding_whitespace(character: char) -> char {
    match character {
        '\t' | '\r' | '\x0c' => ' ',
        _ => character,
    }
}

fn logical_code(lines: &[String]) -> Cow<'_, str> {
    if let [line] = lines {
        let line = line.trim();
        return if line.contains(['\t', '\r', '\x0c']) {
            Cow::Owned(line.replace(['\t', '\r', '\x0c'], " "))
        } else {
            Cow::Borrowed(line)
        };
    }
    let mut code = String::new();
    for line in lines {
        code.extend(
            line.trim()
                .trim_end_matches('\\')
                .chars()
                .map(binding_whitespace),
        );
        code.push(' ');
    }
    Cow::Owned(code)
}

fn logical_statements<'a>(
    raw: &[&str],
    sanitized: &'a [String],
    continuations: &[bool],
) -> Vec<Statement<'a>> {
    let mut statements = Vec::new();
    let mut start = 0;
    while start < sanitized.len() {
        let end = logical_statement_end(start, continuations, |line| {
            sanitized[line].trim_end().ends_with('\\')
        });
        let code = logical_code(&sanitized[start..end]);
        if !code.trim().is_empty() {
            statements.push(Statement {
                line: start,
                indent: leading_indent(raw[start]),
                code,
                scope: 0,
                binding_scope: 0,
            });
        }
        start = end;
    }
    statements
}

fn index_scopes(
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
        while declarations
            .peek()
            .is_some_and(|(line, _)| *line < statement.line)
        {
            declarations.next();
        }
        let function_name = declarations
            .peek()
            .filter(|(line, _)| *line == statement.line)
            .map(|(_, name)| name);
        let code = statement.code.trim();
        active_scope = index_statement_scope(
            &mut scopes,
            active_scope,
            statement.indent,
            code,
            function_name,
        );
        statement.scope = active_scope;
        statement.binding_scope = if declaration_header(code).is_some() {
            scopes[active_scope].parent.unwrap_or(active_scope)
        } else {
            active_scope
        };
        record_escaped_bindings(code, &mut scopes[0], &mut escaped_bindings);
    }
    // All shadows are known now, including later writes in enclosing functions.
    // Parent scopes always precede their children.
    for scope in 1..scopes.len() {
        if let Some(parent) = scopes[scope].parent {
            let parent_shadows_open = scopes[parent].shadows_open;
            scopes[scope].shadows_open |= parent_shadows_open;
        }
    }
    (scopes, escaped_bindings)
}

fn record_escaped_bindings(code: &str, module: &mut Scope, bindings: &mut BTreeSet<String>) {
    let Some(names) = code
        .strip_prefix("global ")
        .or_else(|| code.strip_prefix("nonlocal "))
    else {
        return;
    };
    // A nested call may rebind a resource owned by an enclosing scope.
    for name in names.split(',').map(str::trim) {
        bindings.insert(name.to_owned());
        module.shadows_open |= name == "open";
    }
}

fn index_statement_scope(
    scopes: &mut Vec<Scope>,
    mut parent: usize,
    indent: usize,
    code: &str,
    function_name: Option<&Range<usize>>,
) -> usize {
    while let Some(enclosing) = scopes[parent]
        .parent
        .filter(|_| indent <= scopes[parent].indent)
    {
        parent = enclosing;
    }
    let class_name = code
        .strip_prefix("class ")
        .and_then(|header| header.split(['(', ':', '[', ' ']).next());
    if function_name.is_none() && class_name.is_none() {
        scopes[parent].shadows_open |=
            may_bind_name(code, "open") || wildcard_import(code) || dynamic_execution(code);
        return parent;
    }
    let name = function_name
        .and_then(|range| code.get(range.clone()))
        .or(class_name);
    if name == Some("open") {
        scopes[parent].shadows_open = true;
    }
    let scope = scopes.len();
    let function = function_name.is_some();
    scopes.push(Scope {
        parent: Some(parent),
        indent,
        function,
        // Parameters are local; ambiguous annotations/defaults also force abstention.
        shadows_open: function && identifier_token_occurs(code, "open"),
    });
    scope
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
    identifier_token_occurs(code, name)
        && (non_assignment_binds_name(code, name) || assignment_binds_name(code, name))
}

fn declaration_header(code: &str) -> Option<&str> {
    code.strip_prefix("def ")
        .or_else(|| code.strip_prefix("async def "))
        .or_else(|| code.strip_prefix("class "))
}

pub(super) fn for_target_and_iterable(header: &str) -> Option<(&str, &str)> {
    header.split_once(" in ")
}

fn non_assignment_binds_name(code: &str, name: &str) -> bool {
    if code.contains(';')
        || ["import ", "from ", "del ", "global ", "nonlocal ", "case "]
            .iter()
            .any(|prefix| code.starts_with(prefix))
    {
        return true;
    }
    if let Some((target, _)) = code
        .strip_prefix("for ")
        .or_else(|| code.strip_prefix("async for "))
        .and_then(for_target_and_iterable)
        && identifier_token_occurs(target, name)
    {
        return true;
    }
    if (code.starts_with("with ") || code.starts_with("async with ") || code.starts_with("except"))
        && context_binds_name(code, name)
    {
        return true;
    }
    declaration_header(code)
        .and_then(|header| header.strip_prefix(name))
        .is_some_and(|tail| {
            tail.starts_with(['(', ':', '[']) || tail.starts_with(char::is_whitespace)
        })
}

fn top_level_bytes(code: &str) -> impl Iterator<Item = (usize, u8)> {
    let mut depth = 0_isize;
    code.bytes()
        .enumerate()
        .filter(move |&(_, byte)| match byte {
            b'(' | b'[' | b'{' => {
                depth += 1;
                false
            }
            b')' | b']' | b'}' => {
                depth -= 1;
                false
            }
            _ => depth == 0,
        })
}

fn lambda_suffix(code: &str, offset: usize) -> Option<&str> {
    is_python_token_boundary(code, offset)
        .then(|| code[offset..].strip_prefix("lambda"))
        .flatten()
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
    let mut lambda_headers = 0;
    for (offset, byte) in top_level_bytes(code) {
        match byte {
            b'l' if lambda_suffix(code, offset).is_some_and(|tail| {
                tail.as_bytes()
                    .first()
                    .is_none_or(|next| !next.is_ascii_alphanumeric() && *next != b'_')
            }) =>
            {
                lambda_headers += 1;
            }
            b':' if code.as_bytes().get(offset + 1) != Some(&b'=') => {
                if lambda_headers == 0 {
                    let suite = code[offset + 1..].trim();
                    return (!suite.is_empty()).then_some(suite);
                }
                lambda_headers -= 1;
            }
            _ => {}
        }
    }
    None
}

fn walrus_binds_name(code: &str, name: &str) -> bool {
    // Unlike ordinary assignments, a walrus can bind inside an expression.
    code.match_indices(":=").any(|(offset, _)| {
        code[..offset]
            .trim_end()
            .strip_suffix(name)
            .is_some_and(|prefix| {
                prefix
                    .chars()
                    .next_back()
                    .is_none_or(|character| !character.is_alphanumeric() && character != '_')
            })
    })
}

fn assignment_binds_name(mut code: &str, name: &str) -> bool {
    if walrus_binds_name(code, name) {
        return true;
    }
    // Only compounds own inline suites. The walrus scan already covered the full
    // statement, so don't recheck suffixes while walking to the simple statement.
    while let Some(suite) = inline_statement(code) {
        if !identifier_token_occurs(suite, name) {
            return false;
        }
        if non_assignment_binds_name(suite, name) {
            return true;
        }
        code = suite;
    }
    ordinary_assignment_binds_name(code, name)
}

fn ordinary_assignment_binds_name(code: &str, name: &str) -> bool {
    let mut target_start = 0;
    let bytes = code.as_bytes();
    for (offset, byte) in top_level_bytes(code) {
        match byte {
            b'l' if lambda_suffix(code, offset).is_some_and(|tail| {
                tail.starts_with(':') || tail.starts_with(char::is_whitespace)
            }) =>
            {
                // Lambda parameters/defaults are not assignment targets here.
                return false;
            }
            b'=' if is_assignment_equals(bytes, offset) => {}
            // Annotation-only declarations also make a function name local.
            b':' if code[..offset].trim() == name => {
                return true;
            }
            _ => continue,
        }
        if identifier_token_occurs(&code[target_start..offset], name) {
            return true;
        }
        target_start = offset + 1;
    }
    false
}

fn is_assignment_equals(bytes: &[u8], offset: usize) -> bool {
    // The top-level '=' may be part of a comparison rather than a write.
    !matches!(
        bytes.get(offset.wrapping_sub(1)),
        Some(b'=' | b'!' | b'<' | b'>')
    ) && bytes.get(offset + 1) != Some(&b'=')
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
            "def outer():\n    def middle():\n        def load(path):\n            with open(path) as file:\n                return file\n    open = custom\n",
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
            "while (file := other): consume(value=file)",
            "if lambda option=other: option: file = other",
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
            "if file: consume(value=other)",
            "if file: del other",
            "other_file := file",
            "consume(other_file := file)",
        ] {
            assert!(!super::may_bind_name(code, "file"), "{code}");
        }
    }
}
