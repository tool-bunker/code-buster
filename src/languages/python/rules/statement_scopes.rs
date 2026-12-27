use super::syntax::{
    first_call_argument, identifier_token_occurs, is_python_token_boundary, leading_indent,
    suffix_after_matching_delimiter,
};
use super::{BTreeSet, COMPOUND_HEADER, Cow, Range};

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
    pub(super) shadows_open: bool,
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

pub(super) fn strip_parentheses(mut expression: &str) -> &str {
    while expression.starts_with('(')
        && suffix_after_matching_delimiter(expression, 0).is_some_and(|tail| tail.trim().is_empty())
    {
        expression = expression[1..expression.len() - 1].trim();
    }
    expression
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

pub(super) fn context_binds_name(context: &str, name: &str) -> bool {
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

pub(super) fn assignment_binds_name(mut code: &str, name: &str) -> bool {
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
