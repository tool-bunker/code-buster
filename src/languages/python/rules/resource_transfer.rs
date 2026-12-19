use super::return_closed_resource::{ScopeIndex, Statement, may_bind_name};
use super::syntax::identifier_token_occurs;
use regex::Regex;
use std::sync::LazyLock;

static STORE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^self\.\w+\s*=\s*self\.(\w+)\(\s*(\w+)\s*(?:,\s*\w+\s*=\s*\w+\s*)*\)$").unwrap()
});
static METHOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^def\s+(\w+)\(\s*self\s*,\s*(\w+)\s*(?:,|\))").unwrap());

// A call alone does not establish a transfer. Follow the first argument
// through one concrete method in the same class and into an instance field.
pub(super) fn stored_by_helper<'a>(
    lines: &[String],
    scopes: impl Fn() -> &'a ScopeIndex<'a>,
    line: usize,
    variable: &str,
) -> bool {
    if !lines.iter().any(|line| STORE.is_match(line.trim())) {
        return false;
    }
    let index = scopes();
    let start = index.statements.partition_point(|s| s.line < line);
    let Some(origin) = index.statements.get(start).filter(|s| s.line == line) else {
        return false;
    };
    let Some(class) = index.scopes[origin.scope].parent.filter(|&parent| {
        parent != 0 && !index.scopes[parent].function && index.scopes[origin.scope].function
    }) else {
        return false;
    };
    stored_in_method(&index.statements, start, class, variable)
}

fn stored_in_method(
    statements: &[Statement<'_>],
    start: usize,
    class: usize,
    variable: &str,
) -> bool {
    let origin = &statements[start];
    let body = &statements[start + 1..];
    let mut alternate = None;
    for stmt in body {
        if stmt.scope != origin.scope {
            break;
        }
        // The other arm of an if/else may construct its own resource.
        if stmt.code == "else:" && stmt.indent < origin.indent {
            alternate = Some(stmt.indent);
            continue;
        }
        if alternate.is_some_and(|indent| stmt.indent > indent) {
            continue;
        }
        alternate = None;
        if let Some(store) = STORE.captures(&stmt.code)
            && &store[2] == variable
            && returns_argument(statements, class, &store[1])
        {
            return true;
        }
        if may_bind_name(&stmt.code, variable) {
            break;
        }
    }
    false
}

fn returns_argument(statements: &[Statement<'_>], class: usize, method: &str) -> bool {
    let mut bindings = statements
        .iter()
        .enumerate()
        .filter(|(_, s)| s.binding_scope == class && may_bind_name(&s.code, method));
    let Some((pos, header)) = bindings.next() else {
        return false;
    };
    if bindings.next().is_some() || pos == 0 || statements[pos - 1].code.starts_with('@') {
        return false;
    }
    let Some(params) = METHOD.captures(&header.code) else {
        return false;
    };
    let name = &params[2];
    let body = &statements[pos + 1..];
    let end = body.iter().take_while(|s| s.indent > header.indent).count();
    let Some((last, before)) = body[..end].split_last() else {
        return false;
    };
    last.indent == body[0].indent
        && last.code == format!("return {name}")
        && before.iter().all(|s| {
            s.scope == header.scope
                && !may_bind_name(&s.code, name)
                && !identifier_token_occurs(&s.code, "return")
                && !identifier_token_occurs(&s.code, "yield")
        })
}
