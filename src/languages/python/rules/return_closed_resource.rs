use super::statement_scopes::{
    ScopeIndex, Statement, assignment_binds_name, context_binds_name, is_identifier, may_bind_name,
    returned_identifier, strip_parentheses,
};
use super::syntax::{python_call_arguments, suffix_after_matching_delimiter};
use super::{BTreeSet, Finding, finding};

const RULE: &str = "py-return-closed-resource";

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

fn with_contexts(code: &str) -> Option<&str> {
    let contexts = code.strip_prefix("with ")?.strip_suffix(':')?.trim();
    Some(strip_parentheses(contexts))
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

#[cfg(test)]
mod tests;
