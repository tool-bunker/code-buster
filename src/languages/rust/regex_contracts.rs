mod accesses;
mod captures;
mod contract;
mod declarations;
mod literals;
mod navigation;
mod parameters;
mod parser;

#[cfg(test)]
mod tests;

use contract::CaptureContract;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// Capture accesses that are statically known to succeed.
///
/// All source-wide work is done by [`RegexContracts::new`]. Queries are exact
/// offset lookups so the unwrap/expect reporting path does not rescan the file.
pub(super) struct RegexContracts {
    source_len: usize,
    invariant_call_offsets: BTreeSet<usize>,
}

impl RegexContracts {
    pub(super) fn new(source: &str, masked: &str) -> Self {
        if source.len() != masked.len()
            || !masked.contains("captures")
            || !(masked.contains("unwrap") || masked.contains("expect"))
        {
            return Self {
                source_len: source.len(),
                invariant_call_offsets: BTreeSet::new(),
            };
        }

        let parsed = ParsedSource::new(source, masked);
        let mut analyzer = Analyzer {
            parsed: &parsed,
            bindings: HashMap::new(),
        };
        analyzer.collect_function_parameters();
        analyzer.collect_closure_parameters();
        analyzer.collect_value_declarations();
        analyzer.collect_capture_bindings();
        let invariant_call_offsets = analyzer.collect_invariant_accesses();

        Self {
            source_len: source.len(),
            invariant_call_offsets,
        }
    }

    pub(super) fn capture_access_is_invariant(
        &self,
        source: &str,
        masked: &str,
        call_offset: usize,
    ) -> bool {
        if source.len() != self.source_len || masked.len() != self.source_len {
            return false;
        }
        let Some(tail) = masked.get(call_offset..) else {
            return false;
        };
        (tail.starts_with(".unwrap") || tail.starts_with(".expect"))
            && self.invariant_call_offsets.contains(&call_offset)
    }
}

#[derive(Clone)]
enum BindingValue {
    Regex(Arc<CaptureContract>),
    DynamicRegex,
    RegexSlice,
    Captures(Arc<CaptureContract>),
    Unknown,
}

struct Binding {
    start: usize,
    end: usize,
    scope_depth: usize,
    value: BindingValue,
}

struct Analyzer<'a> {
    parsed: &'a ParsedSource<'a>,
    bindings: HashMap<String, Vec<Binding>>,
}

impl Analyzer<'_> {
    fn add_binding(&mut self, name: &str, start: usize, scope_id: usize, value: BindingValue) {
        let scope = &self.parsed.scopes[scope_id];
        self.add_binding_range(name, start, scope.close, scope.depth, value);
    }

    fn add_binding_range(
        &mut self,
        name: &str,
        start: usize,
        end: usize,
        scope_depth: usize,
        value: BindingValue,
    ) {
        if name == "_" || start >= end {
            return;
        }
        self.bindings
            .entry(name.to_owned())
            .or_default()
            .push(Binding {
                start,
                end,
                scope_depth,
                value,
            });
    }

    fn resolve(&self, name: &str, offset: usize) -> Option<&BindingValue> {
        self.resolve_binding(name, offset)
            .map(|binding| &binding.value)
    }

    fn resolve_binding(&self, name: &str, offset: usize) -> Option<&Binding> {
        // max_by_key takes the last binding on ties, preserving declaration order.
        self.bindings
            .get(name)?
            .iter()
            .filter(|binding| binding.start <= offset && offset < binding.end)
            .max_by_key(|binding| (binding.scope_depth, binding.start))
    }
}

enum CaptureAccess {
    Number(u32),
    Name(String),
}

#[derive(Clone)]
enum TokenKind<'a> {
    Identifier(&'a str),
    Symbol(u8),
}

#[derive(Clone)]
struct Token<'a> {
    kind: TokenKind<'a>,
    start: usize,
    end: usize,
}

impl Token<'_> {
    fn identifier(&self) -> Option<&str> {
        match &self.kind {
            TokenKind::Identifier(identifier) => Some(identifier),
            TokenKind::Symbol(_) => None,
        }
    }

    fn symbol(&self) -> Option<u8> {
        match self.kind {
            TokenKind::Identifier(_) => None,
            TokenKind::Symbol(symbol) => Some(symbol),
        }
    }

    fn is_ident(&self, expected: &str) -> bool {
        self.identifier() == Some(expected)
    }

    fn is_symbol(&self, expected: u8) -> bool {
        self.symbol() == Some(expected)
    }
}

struct Scope {
    parent: usize,
    open: usize,
    close: usize,
    depth: usize,
}

struct ParsedSource<'a> {
    source: &'a str,
    tokens: Vec<Token<'a>>,
    pairs: Vec<Option<usize>>,
    scopes: Vec<Scope>,
    brace_scope: Vec<Option<usize>>,
    receiver_calls: Vec<[usize; RECEIVER_METHODS.len()]>,
}

const RECEIVER_METHODS: [&str; 3] = ["captures", "captures_iter", "iter"];
