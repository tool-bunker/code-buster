mod module;

use std::collections::{BTreeMap, BTreeSet};

use super::super::{is_javascript, without_comments, without_string_literal_text};
use crate::dependency_graph::local_script_target;
use module::{Link, Module};

#[derive(Default)]
pub(in crate::languages::typescript::rules) struct Helpers<'a> {
    scripts: BTreeMap<String, &'a str>,
    modules: BTreeMap<String, Module>,
    resolved: BTreeMap<Symbol, bool>,
}

#[derive(Default)]
pub(super) struct Bindings {
    pub(super) receivers: BTreeSet<String>,
    pub(super) helpers: BTreeSet<String>,
    pub(super) memo: BTreeSet<String>,
}

// An export can have the same spelling as an unrelated local binding.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Symbol {
    path: String,
    name: String,
    exported: bool,
}

impl<'a> Helpers<'a> {
    pub(in crate::languages::typescript::rules) fn index(
        sources: &'a BTreeMap<String, String>,
    ) -> Self {
        if !sources
            .iter()
            .any(|(p, s)| is_javascript(p) && s.contains("dompurify") && s.contains("sanitize"))
        {
            return Self::default();
        }
        // Include non-sanitizing scripts so exact files still take precedence
        // over directory indexes. Only parse modules reached from JSX.
        let scripts = sources
            .iter()
            .filter(|(p, _)| is_javascript(p))
            .map(|(p, s)| (p.clone(), s.as_str()))
            .collect();
        Self {
            scripts,
            ..Self::default()
        }
    }

    pub(super) fn bindings(
        &mut self,
        path: &str,
        source: &str,
        code: &str,
        before_jsx: usize,
    ) -> Bindings {
        if self.scripts.is_empty() {
            return Bindings::default();
        }
        let module = self
            .modules
            .entry(path.to_owned())
            .or_insert_with(|| Module::parse(source, code, before_jsx));
        let mut result = Bindings {
            receivers: module.receivers.clone(),
            memo: module.memo.clone(),
            ..Bindings::default()
        };
        let names = module.locals.keys().cloned().collect::<Vec<_>>();
        for name in names {
            if self.sanitizes(Symbol {
                path: path.to_owned(),
                name: name.clone(),
                exported: false,
            }) {
                result.helpers.insert(name);
            }
        }
        result
    }

    // Each admitted wrapper or export has exactly one successor. Walk it
    // iteratively so a cycle or deep barrel chain cannot exhaust the stack.
    fn sanitizes(&mut self, mut symbol: Symbol) -> bool {
        let mut seen = BTreeSet::new();
        let safe = loop {
            if let Some(known) = self.resolved.get(&symbol) {
                break *known;
            }
            if seen.contains(&symbol) {
                break false;
            }
            let link = self
                .module(&symbol.path)
                .link(&symbol.name, symbol.exported);
            let next = match link {
                Link::Purified => break true,
                Link::Unknown => break false,
                Link::Local(name) => Symbol {
                    path: symbol.path.clone(),
                    name,
                    exported: false,
                },
                Link::Import(spec, name) => {
                    let Some(path) = local_script_target(&self.scripts, &symbol.path, &spec) else {
                        break false;
                    };
                    Symbol {
                        path,
                        name,
                        exported: true,
                    }
                }
            };
            seen.insert(symbol);
            symbol = next;
        };
        self.resolved.insert(symbol, safe);
        self.resolved.extend(seen.into_iter().map(|s| (s, safe)));
        safe
    }

    fn module(&mut self, path: &str) -> &Module {
        self.modules.entry(path.to_owned()).or_insert_with(|| {
            let source = without_comments(self.scripts[path]);
            let code = without_string_literal_text(&source);
            let before = super::before_jsx(&code);
            Module::parse(&source, &code, before)
        })
    }
}
