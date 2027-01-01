use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use super::super::super::syntax::{Grouping, matching_delimiter};
use super::super::super::{AS_ALIAS, JAVASCRIPT_IDENTIFIER, JAVASCRIPT_IDENTIFIERS};
use super::super::{SANITIZE_CALL, sanitizer_bindings, values};
use crate::dependency_graph::{
    javascript_binding_imports, javascript_re_export_offsets, javascript_star_exports,
};

#[derive(Clone)]
pub(super) enum Link {
    Purified,
    Local(String),
    Import(String, String),
    Unknown,
}

#[derive(Default)]
pub(super) struct Module {
    pub(super) receivers: BTreeSet<String>,
    pub(super) memo: BTreeSet<String>,
    pub(super) locals: BTreeMap<String, Link>,
    exports: BTreeMap<String, Link>,
    star: Option<String>,
}

impl Module {
    pub(super) fn parse(source: &str, code: &str, before: usize) -> Self {
        let mut result = Self::default();
        if STAR_ONLY.is_match(source) {
            result.star = javascript_star_exports(source, code)
                .next()
                .map(str::to_owned);
            return result;
        }
        let prefix = &source[..before];
        let masked = &code[..before];
        let lists = result.exports(prefix, masked);
        let mut declarations = BTreeMap::new();
        result.imports(prefix, masked, &mut declarations);
        result.receivers = sanitizer_bindings(source, code, before)
            .into_keys()
            .map(str::to_owned)
            .collect();
        result.wrappers(source, code, masked, &mut declarations);
        result.check_uses(code, &declarations, &lists);
        result
    }

    pub(super) fn link(&self, name: &str, exported: bool) -> Link {
        if exported
            && name != "default"
            && let Some(spec) = &self.star
        {
            return Link::Import(spec.clone(), name.to_owned());
        }
        let bindings = if exported {
            &self.exports
        } else {
            &self.locals
        };
        bindings.get(name).cloned().unwrap_or(Link::Unknown)
    }

    fn exports(&mut self, source: &str, code: &str) -> Vec<Range<usize>> {
        let offsets = javascript_re_export_offsets(source, code);
        let mut lists = Vec::new();
        for c in EXPORT.captures_iter(source) {
            let Some(keyword) = c.get(1) else { continue };
            if &code[keyword.range()] != "export" {
                continue;
            }
            let Some(names) = c.get(2) else { continue };
            let module = c.get(3);
            if module.is_some() != offsets.binary_search(&keyword.start()).is_ok() {
                continue;
            }
            if module.is_none() {
                lists.push(names.range());
            }
            for (name, alias) in bindings(names.as_str()) {
                let link = match module {
                    Some(spec) => Link::Import(spec.as_str().to_owned(), name.to_owned()),
                    None => Link::Local(name.to_owned()),
                };
                insert(&mut self.exports, alias, link);
            }
        }
        for export in top_level(&DEFAULT_BINDING, code) {
            let Some(name) = export.get(1) else { continue };
            if values::ends_statement(&source[name.end()..]) {
                insert(
                    &mut self.exports,
                    "default",
                    Link::Local(name.as_str().to_owned()),
                );
                lists.push(name.range());
            }
        }
        lists
    }

    fn imports(
        &mut self,
        prefix: &str,
        code: &str,
        declarations: &mut BTreeMap<String, Range<usize>>,
    ) {
        for span in javascript_binding_imports(prefix, code) {
            let Some(import) = IMPORT.captures(&prefix[span.clone()]) else {
                continue;
            };
            let module = &import[4];
            let default = import.get(1).map(|local| ("default", local.as_str()));
            let named = import
                .get(2)
                .or_else(|| import.get(3))
                .map_or("", |list| list.as_str());
            for (name, local) in default.into_iter().chain(bindings(named)) {
                if module == "react" && name == "useMemo" {
                    self.memo.insert(local.to_owned());
                } else if module.starts_with('.') {
                    insert(
                        &mut self.locals,
                        local,
                        Link::Import(module.to_owned(), name.to_owned()),
                    );
                } else {
                    continue;
                }
                declarations.insert(local.to_owned(), span.clone());
            }
        }
    }

    fn wrappers(
        &mut self,
        source: &str,
        code: &str,
        prefix: &str,
        declarations: &mut BTreeMap<String, Range<usize>>,
    ) {
        for (capture, arrow) in top_level(&WRAPPER, prefix)
            .map(|c| (c, false))
            .chain(top_level(&ARROW, prefix).map(|c| (c, true)))
        {
            let Some(header) = capture.get(0) else {
                continue;
            };
            let link = self.direct_return(source, code, header.end(), arrow);
            let default = capture.name("default").is_some();
            let Some(name) = capture.name("local") else {
                if default {
                    insert(&mut self.exports, "default", link.unwrap_or(Link::Unknown));
                }
                continue;
            };
            if default || capture.name("export").is_some() {
                let exported = if default { "default" } else { name.as_str() };
                insert(
                    &mut self.exports,
                    exported,
                    Link::Local(name.as_str().to_owned()),
                );
            }
            if let Some(link) = link {
                insert(&mut self.locals, name.as_str(), link);
                declarations.insert(name.as_str().to_owned(), name.range());
            }
        }
    }

    // Only the declaration, named export lists and direct calls preserve
    // identity. Check every candidate in one scan, including nested scopes.
    fn check_uses(
        &mut self,
        code: &str,
        declarations: &BTreeMap<String, Range<usize>>,
        lists: &[Range<usize>],
    ) {
        if declarations.is_empty() {
            return;
        }
        for token in JAVASCRIPT_IDENTIFIERS.find_iter(code) {
            let name = token.as_str();
            let Some(declaration) = declarations.get(name) else {
                continue;
            };
            if declaration.contains(&token.start())
                || lists.iter().any(|r| r.contains(&token.start()))
            {
                continue;
            }
            if !direct_call(code, token.range()) {
                self.locals.remove(name);
                self.memo.remove(name);
            }
        }
    }

    fn direct_return(&self, source: &str, code: &str, start: usize, arrow: bool) -> Option<Link> {
        let expr = &source[start..];
        let (call, link) = if let Some(call) = SANITIZE_CALL.captures(expr) {
            if !self.receivers.contains(&call[1]) {
                return None;
            }
            (call, Link::Purified)
        } else {
            let call = values::CALL.captures(expr)?;
            let target = Link::Local(call[1].to_owned());
            (call, target)
        };
        let close = matching_delimiter(code, start + call.get(0)?.end() - 1, b'(', b')')?;
        let tail = &source[close + 1..];
        if arrow {
            return values::ends_statement(tail).then_some(link);
        }
        let end = tail.trim_start();
        end.strip_prefix(';')
            .unwrap_or(end)
            .trim_start()
            .starts_with('}')
            .then_some(link)
    }
}

fn top_level<'a>(pattern: &'a Regex, code: &'a str) -> impl Iterator<Item = regex::Captures<'a>> {
    let mut nesting = Grouping::default();
    let mut cursor = 0;
    pattern.captures_iter(code).filter(move |c| {
        let Some(header) = c.get(0) else { return false };
        for ch in code[cursor..header.start()].chars() {
            nesting.track_grouping(ch);
        }
        cursor = header.start();
        nesting.at_top_level() && !code[..cursor].trim_end().ends_with(['=', ':', ','])
    })
}

fn direct_call(code: &str, token: Range<usize>) -> bool {
    code[token.end..].trim_start().starts_with('(')
        && !code[..token.start]
            .trim_end()
            .trim_end_matches('*')
            .trim_end()
            .ends_with("function")
}

fn insert(table: &mut BTreeMap<String, Link>, name: &str, link: Link) {
    table
        .entry(name.to_owned())
        .and_modify(|previous| *previous = Link::Unknown)
        .or_insert(link);
}

fn bindings(list: &str) -> impl Iterator<Item = (&str, &str)> {
    list.split(',').filter_map(|entry| {
        let mut parts = AS_ALIAS.split(entry.trim());
        let name = parts.next()?;
        let alias = parts.next().unwrap_or(name);
        (parts.next().is_none()
            && JAVASCRIPT_IDENTIFIER.is_match(name)
            && JAVASCRIPT_IDENTIFIER.is_match(alias))
        .then_some((name, alias))
    })
}

// A sole wildcard has no competing exports or local overrides.
static STAR_ONLY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^\s*export\s*\*\s*from\s*['"][^'"]+['"]\s*;?\s*$"#).unwrap());
static EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)(?:^|;)\s*(export)\s*\{([^{}]+)\}(?:\s*from\s*['"]([^'"]+)['"])?"#).unwrap()
});
static DEFAULT_BINDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*export\s+default\s+([\w$]+)").unwrap());
static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^import(?:\s+([\w$]+)(?:\s*,\s*\{([^{}]*)\})?|\s*\{([^{}]+)\})\s*from\s*['"]([^'"]+)['"]$"#).unwrap()
});

static WRAPPER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?<export>export)\s+(?:(?<default>default)\s+)?)?function(?:\s+(?<local>[\w$]+))?\s*\(\s*[\w$]+\s*(?::\s*string\s*)?\)\s*(?::\s*string\s*)?\{\s*return[ \t]+"
    ).unwrap()
});

static ARROW: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?m)^[ \t]*(?:(?<export>export\s+)?const\s+(?<local>[\w$]+)\s*=\s*|export\s+(?<default>default)\s+)(?:\(\s*[\w$]+\s*(?::\s*string\s*)?\)|[\w$]+)\s*=>\s*"
    ).unwrap()
});
