use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::trivial_wrappers::matching_delimiter;

use super::super::{mask_escaped_markup, mask_html_comments, mask_html_raw_text};
use super::imports::{ComponentResolver, all_default_imports, default_imports};
use super::wrappers::{ProjectLabels, identifier, interpolation, update_blocks};
use super::{
    MarkupTag, MarkupTagScanner, SCRIPT_BINDING, SCRIPT_CLOSE, SvelteAttribute, TemplateScopes,
    attributes, contains_identifier, expression_end, label_has_text, label_is_hidden,
    mask_javascript_strings_and_comments, native_void, overrides,
};

#[derive(PartialEq, Eq)]
struct Target {
    prefix: String,
    binding: Option<String>,
    suffix: String,
}

impl Target {
    fn from_attribute(attribute: &SvelteAttribute<'_>) -> Option<Self> {
        let value = attribute.value;
        let (prefix, binding, suffix) = if attribute.dynamic {
            if identifier(value) {
                ("", Some(value), "")
            } else if let Some((prefix, binding, suffix)) = interpolation(value) {
                (prefix, Some(binding), suffix)
            } else {
                return Self::literal(string_literal(value)?);
            }
        } else if let Some((prefix, rest)) = value.split_once('{') {
            let (binding, suffix) = rest.split_once('}')?;
            if !identifier(binding) || prefix.contains('}') || suffix.contains(['{', '}']) {
                return None;
            }
            (prefix, Some(binding), suffix)
        } else {
            return Self::literal(value);
        };
        if prefix.contains(['\\', '&']) || suffix.contains(['\\', '&']) {
            return None;
        }
        Some(Self {
            prefix: prefix.to_owned(),
            binding: binding.map(str::to_owned),
            suffix: suffix.to_owned(),
        })
    }

    fn literal(value: &str) -> Option<Self> {
        (!value.is_empty() && !value.contains(['\\', '{', '}', '&'])).then(|| Self {
            prefix: value.to_owned(),
            binding: None,
            suffix: String::new(),
        })
    }

    fn expression(&self) -> String {
        match &self.binding {
            Some(binding) if self.prefix.is_empty() && self.suffix.is_empty() => binding.clone(),
            Some(binding) => format!("`{}${{{binding}}}{}`", self.prefix, self.suffix),
            None => self.prefix.clone(),
        }
    }

    fn shadowed(&self, scopes: &TemplateScopes<'_>, offset: usize) -> bool {
        self.binding
            .as_ref()
            .is_some_and(|binding| scopes.shadows(binding, offset))
    }
}

struct Contract {
    prop: String,
    default: Option<String>,
    prefix: String,
    suffix: String,
}

impl Contract {
    fn at_call(&self, tag: &MarkupTag<'_>) -> Option<Target> {
        if overrides(tag.raw, &["render", "slot", "bind:this"])
            || attributes(tag.raw)
                .filter(|attr| attr.name == self.prop)
                .count()
                > 1
            || attributes(tag.raw)
                .any(|attribute| attribute.name.strip_prefix("bind:") == Some(self.prop.as_str()))
        {
            return None;
        }
        let mut target = match attributes(tag.raw).find(|attr| attr.name == self.prop) {
            Some(attribute) => Target::from_attribute(&attribute)?,
            None => Target::literal(self.default.as_deref()?)?,
        };
        target.prefix.insert_str(0, &self.prefix);
        if target.binding.is_some() {
            target.suffix.push_str(&self.suffix);
        } else {
            target.prefix.push_str(&self.suffix);
        }
        Some(target)
    }
}

#[derive(Default)]
struct Consumers<'a> {
    direct: BTreeMap<String, Vec<(&'a str, &'a str, bool)>>,
    opaque: BTreeSet<String>,
    bindings: BTreeMap<&'a str, BTreeMap<&'a str, String>>,
}

struct Condition<'a> {
    prop: &'a str,
    default: Option<&'a str>,
    value: &'a str,
    equal: bool,
}

impl<'a> Condition<'a> {
    fn from_expression(
        source: &'a str,
        markup: &str,
        mut expression: &'a str,
        required: bool,
    ) -> Option<Self> {
        expression = expression.trim();
        while let Some(inner) = expression
            .strip_prefix('(')
            .and_then(|inner| inner.strip_suffix(')'))
        {
            expression = inner.trim();
        }
        let capture = STRING_CONDITION.captures(expression)?;
        let prop = capture.get(1)?.as_str();
        Some(Self {
            prop,
            default: public_default(source, markup, prop)?,
            value: string_literal(capture.get(3)?.as_str())?,
            equal: (capture.get(2)?.as_str() == "===") == required,
        })
    }

    fn excludes(&self, call: &MarkupTag<'_>) -> bool {
        if overrides(call.raw, &["render", "slot", "bind:this"])
            || attributes(call.raw)
                .filter(|attribute| attribute.name == self.prop)
                .count()
                > 1
            || attributes(call.raw)
                .any(|attribute| attribute.name.strip_prefix("bind:") == Some(self.prop))
        {
            return false;
        }
        let value = match attributes(call.raw).find(|attribute| attribute.name == self.prop) {
            Some(attribute) if attribute.dynamic => string_literal(attribute.value),
            Some(attribute) => (!attribute.value.is_empty()
                && !attribute.value.contains(['{', '}', '&', '\\']))
            .then_some(attribute.value),
            None => self.default,
        };
        value.is_some_and(|value| (value == self.value) != self.equal)
    }
}

// Facts belong to one immutable markup snapshot; naming remains call-specific.
struct ComponentFacts<'a> {
    scopes: TemplateScopes<'a>,
    labels: OnceCell<Vec<(usize, Target)>>,
}

impl<'a> ComponentFacts<'a> {
    fn new(markup: &'a str) -> Self {
        Self {
            scopes: TemplateScopes::new(markup),
            labels: OnceCell::new(),
        }
    }
}

struct NamingProof<'a> {
    sources: &'a BTreeMap<String, String>,
    markups: &'a BTreeMap<&'a str, String>,
    consumers: &'a Consumers<'a>,
    labels: &'a ProjectLabels<'a>,
    contracts: &'a BTreeMap<&'a str, Contract>,
    components: BTreeMap<&'a str, ComponentFacts<'a>>,
    visiting: Vec<&'a str>,
}

enum CallEvidence {
    Inactive,
    Named,
    Forwarded,
}

pub(super) fn labelled_inputs<'a>(
    sources: &'a BTreeMap<String, String>,
    resolver: &ComponentResolver,
    labels: &ProjectLabels<'_>,
) -> BTreeMap<&'a str, BTreeSet<usize>> {
    let markups = sources
        .iter()
        .filter(|(path, _)| path.ends_with(".svelte"))
        .map(|(path, source)| (path.as_str(), markup(source)))
        .collect::<BTreeMap<_, _>>();
    let mut contracts = BTreeMap::new();
    let mut native = BTreeMap::new();
    let mut components = BTreeMap::new();
    for (&path, markup) in &markups {
        let mut inputs =
            MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "input");
        let Some(input) = inputs.next() else { continue };
        if inputs.next().is_some()
            || overrides(input.raw, &[])
            || attributes(input.raw)
                .filter(|attribute| attribute.name == "id")
                .count()
                != 1
        {
            continue;
        }
        let Some(target) = attributes(input.raw)
            .find(|attribute| attribute.name == "id")
            .and_then(|attribute| Target::from_attribute(&attribute))
        else {
            continue;
        };
        let scopes = &components
            .entry(path)
            .or_insert_with(|| ComponentFacts::new(markup))
            .scopes;
        if target.shadowed(scopes, input.start)
            || !scopes.rendered_together(input.start, input.start)
        {
            continue;
        }
        if let Some(contract) = contract(&sources[path], markup, &target) {
            contracts.insert(path, contract);
            native.insert(path, input.start);
        }
    }
    if native.is_empty() {
        return BTreeMap::new();
    }
    let consumers = index_consumers(sources, &markups, resolver);
    extend_forwarding_contracts(
        sources,
        &markups,
        &consumers,
        &mut contracts,
        &mut components,
    );
    let mut proof = NamingProof {
        sources,
        markups: &markups,
        consumers: &consumers,
        labels,
        contracts: &contracts,
        components,
        visiting: Vec::new(),
    };
    let mut result = BTreeMap::new();
    for (path, offset) in native {
        proof.visiting.clear();
        if proof.all_consumers_named((path, offset)) {
            result
                .entry(path)
                .or_insert_with(BTreeSet::new)
                .insert(offset);
        }
    }
    result
}

fn index_consumers<'a>(
    sources: &'a BTreeMap<String, String>,
    markups: &BTreeMap<&str, String>,
    resolver: &ComponentResolver,
) -> Consumers<'a> {
    let mut consumers = Consumers::default();
    for (path, source) in sources {
        let Some(markup) = markups.get(path.as_str()) else {
            if matches!(
                path.rsplit('.').next(),
                Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts")
            ) {
                consumers.opaque.extend(
                    crate::dependency_graph::javascript_specifiers(source)
                        .into_iter()
                        .filter_map(|specifier| resolver.resolve(path, &specifier)),
                );
            }
            continue;
        };
        let mut references = Vec::new();
        for script in
            MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "script")
        {
            if let Some(close) = SCRIPT_CLOSE.find(&source[script.end..]) {
                references.extend(crate::dependency_graph::javascript_specifiers(
                    &source[script.end..script.end + close.start()],
                ));
            }
        }
        let stable = default_imports(source);
        let mut local = BTreeMap::new();
        for (name, specifier) in all_default_imports(source) {
            if let Some(target) = resolver.resolve(path, specifier) {
                if let Some(index) = references
                    .iter()
                    .position(|reference| reference == specifier)
                {
                    references.swap_remove(index);
                }
                let stable = stable.contains(&(name, specifier));
                if stable {
                    local.insert(name, target.clone());
                }
                consumers
                    .direct
                    .entry(target)
                    .or_default()
                    .push((path.as_str(), name, stable));
            }
        }
        consumers.opaque.extend(
            references
                .into_iter()
                .filter_map(|specifier| resolver.resolve(path, &specifier)),
        );
        consumers.bindings.insert(path.as_str(), local);
    }
    consumers
}

fn extend_forwarding_contracts<'a, 'markup>(
    sources: &BTreeMap<String, String>,
    markups: &'markup BTreeMap<&'a str, String>,
    consumers: &Consumers<'_>,
    contracts: &mut BTreeMap<&'a str, Contract>,
    components: &mut BTreeMap<&'a str, ComponentFacts<'markup>>,
) {
    // A single, non-repeated control can carry ownership through conditional rendering.
    loop {
        let mut added = Vec::new();
        for (&path, markup) in markups {
            if contracts.contains_key(path) {
                continue;
            }
            if update_blocks(markup, &mut Vec::new()).is_none()
                || MarkupTagScanner::svelte(markup).any(|tag| {
                    !tag.closing
                        && matches!(tag.name, "input" | "slot" | "template" | "svelte:component")
                })
            {
                continue;
            }
            let mut controls = MarkupTagScanner::svelte(markup).filter(|tag| {
                !tag.closing && tag.name.bytes().any(|byte| byte.is_ascii_uppercase())
            });
            let Some(control) = controls.next() else {
                continue;
            };
            if controls.next().is_some() {
                continue;
            }
            let Some(child) = consumers.bindings[path]
                .get(control.name)
                .and_then(|target| contracts.get(target.as_str()))
            else {
                continue;
            };
            let Some(target) = child.at_call(&control) else {
                continue;
            };
            let scopes = &components
                .entry(path)
                .or_insert_with(|| ComponentFacts::new(markup))
                .scopes;
            if scopes.shadows(control.name, control.start)
                || !scopes.rendered_together(control.start, control.start)
                || target.shadowed(scopes, control.start)
            {
                continue;
            }
            if let Some(contract) = contract(&sources[path], markup, &target) {
                added.push((path, contract));
            }
        }
        if added.is_empty() {
            break;
        }
        contracts.extend(added);
    }
}

impl<'a> NamingProof<'a> {
    fn all_consumers_named(&mut self, origin: (&'a str, usize)) -> bool {
        let (provider, control_offset) = origin;
        if self.consumers.opaque.contains(provider) || self.visiting.contains(&provider) {
            return false;
        }
        let consumers = self.consumers;
        let Some(uses) = consumers.direct.get(provider) else {
            return false;
        };
        self.visiting.push(provider);
        let contract: &'a Contract = &self.contracts[provider];
        let markup: &'a str = &self.markups[provider];
        let scopes = &self
            .components
            .entry(provider)
            .or_insert_with(|| ComponentFacts::new(markup))
            .scopes;
        let conditions: Vec<Condition<'a>> = scopes
            .conditions(control_offset)
            .filter_map(|(expression, required, offset)| {
                let condition = Condition::from_expression(
                    &self.sources[provider],
                    markup,
                    expression,
                    required,
                )?;
                (!scopes.shadows(condition.prop, offset)).then_some(condition)
            })
            .collect();
        let mut observed = false;
        for &use_site in uses {
            let Some(seen) = self.consumer_named(use_site, contract, &conditions) else {
                return false;
            };
            observed |= seen;
        }
        self.visiting.pop();
        observed
    }

    fn consumer_named(
        &mut self,
        (path, name, stable): (&'a str, &str, bool),
        contract: &Contract,
        conditions: &[Condition<'_>],
    ) -> Option<bool> {
        let markup: &'a str = &self.markups[path];
        if !stable || component_escapes(&self.sources[path], markup, name) {
            return None;
        }
        let mut calls = MarkupTagScanner::svelte(markup)
            .filter(|tag| !tag.closing && tag.name == name)
            .peekable();
        if calls.peek().is_none() {
            return Some(false);
        }
        self.components
            .entry(path)
            .or_insert_with(|| ComponentFacts::new(markup));
        for call in calls {
            match self.call_evidence(path, name, &call, contract, conditions)? {
                CallEvidence::Inactive | CallEvidence::Named => {}
                CallEvidence::Forwarded if self.all_consumers_named((path, call.start)) => {}
                CallEvidence::Forwarded => return None,
            }
        }
        Some(true)
    }

    fn call_evidence(
        &self,
        path: &str,
        name: &str,
        call: &MarkupTag<'_>,
        contract: &Contract,
        conditions: &[Condition<'_>],
    ) -> Option<CallEvidence> {
        let markup = &self.markups[path];
        let component = &self.components[path];
        let scopes = &component.scopes;
        if scopes.shadows(name, call.start) {
            return None;
        }
        if conditions.iter().any(|condition| condition.excludes(call)) {
            return Some(CallEvidence::Inactive);
        }
        if !scopes.rendered_together(call.start, call.start) {
            return None;
        }
        let target = contract.at_call(call)?;
        if target.shadowed(scopes, call.start)
            || !unique_target(
                markup,
                call,
                &target,
                &self.consumers.bindings[path],
                self.contracts,
                scopes,
            )
        {
            return None;
        }
        let labels = component.labels.get_or_init(|| native_labels(markup));
        if native_target_is_named(call, &target, labels, scopes) {
            return Some(CallEvidence::Named);
        }
        if self.labels.has_bindings(path) {
            let expression = target.expression();
            let id = SvelteAttribute {
                name: "id",
                value: &expression,
                dynamic: target.binding.is_some(),
            };
            if self
                .labels
                .projected_target(path, markup, call.start, &id, scopes)
            {
                return Some(CallEvidence::Named);
            }
        }
        self.contracts
            .get(path)
            .is_some_and(|forwarded| {
                target.binding.as_deref() == Some(forwarded.prop.as_str())
                    && target.prefix == forwarded.prefix
                    && target.suffix == forwarded.suffix
            })
            .then_some(CallEvidence::Forwarded)
    }
}

fn unique_target(
    markup: &str,
    call: &MarkupTag<'_>,
    target: &Target,
    imports: &BTreeMap<&str, String>,
    contracts: &BTreeMap<&str, Contract>,
    scopes: &TemplateScopes<'_>,
) -> bool {
    MarkupTagScanner::svelte(markup)
        .filter(|tag| !tag.closing && tag.start != call.start)
        .all(|tag| {
            let other = imports
                .get(tag.name)
                .and_then(|path| contracts.get(path.as_str()))
                .and_then(|contract| contract.at_call(&tag))
                .or_else(|| {
                    attributes(tag.raw)
                        .find(|attribute| attribute.name == "id")
                        .and_then(|attribute| Target::from_attribute(&attribute))
                });
            other.is_none_or(|other| other != *target || scopes.exclusive(call.start, tag.start))
        })
}

fn markup(source: &str) -> String {
    mask_html_raw_text(&mask_escaped_markup(&mask_html_comments(source)))
}

fn native_labels(markup: &str) -> Vec<(usize, Target)> {
    MarkupTagScanner::svelte(markup)
        .filter(|tag| !tag.closing && tag.name == "label" && label_has_name(markup, tag))
        .filter_map(|label| {
            let target = attributes(label.raw)
                .find(|attribute| attribute.name == "for")
                .and_then(|attribute| Target::from_attribute(&attribute))?;
            Some((label.start, target))
        })
        .collect()
}

fn label_has_name(markup: &str, label: &MarkupTag<'_>) -> bool {
    !possibly_hidden(label.raw)
        && attributes(label.raw)
            .filter(|attribute| attribute.name == "for")
            .count()
            == 1
        && !hidden_ancestor(markup, label.start)
        && MarkupTagScanner::svelte(&markup[label.end..])
            .find(|tag| tag.closing && tag.name == "label")
            .is_some_and(|close| {
                let body = &markup[label.end..label.end + close.start];
                label_has_text(body, false)
                    && template_expressions(body).all(|expression| {
                        expression.is_ok_and(|expression| {
                            !expression.trim_start().starts_with(['#', ':', '/', '@'])
                        })
                    })
            })
}

fn possibly_hidden(tag: &str) -> bool {
    label_is_hidden(tag)
        || attributes(tag).any(|attribute| {
            attribute.name == "..." || attribute.name == "style" && attribute.dynamic
        })
}

fn hidden_ancestor(markup: &str, offset: usize) -> bool {
    let mut ancestors = Vec::new();
    for tag in MarkupTagScanner::svelte(markup).take_while(|tag| tag.start < offset) {
        if tag.closing {
            if let Some(index) = ancestors.iter().rposition(|(name, _)| *name == tag.name) {
                ancestors.truncate(index);
            }
        } else if !tag.self_closing && !native_void(tag.name) {
            ancestors.push((tag.name, possibly_hidden(tag.raw)));
        }
    }
    ancestors.iter().any(|(_, hidden)| *hidden)
}

fn native_target_is_named(
    call: &MarkupTag<'_>,
    target: &Target,
    labels: &[(usize, Target)],
    scopes: &TemplateScopes<'_>,
) -> bool {
    labels.iter().any(|(offset, label_target)| {
        label_target == target
            && scopes.rendered_together(*offset, call.start)
            && !label_target.shadowed(scopes, *offset)
    })
}

fn component_escapes(source: &str, markup: &str, name: &str) -> bool {
    for tag in MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing) {
        if attributes(tag.raw).any(|attribute| {
            attribute.dynamic
                && contains_identifier(attribute.value, name)
                && contains_identifier(&mask_javascript_strings_and_comments(attribute.value), name)
        }) {
            return true;
        }
    }
    if template_expressions(markup).any(|expression| {
        expression.is_err()
            || expression.is_ok_and(|expression| {
                contains_identifier(&mask_javascript_strings_and_comments(expression), name)
            })
    }) {
        return true;
    }
    scripts(source, markup).is_none_or(|scripts| {
        scripts.into_iter().any(|script| {
            let active = mask_javascript_strings_and_comments(script);
            identifier_ranges(&active, name).count() > 1
        })
    })
}

fn stable_template_binding(markup: &str, binding: &str) -> bool {
    MarkupTagScanner::svelte(markup)
        .filter(|tag| !tag.closing)
        .all(|tag| {
            attributes(tag.raw).all(|attribute| {
                !(attribute.name.starts_with("bind:")
                    && contains_identifier(attribute.value, binding))
                    && (!attribute.dynamic
                        || stable_binding(
                            &mask_javascript_strings_and_comments(attribute.value),
                            binding,
                            0..0,
                        ))
            })
        })
        && template_expressions(markup).all(|expression| {
            expression.is_ok_and(|expression| {
                stable_binding(
                    &mask_javascript_strings_and_comments(expression),
                    binding,
                    0..0,
                )
            })
        })
}

fn template_expressions(markup: &str) -> impl Iterator<Item = Result<&str, ()>> {
    let mut cursor = 0;
    std::iter::from_fn(move || {
        while cursor < markup.len() {
            if markup.as_bytes()[cursor] == b'<' {
                let mut tags = MarkupTagScanner::svelte(markup);
                tags.cursor = cursor;
                if let Some(tag) = tags.next().filter(|tag| tag.start == cursor) {
                    cursor = tag.end;
                    continue;
                }
            }
            if markup.as_bytes()[cursor] == b'{' {
                let start = cursor;
                let Some(end) = expression_end(markup, start) else {
                    cursor = markup.len();
                    return Some(Err(()));
                };
                cursor = end;
                return Some(Ok(&markup[start + 1..end - 1]));
            }
            cursor += 1;
        }
        None
    })
}

fn contract(source: &str, markup: &str, target: &Target) -> Option<Contract> {
    let binding = target.binding.as_deref()?;
    Some(Contract {
        prop: binding.to_owned(),
        default: public_default(source, markup, binding)?.map(str::to_owned),
        prefix: target.prefix.clone(),
        suffix: target.suffix.clone(),
    })
}

pub(super) fn public_default<'a>(
    source: &'a str,
    markup: &str,
    binding: &str,
) -> Option<Option<&'a str>> {
    if !stable_template_binding(markup, binding) {
        return None;
    }
    let mut declaration = None;
    for script in scripts(source, markup)? {
        let active = mask_javascript_strings_and_comments(script);
        for capture in EXPORTED_PROP.captures_iter(script) {
            let keyword = capture.get(1)?;
            if &active[keyword.range()] != "export" || capture.get(2)?.as_str() != binding {
                continue;
            }
            let matched = capture.get(0)?;
            let default = literal_default(capture.get(3).map(|value| value.as_str()))?;
            if declaration.is_some() || !stable_binding(&active, binding, matched.range()) {
                return None;
            }
            declaration = Some(default);
        }
        for capture in PROPS_BINDING.captures_iter(&active) {
            let matched = capture.get(0)?;
            let start = matched.end() - 1;
            let end = expression_end(script, start)?;
            let tail = &active[end..];
            let Some((annotation, initializer)) = tail.split_once('=') else {
                continue;
            };
            if !(annotation.trim().is_empty() || annotation.trim_start().starts_with(':'))
                || !initializer.trim_start().starts_with("$props()")
            {
                continue;
            }
            for field in script[start + 1..end - 1].split(',').map(str::trim) {
                let (name, default) = field
                    .split_once('=')
                    .map_or((field, None), |(name, value)| {
                        (name.trim(), Some(value.trim()))
                    });
                if name != binding {
                    continue;
                }
                let default = literal_default(default)?;
                if declaration.is_some() || !stable_binding(&active, binding, matched.start()..end)
                {
                    return None;
                }
                declaration = Some(default);
            }
        }
    }
    declaration
}

fn literal_default(value: Option<&str>) -> Option<Option<&str>> {
    match value {
        None => Some(None),
        Some(value) => string_literal(value.trim()).map(Some),
    }
}

fn scripts<'a>(source: &'a str, markup: &str) -> Option<Vec<&'a str>> {
    let mut scripts = Vec::new();
    for tag in MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "script") {
        if attributes(tag.raw)
            .any(|attr| attr.name == "module" || attr.name == "context" && attr.value == "module")
        {
            return None;
        }
        let close = SCRIPT_CLOSE.find(&source[tag.end..])?;
        scripts.push(&source[tag.end..tag.end + close.start()]);
        if scripts.len() > 1 {
            return None;
        }
    }
    Some(scripts)
}

fn stable_binding(active: &str, binding: &str, declaration: Range<usize>) -> bool {
    let mut shadows = Vec::new();
    for capture in SCRIPT_BINDING.captures_iter(active) {
        let Some(names) = capture.get(1) else {
            continue;
        };
        let binds =
            if let Some(opening @ (b'[' | b'{')) = active.as_bytes().get(names.start()).copied() {
                let closing = if opening == b'[' { b']' } else { b'}' };
                let Some(end) = matching_delimiter(active, names.start(), opening, closing) else {
                    return false;
                };
                pattern_binds(&active[names.start()..=end], binding)
            } else {
                contains_identifier(names.as_str(), binding)
            };
        if !binds {
            continue;
        }
        if declaration.contains(&capture.get(0).unwrap().start()) {
            continue;
        }
        let mut ancestors = Vec::new();
        for (offset, byte) in active.bytes().enumerate().take(names.start()) {
            if byte == b'{' {
                ancestors.push(offset);
            } else if byte == b'}' {
                ancestors.pop();
            }
        }
        let Some(start) = ancestors.last().copied() else {
            return false;
        };
        let Some(end) = expression_end(active, start) else {
            return false;
        };
        shadows.push(start..end);
    }
    identifier_ranges(active, binding).all(|range| {
        if declaration.contains(&range.start)
            || shadows.iter().any(|scope| scope.contains(&range.start))
        {
            return true;
        }
        let before = active[..range.start].trim_end();
        if before.ends_with('.') && !before.ends_with("...") {
            return true;
        }
        let after = active[range.end..].trim_start();
        !(after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
            || [
                "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**=", "<<=", ">>=", ">>>=", "&&=",
                "||=", "??=", "++", "--", "of ", "in ",
            ]
            .iter()
            .any(|operator| after.starts_with(operator))
            || before.ends_with("++")
            || before.ends_with("--")
            || destructuring_writes(active, binding, range.start))
    })
}

fn destructuring_writes(active: &str, binding: &str, offset: usize) -> bool {
    let mut depth = 0usize;
    for (start, &byte) in active.as_bytes()[..offset].iter().enumerate().rev() {
        match byte {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            opening @ (b'[' | b'{') => {
                let closing = if opening == b'[' { b']' } else { b'}' };
                let Some(end) = matching_delimiter(active, start, opening, closing) else {
                    return true;
                };
                let after = active[end + 1..].trim_start();
                if (after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
                    || after.starts_with("of ")
                    || after.starts_with("in "))
                    && pattern_binds(&active[start..=end], binding)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn pattern_binds(pattern: &str, binding: &str) -> bool {
    if !contains_identifier(pattern, binding) {
        return false;
    }
    let mut pending = vec![pattern];
    while let Some(pattern) = pending.pop() {
        let pattern = pattern.trim();
        let pattern = pattern.strip_prefix("...").unwrap_or(pattern).trim_start();
        let pattern =
            top_level_separator(pattern, b'=').map_or(pattern, |end| pattern[..end].trim_end());
        if pattern == binding {
            return true;
        }
        let Some(opening @ (b'[' | b'{')) = pattern.as_bytes().first().copied() else {
            // Member targets write their object, not the public binding used as a key.
            continue;
        };
        let closing = if opening == b'[' { b']' } else { b'}' };
        if matching_delimiter(pattern, 0, opening, closing) != Some(pattern.len() - 1) {
            continue;
        }
        let mut fields = &pattern[1..pattern.len() - 1];
        loop {
            let end = top_level_separator(fields, b',').unwrap_or(fields.len());
            let field = &fields[..end];
            let target = if opening == b'{' {
                top_level_separator(field, b':').map_or(field, |colon| &field[colon + 1..])
            } else {
                field
            };
            pending.push(target);
            if end == fields.len() {
                break;
            }
            fields = &fields[end + 1..];
        }
    }
    false
}

fn top_level_separator(source: &str, separator: u8) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, byte) in source.bytes().enumerate() {
        match byte {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth = depth.saturating_sub(1),
            byte if depth == 0 && byte == separator => return Some(offset),
            _ => {}
        }
    }
    None
}

fn identifier_ranges<'a>(
    source: &'a str,
    name: &'a str,
) -> impl Iterator<Item = Range<usize>> + 'a {
    source.match_indices(name).filter_map(move |(start, _)| {
        let end = start + name.len();
        let identifier_byte =
            |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$');
        (!source
            .as_bytes()
            .get(start.wrapping_sub(1))
            .is_some_and(|byte| identifier_byte(*byte))
            && !source
                .as_bytes()
                .get(end)
                .is_some_and(|byte| identifier_byte(*byte)))
        .then_some(start..end)
    })
}

fn string_literal(value: &str) -> Option<&str> {
    let quote = *value.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"' | b'`')
        || value.len() < 2
        || value.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &value[1..value.len() - 1];
    (!value.contains(['\\', '{', '}', '&']) && !value.as_bytes().contains(&quote)).then_some(value)
}

static EXPORTED_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"\b(export)\s+let\s+([A-Za-z_$][\w$]*)\s*(?::\s*[^=;\r\n]+)?(?:=\s*([^;\r\n]+))?\s*;"#,
    )
    .unwrap()
});
static PROPS_BINDING: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\blet\s*\{").unwrap());
static STRING_CONDITION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*([A-Za-z_$][\w$]*)\s*(===|!==)\s*("[^"\\]*"|'[^'\\]*'|`[^`\\]*`)\s*$"#)
        .unwrap()
});
