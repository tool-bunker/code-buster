use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use crate::dependency_graph::javascript_specifiers;
use crate::trivial_wrappers::matching_delimiter;

use super::super::{mask_escaped_markup, mask_html_comments, mask_html_raw_text};
use super::imports::{ComponentResolver, component_imports};
use super::wrappers::{ProjectLabels, identifier, interpolation, update_blocks};
use super::{
    HiddenAncestors, MarkupTag, MarkupTagScanner, SCRIPT_BINDING, SvelteAttribute, TemplateScopes,
    attributes, contains_identifier, expression_end, label_has_text, label_is_hidden,
    mask_javascript_strings_and_comments, module_script, script_body, template_expressions,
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
        let mut target = match call_prop(tag, &self.prop)? {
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

fn call_prop<'a>(tag: &MarkupTag<'a>, prop: &str) -> Option<Option<SvelteAttribute<'a>>> {
    let mut value = None;
    for attr in attributes(tag.raw) {
        if matches!(attr.name, "..." | "render" | "slot" | "bind:this")
            || attr.name.strip_prefix("bind:") == Some(prop)
        {
            return None;
        }
        if attr.name == prop && value.replace(attr).is_some() {
            return None;
        }
    }
    Some(value)
}

#[derive(Default)]
struct Consumers<'a> {
    direct: BTreeMap<String, Vec<(&'a str, &'a str, bool)>>,
    opaque: BTreeSet<String>,
    bindings: BTreeMap<&'a str, BTreeMap<&'a str, String>>,
}

impl<'a> Consumers<'a> {
    fn index_component(
        &mut self,
        path: &'a str,
        source: &'a str,
        markup: &str,
        resolver: &ComponentResolver,
    ) {
        let mut references = Vec::new();
        let scripts = MarkupTagScanner::svelte(markup)
            .filter(|tag| !tag.closing && tag.name == "script")
            .filter_map(|tag| script_body(source, &tag));
        for script in scripts {
            references.extend(javascript_specifiers(script));
        }
        let mut local = BTreeMap::new();
        for import in component_imports(source) {
            let Some(target) = resolver.resolve(path, import.specifier) else {
                continue;
            };
            if let Some(index) = references
                .iter()
                .position(|reference| reference == import.specifier)
            {
                references.swap_remove(index);
            }
            if import.stable {
                local.insert(import.name, target.clone());
            }
            self.direct
                .entry(target)
                .or_default()
                .push((path, import.name, import.stable));
        }
        self.index_opaque(path, references, resolver);
        self.bindings.insert(path, local);
    }

    fn index_opaque(&mut self, path: &str, references: Vec<String>, resolver: &ComponentResolver) {
        self.opaque.extend(
            references
                .into_iter()
                .filter_map(|specifier| resolver.resolve(path, &specifier)),
        );
    }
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
        let Some(attribute) = call_prop(call, self.prop) else {
            return false;
        };
        let value = match attribute {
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
        let Some((offset, target)) = native_input_target(markup) else {
            continue;
        };
        let scopes = &components
            .entry(path)
            .or_insert_with(|| ComponentFacts::new(markup))
            .scopes;
        if target.shadowed(scopes, offset) || !scopes.rendered_together(offset, offset) {
            continue;
        }
        if let Some(contract) = contract(&sources[path], markup, &target) {
            contracts.insert(path, contract);
            native.insert(path, offset);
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
        if proof.all_consumers_named((path, offset)) {
            result
                .entry(path)
                .or_insert_with(BTreeSet::new)
                .insert(offset);
        }
    }
    result
}

fn native_input_target(markup: &str) -> Option<(usize, Target)> {
    let mut inputs =
        MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "input");
    let input = inputs.next()?;
    if inputs.next().is_some() {
        return None;
    }
    let mut id = None;
    for attribute in attributes(input.raw) {
        match attribute.name {
            "..." => return None,
            "id" => {
                if id.replace(attribute).is_some() {
                    return None;
                }
            }
            _ => {}
        }
    }
    Some((input.start, Target::from_attribute(&id?)?))
}

fn index_consumers<'a>(
    sources: &'a BTreeMap<String, String>,
    markups: &BTreeMap<&str, String>,
    resolver: &ComponentResolver,
) -> Consumers<'a> {
    let mut consumers = Consumers::default();
    for (path, source) in sources {
        if let Some(markup) = markups.get(path.as_str()) {
            consumers.index_component(path, source, markup, resolver);
        } else if matches!(
            path.rsplit('.').next(),
            Some("js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts")
        ) {
            consumers.index_opaque(path, javascript_specifiers(source), resolver);
        }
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
        // A wrapper can use only contracts established by the previous round.
        let added: Vec<_> = markups
            .iter()
            .filter_map(|(&path, markup)| {
                if contracts.contains_key(path) {
                    return None;
                }
                let control = forwarding_control(markup)?;
                let child = consumers.bindings[path].get(control.name)?;
                let target = contracts.get(child.as_str())?.at_call(&control)?;
                let scopes = &components
                    .entry(path)
                    .or_insert_with(|| ComponentFacts::new(markup))
                    .scopes;
                if scopes.shadows(control.name, control.start)
                    || !scopes.rendered_together(control.start, control.start)
                    || target.shadowed(scopes, control.start)
                {
                    return None;
                }
                contract(&sources[path], markup, &target).map(|contract| (path, contract))
            })
            .collect();
        if added.is_empty() {
            break;
        }
        contracts.extend(added);
    }
}

fn forwarding_control(markup: &str) -> Option<MarkupTag<'_>> {
    update_blocks(markup, &mut Vec::new())?;
    let mut control = None;
    for tag in MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing) {
        if matches!(tag.name, "input" | "slot" | "template" | "svelte:component") {
            return None;
        }
        if tag.name.bytes().any(|byte| byte.is_ascii_uppercase()) && control.replace(tag).is_some()
        {
            return None;
        }
    }
    control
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
        let observed = uses.iter().try_fold(false, |observed, &use_site| {
            let seen = self.consumer_named(use_site, contract, &conditions)?;
            Some(observed || seen)
        });
        self.visiting.pop();
        observed.unwrap_or(false)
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
        if native_target_is_named(call, &target, labels, scopes)
            || self.projected_target_is_named(path, markup, call.start, &target, scopes)
        {
            return Some(CallEvidence::Named);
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

    fn projected_target_is_named(
        &self,
        path: &str,
        markup: &str,
        offset: usize,
        target: &Target,
        scopes: &TemplateScopes<'_>,
    ) -> bool {
        if !self.labels.has_bindings(path) {
            return false;
        }
        let expression = target.expression();
        let id = SvelteAttribute {
            name: "id",
            value: &expression,
            dynamic: target.binding.is_some(),
        };
        self.labels
            .projected_target(path, markup, offset, &id, scopes)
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
    let mut ancestors = HiddenAncestors::default();
    for tag in MarkupTagScanner::svelte(markup).take_while(|tag| tag.start < offset) {
        ancestors.visit(&tag, possibly_hidden);
    }
    ancestors.hidden()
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
    let Ok(script) = instance_script(source, markup) else {
        return true;
    };
    script.is_some_and(|script| {
        let active = mask_javascript_strings_and_comments(script);
        identifier_ranges(&active, name).nth(1).is_some()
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
    let script = instance_script(source, markup).ok()??;
    let active = mask_javascript_strings_and_comments(script);
    let mut declaration = None;
    let mut record = |value: Option<&'a str>, range: Range<usize>| {
        let default = literal_default(value)?;
        if declaration.is_some() {
            return None;
        }
        declaration = Some((default, range));
        Some(())
    };
    for capture in EXPORTED_PROP.captures_iter(script) {
        let keyword = capture.get(1)?;
        if &active[keyword.range()] == "export" && capture.get(2)?.as_str() == binding {
            record(
                capture.get(3).map(|value| value.as_str()),
                capture.get(0)?.range(),
            )?;
        }
    }
    record_destructured_props(script, &active, binding, record)?;
    let (default, declaration) = declaration?;
    stable_binding(&active, binding, declaration).then_some(default)
}

fn record_destructured_props<'a>(
    script: &'a str,
    active: &str,
    binding: &str,
    mut record: impl FnMut(Option<&'a str>, Range<usize>) -> Option<()>,
) -> Option<()> {
    for matched in PROPS_BINDING.find_iter(active) {
        let start = matched.end() - 1;
        let end = expression_end(script, start)?;
        let Some((annotation, initializer)) = active[end..].split_once('=') else {
            continue;
        };
        let annotation = annotation.trim();
        if !(annotation.is_empty() || annotation.starts_with(':'))
            || !initializer.trim_start().starts_with("$props()")
        {
            continue;
        }
        for field in script[start + 1..end - 1].split(',').map(str::trim) {
            let (name, value) = field
                .split_once('=')
                .map_or((field, None), |(name, value)| {
                    (name.trim(), Some(value.trim()))
                });
            if name == binding {
                record(value, matched.start()..end)?;
            }
        }
    }
    Some(())
}

fn literal_default(value: Option<&str>) -> Option<Option<&str>> {
    match value {
        None => Some(None),
        Some(value) => string_literal(value.trim()).map(Some),
    }
}

fn instance_script<'a>(source: &'a str, markup: &str) -> Result<Option<&'a str>, ()> {
    let mut scripts =
        MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "script");
    let Some(tag) = scripts.next() else {
        return Ok(None);
    };
    if module_script(&tag) || scripts.next().is_some() {
        return Err(());
    }
    script_body(source, &tag).map(Some).ok_or(())
}

fn stable_binding(active: &str, binding: &str, declaration: Range<usize>) -> bool {
    let Some(shadows) = binding_shadows(active, binding, &declaration) else {
        return false;
    };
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
        !(assigns(after)
            || [
                "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "**=", "<<=", ">>=", ">>>=", "&&=",
                "||=", "??=", "++", "--",
            ]
            .iter()
            .any(|operator| after.starts_with(operator))
            || before.ends_with("++")
            || before.ends_with("--")
            || destructuring_writes(active, binding, range.start))
    })
}

fn binding_shadows(
    active: &str,
    binding: &str,
    declaration: &Range<usize>,
) -> Option<Vec<Range<usize>>> {
    let mut shadows: Vec<Range<usize>> = Vec::new();
    let mut braces = Vec::new();
    let mut cursor = 0;
    for capture in SCRIPT_BINDING.captures_iter(active) {
        let Some(names) = capture.get(1) else {
            continue;
        };
        let binds =
            if let Some(opening @ (b'[' | b'{')) = active.as_bytes().get(names.start()).copied() {
                let end = pattern_end(active, names.start(), opening)?;
                pattern_binds(&active[names.start()..=end], binding)
            } else {
                contains_identifier(names.as_str(), binding)
            };
        if !binds || declaration.contains(&capture.get(0).unwrap().start()) {
            continue;
        }
        // Declarations arrive in source order; keep the prefix's enclosing braces.
        for (offset, &byte) in active.as_bytes()[cursor..names.start()].iter().enumerate() {
            match byte {
                b'{' => braces.push(cursor + offset),
                b'}' => {
                    braces.pop();
                }
                _ => {}
            }
        }
        cursor = names.start();
        let start = *braces.last()?;
        if shadows.last().is_none_or(|scope| scope.start != start) {
            shadows.push(start..expression_end(active, start)?);
        }
    }
    Some(shadows)
}

fn destructuring_writes(active: &str, binding: &str, offset: usize) -> bool {
    let mut depth = 0usize;
    for (start, &byte) in active.as_bytes()[..offset].iter().enumerate().rev() {
        match byte {
            b')' | b']' | b'}' => depth += 1,
            b'(' | b'[' | b'{' if depth > 0 => depth -= 1,
            opening @ (b'[' | b'{') => {
                let Some(end) = pattern_end(active, start, opening) else {
                    return true;
                };
                let after = active[end + 1..].trim_start();
                if assigns(after) && pattern_binds(&active[start..=end], binding) {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn assigns(after: &str) -> bool {
    after.starts_with("of ")
        || after.starts_with("in ")
        || after.starts_with('=') && !after.starts_with("==") && !after.starts_with("=>")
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
        if pattern_end(pattern, 0, opening) != Some(pattern.len() - 1) {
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

fn pattern_end(active: &str, start: usize, opening: u8) -> Option<usize> {
    let closing = if opening == b'[' { b']' } else { b'}' };
    matching_delimiter(active, start, opening, closing)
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
