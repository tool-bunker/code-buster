use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::LazyLock;

use regex::Regex;

use super::super::{mask_html_comments, mask_html_raw_text};
use super::imports::{ComponentResolver, component_imports};
use super::{
    MarkupTag, MarkupTagScanner, SvelteAttribute, TemplateScopes, attributes, contains_identifier,
    expression_end, literal_title_expression, mask_javascript_strings_and_comments, module_script,
    overrides, script_body,
};

#[path = "svelte_content.rs"]
mod content;
use content::ContentContract;

#[derive(Default)]
struct ComponentContracts {
    label: Option<Rc<LabelContract>>,
    content: Option<Rc<ContentContract>>,
}

impl ComponentContracts {
    fn infer(source: &str, is_svelte: bool) -> Self {
        let label = provider_contract(source).map(Rc::new);
        let content = if label.is_none() && is_svelte {
            ContentContract::from_source(source).map(Rc::new)
        } else {
            None
        };
        Self { label, content }
    }
}

enum LabelTarget {
    Prop(String),
    Slot {
        binding: String,
        prefix: String,
        suffix: String,
    },
}

impl LabelTarget {
    fn call_attribute(&self, name: &str) -> bool {
        match self {
            Self::Prop(prop) => name == prop,
            Self::Slot { binding, .. } => name.strip_prefix("let:") == Some(binding.as_str()),
        }
    }

    fn at_call<'a>(
        &'a self,
        attribute: SvelteAttribute<'a>,
        wrapper_end: usize,
    ) -> Option<ProjectedTarget<'a>> {
        match self {
            Self::Prop(_) => {
                let valid = if attribute.dynamic {
                    identifier(attribute.value)
                } else {
                    !attribute.value.is_empty() && !attribute.value.contains('{')
                };
                valid.then_some(ProjectedTarget::Prop(attribute))
            }
            Self::Slot { prefix, suffix, .. } => {
                let local = if attribute.value.is_empty() {
                    &attribute.name[4..]
                } else {
                    attribute.value
                };
                identifier(local).then_some(ProjectedTarget::Slot {
                    local,
                    prefix,
                    suffix,
                    wrapper_end,
                })
            }
        }
    }

    fn competes_with(&self, value: &str) -> bool {
        match self {
            Self::Prop(prop) => {
                value == prop.as_str()
                    || value.split_once("||").is_some_and(|(value, fallback)| {
                        value.trim() == prop.as_str() && fallback.trim() == "undefined"
                    })
                    || interpolation(value).is_some_and(|(prefix, binding, suffix)| {
                        prefix.is_empty() && binding == prop.as_str() && suffix.is_empty()
                    })
            }
            Self::Slot {
                binding,
                prefix,
                suffix,
            } => interpolation(value).is_some_and(|(start, name, end)| {
                start == prefix.as_str() && name == binding.as_str() && end == suffix.as_str()
            }),
        }
    }
}

struct LabelContract {
    target: LabelTarget,
    text_prop: String,
    literal_ids: BTreeSet<String>,
}

impl LabelContract {
    fn target_at_call<'a>(&'a self, wrapper: &MarkupTag<'a>) -> Option<ProjectedTarget<'a>> {
        let mut text = None;
        let mut target = None;
        for attr in attributes(wrapper.raw) {
            if matches!(attr.name, "..." | "render" | "slot") {
                return None;
            }
            if attr.name == self.text_prop {
                text.get_or_insert(attr);
            }
            if self.target.call_attribute(attr.name) {
                target.get_or_insert(attr);
            }
        }
        let text = text?;
        if text.value.trim().is_empty() || text.dynamic && empty_text_expression(text.value) {
            return None;
        }
        self.target.at_call(target?, wrapper.end)
    }

    fn matches_input(
        &self,
        target: &ProjectedTarget<'_>,
        id: &SvelteAttribute<'_>,
        scopes: &TemplateScopes<'_>,
        wrapper: usize,
        input: usize,
    ) -> bool {
        scopes.rendered_together(wrapper, input)
            && (id.dynamic || !self.literal_ids.contains(id.value))
            && target.matches(id, scopes, input)
    }

    fn record_provider_id(&mut self, id: SvelteAttribute<'_>) -> Option<()> {
        let literal = if id.dynamic {
            literal_title_expression(id.value)
        } else {
            Some(id.value)
        };
        if let Some(value) = literal {
            if !value.is_empty() {
                self.literal_ids.insert(value.to_owned());
            }
        } else if self.target.competes_with(id.value) {
            return None;
        }
        Some(())
    }
}

#[derive(Default)]
pub(in super::super) struct ProjectLabels<'a> {
    bindings: BTreeMap<&'a str, BTreeMap<&'a str, Rc<LabelContract>>>,
    contents: BTreeMap<&'a str, BTreeMap<&'a str, Rc<ContentContract>>>,
    delegated: BTreeMap<&'a str, BTreeSet<usize>>,
}

impl<'a> ProjectLabels<'a> {
    pub(in super::super) fn new(
        sources: &'a BTreeMap<String, String>,
        resolver: &ComponentResolver,
    ) -> Self {
        let mut result = Self::default();
        let mut providers = BTreeMap::<String, ComponentContracts>::new();
        for (path, source) in sources {
            if !path.ends_with(".svelte") || !source.contains("import") {
                continue;
            }
            for import in component_imports(source)
                .into_iter()
                .filter(|import| import.stable)
            {
                let Some(target) = resolver.resolve(path, import.specifier) else {
                    continue;
                };
                let contracts = providers.entry(target).or_insert_with_key(|target| {
                    sources
                        .get(target)
                        .map(|source| {
                            ComponentContracts::infer(source, target.ends_with(".svelte"))
                        })
                        .unwrap_or_default()
                });
                if let Some(contract) = &contracts.label {
                    result
                        .bindings
                        .entry(path)
                        .or_default()
                        .insert(import.name, contract.clone());
                }
                if let Some(contract) = &contracts.content {
                    result
                        .contents
                        .entry(path)
                        .or_default()
                        .insert(import.name, contract.clone());
                }
            }
        }
        result.delegated = super::delegated::labelled_inputs(sources, resolver, &result);
        result
    }

    pub(super) fn has_bindings(&self, path: &str) -> bool {
        self.bindings.contains_key(path)
    }

    pub(super) fn delegated_inputs(&self, path: &str) -> impl Iterator<Item = usize> + '_ {
        self.delegated.get(path).into_iter().flatten().copied()
    }

    pub(super) fn projected_target(
        &self,
        path: &str,
        markup: &str,
        offset: usize,
        id: &SvelteAttribute<'_>,
        scopes: &TemplateScopes<'_>,
    ) -> bool {
        let Some(bindings) = self.bindings.get(path) else {
            return false;
        };
        MarkupTagScanner::svelte(markup)
            .filter(|tag| {
                !tag.closing
                    && !tag.self_closing
                    && tag.start < offset
                    && !scopes.shadows(tag.name, tag.start)
            })
            .any(|tag| {
                bindings.get(tag.name).is_some_and(|contract| {
                    projected_control(
                        markup,
                        &tag,
                        contract,
                        scopes,
                        Some((offset, id)),
                        self.contents.get(path),
                    ) == Some(offset)
                })
            })
    }

    pub(super) fn labelled_inputs(
        &self,
        path: &str,
        markup: &str,
        scopes: &TemplateScopes<'_>,
    ) -> BTreeSet<usize> {
        let Some(bindings) = self.bindings.get(path) else {
            return BTreeSet::new();
        };
        MarkupTagScanner::svelte(markup)
            .filter(|tag| !tag.closing && !tag.self_closing && !scopes.shadows(tag.name, tag.start))
            .filter_map(|tag| {
                bindings.get(tag.name).and_then(|contract| {
                    projected_control(
                        markup,
                        &tag,
                        contract,
                        scopes,
                        None,
                        self.contents.get(path),
                    )
                })
            })
            .collect()
    }
}

#[derive(Default)]
struct ProviderBindings {
    props: BTreeSet<String>,
    constants: BTreeSet<String>,
}

impl ProviderBindings {
    fn new(source: &str, markup: &str) -> Option<Self> {
        let mut bindings = Self::default();
        for tag in
            MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "script")
        {
            if module_script(&tag) {
                return None;
            }
            bindings.collect_script(script_body(source, &tag)?)?;
        }
        Some(bindings)
    }

    fn collect_script(&mut self, script: &str) -> Option<()> {
        let active = mask_javascript_strings_and_comments(script);
        self.constants.extend(
            CONST_BINDING
                .captures_iter(&active)
                .map(|capture| capture[1].to_owned()),
        );
        let declarations = STRING_PROP
            .captures_iter(script)
            .filter(|capture| {
                capture
                    .get(1)
                    .is_some_and(|keyword| &active[keyword.range()] == "export")
            })
            .collect::<Vec<_>>();
        for declaration in &declarations {
            let prop = declaration.get(2)?.as_str();
            if !self.props.insert(prop.to_owned()) {
                return None;
            }
            unreferenced_prop(&active, &declarations, prop)?;
        }
        Some(())
    }
}

fn unreferenced_prop(active: &str, declarations: &[regex::Captures<'_>], prop: &str) -> Option<()> {
    let mut cursor = 0;
    for declaration in declarations {
        let matched = declaration.get(0)?;
        if contains_identifier(&active[cursor..matched.start()], prop) {
            return None;
        }
        cursor = matched.end();
    }
    (!contains_identifier(&active[cursor..], prop)).then_some(())
}

fn provider_contract(source: &str) -> Option<LabelContract> {
    if !["<label", "<slot", "export"]
        .into_iter()
        .all(|keyword| source.contains(keyword))
    {
        return None;
    }
    let comments = mask_html_comments(source);
    let markup = mask_html_raw_text(&comments);
    let bindings = ProviderBindings::new(&comments, &markup)?;
    let scopes = TemplateScopes::new(&markup);
    let mut blocks = Vec::new();
    let mut after = 0;
    let mut label = None;
    let mut slot_bindings = None;
    let mut ids = Vec::new();
    let mut tags = MarkupTagScanner::svelte(&markup);
    while let Some(tag) = tags.next() {
        update_blocks(&markup[after..tag.start], &mut blocks)?;
        after = tag.end;
        if tag.closing {
            continue;
        }
        if !provider_element(&tag) {
            return None;
        }
        ids.extend(attributes(tag.raw).filter(|attr| attr.name == "id"));
        match tag.name {
            "slot" => record_provider_slot(&tag, &blocks, &mut slot_bindings)?,
            "label" if label.is_none() => {
                let (contract, end) =
                    provider_label(&mut tags, &markup, &tag, &bindings, &scopes, &blocks)?;
                label = Some(contract);
                after = end;
            }
            "label" => return None,
            _ => {}
        }
    }
    let exposed = slot_bindings?;
    let mut label = label.filter(|label| match &label.target {
        LabelTarget::Slot { binding, .. } => exposed.contains(binding),
        LabelTarget::Prop(_) => true,
    })?;
    ids.into_iter()
        .try_for_each(|id| label.record_provider_id(id))?;
    Some(label)
}

fn provider_element(tag: &MarkupTag<'_>) -> bool {
    native_element(tag.name)
        && !matches!(tag.name, "input" | "select" | "textarea" | "template")
        && !overrides(
            tag.raw,
            &[
                "hidden",
                "aria-hidden",
                "style",
                "style:display",
                "style:visibility",
            ],
        )
}

fn record_provider_slot(
    tag: &MarkupTag<'_>,
    blocks: &[&str],
    slot_bindings: &mut Option<BTreeSet<String>>,
) -> Option<()> {
    // Only one unconditional default slot with no fallback establishes projection.
    if !blocks.is_empty() || slot_bindings.is_some() || !tag.self_closing {
        return None;
    }
    let mut exposed = BTreeSet::new();
    for attr in attributes(tag.raw) {
        if !attr.dynamic || attr.name != attr.value || !identifier(attr.name) {
            return None;
        }
        exposed.insert(attr.name.to_owned());
    }
    *slot_bindings = Some(exposed);
    Some(())
}

fn provider_label<'a>(
    tags: &mut MarkupTagScanner<'a>,
    markup: &'a str,
    tag: &MarkupTag<'a>,
    bindings: &ProviderBindings,
    scopes: &TemplateScopes<'_>,
    blocks: &[&str],
) -> Option<(LabelContract, usize)> {
    if tag.self_closing {
        return None;
    }
    let target = attributes(tag.raw).find(|attr| attr.name == "for" && attr.dynamic)?;
    let target = label_target_value(target.value)?;
    let interpolated = interpolation(target);
    let target_binding = interpolated.map_or(target, |(_, binding, _)| binding);
    let (text_prop, end) = label_text(tags, markup, tag)?;
    if !bindings.props.contains(text_prop)
        || scopes.shadows(target_binding, tag.start)
        || scopes.shadows(text_prop, tag.start)
        || blocks
            .iter()
            .any(|block| block.strip_prefix("#if ").map(str::trim) != Some(text_prop))
    {
        return None;
    }
    let target = if bindings.props.contains(target) {
        LabelTarget::Prop(target.to_owned())
    } else {
        let (prefix, binding, suffix) =
            interpolated.filter(|(_, binding, _)| bindings.constants.contains(*binding))?;
        LabelTarget::Slot {
            binding: binding.to_owned(),
            prefix: prefix.to_owned(),
            suffix: suffix.to_owned(),
        }
    };
    Some((
        LabelContract {
            target,
            text_prop: text_prop.to_owned(),
            literal_ids: BTreeSet::new(),
        },
        end,
    ))
}

fn label_target_value(value: &str) -> Option<&str> {
    match value.split_once("||") {
        Some((prop, fallback)) if fallback.trim() == "undefined" => Some(prop.trim()),
        None => Some(value),
        _ => None,
    }
}

fn native_element(name: &str) -> bool {
    !name.contains([':', '.', '-']) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn label_text<'a>(
    tags: &mut MarkupTagScanner<'a>,
    markup: &'a str,
    label: &MarkupTag<'_>,
) -> Option<(&'a str, usize)> {
    let next = tags.next()?;
    let text = &markup[label.end..next.start];
    let (text, close) = if named_label_slot(&next) && text.trim().is_empty() {
        let slot_close = tags.next()?;
        if slot_close.name != "slot" || !slot_close.closing {
            return None;
        }
        let close = tags.next()?;
        if !markup[slot_close.end..close.start].trim().is_empty() {
            return None;
        }
        (&markup[next.end..slot_close.start], close)
    } else {
        (text, next)
    };
    if !close.closing || close.name != "label" {
        return None;
    }
    let prop = text.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    identifier(prop).then_some((prop, close.end))
}

fn named_label_slot(tag: &MarkupTag<'_>) -> bool {
    if tag.name != "slot" || tag.closing || tag.self_closing {
        return false;
    }
    let mut attrs = attributes(tag.raw);
    attrs
        .next()
        .is_some_and(|attr| attr.name == "name" && !attr.dynamic && !attr.value.is_empty())
        && attrs.next().is_none()
}

pub(super) fn identifier(source: &str) -> bool {
    let mut bytes = source.bytes();
    bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$'))
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$'))
}

pub(super) fn interpolation(source: &str) -> Option<(&str, &str, &str)> {
    let source = source.strip_prefix('`')?.strip_suffix('`')?;
    let (prefix, rest) = source.split_once("${")?;
    let (binding, suffix) = rest.split_once('}')?;
    (identifier(binding)
        && !prefix.contains(['{', '}', '\\'])
        && !suffix.contains(['{', '}', '\\']))
    .then_some((prefix, binding, suffix))
}

pub(super) fn update_blocks<'a>(source: &'a str, blocks: &mut Vec<&'a str>) -> Option<()> {
    let mut cursor = 0;
    while let Some(offset) = source[cursor..].find('{') {
        let start = cursor + offset;
        let end = expression_end(source, start)?;
        let expression = source[start + 1..end - 1].trim();
        if matches!(
            expression.split_ascii_whitespace().next(),
            Some("@render" | "@html" | "#snippet")
        ) {
            return None;
        }
        if expression.starts_with('#') {
            blocks.push(expression);
        } else if expression.starts_with('/') {
            blocks.pop()?;
        } else if expression.starts_with(':') {
            *blocks.last_mut()? = ":branch";
        }
        cursor = end;
    }
    Some(())
}

fn projected_control(
    markup: &str,
    wrapper: &MarkupTag<'_>,
    contract: &LabelContract,
    scopes: &TemplateScopes<'_>,
    delegated: Option<(usize, &SvelteAttribute<'_>)>,
    contents: Option<&BTreeMap<&str, Rc<ContentContract>>>,
) -> Option<usize> {
    let target = contract.target_at_call(wrapper)?;
    let mut tags = MarkupTagScanner::svelte(markup);
    tags.cursor = wrapper.end;
    let mut input = None;
    for tag in tags {
        if tag.closing {
            if tag.name == wrapper.name {
                let control = input?;
                // Dynamic rendering and repeated controls are not one proven projected input.
                update_blocks(&markup[wrapper.end..tag.start], &mut Vec::new())?;
                return Some(control);
            }
            continue;
        }
        let delegated_id = delegated
            .filter(|(offset, _)| *offset == tag.start)
            .map(|(_, id)| *id);
        if let Some(id) = projected_child_id(&tag, &target, scopes, delegated_id, contents)? {
            if input.is_some()
                || !contract.matches_input(&target, &id, scopes, wrapper.start, tag.start)
            {
                return None;
            }
            input = Some(tag.start);
        }
    }
    None
}

// An accepted non-control contributes content but must not claim the projected ID.
fn projected_child_id<'a>(
    tag: &MarkupTag<'a>,
    target: &ProjectedTarget<'_>,
    scopes: &TemplateScopes<'_>,
    delegated_id: Option<SvelteAttribute<'a>>,
    contents: Option<&BTreeMap<&str, Rc<ContentContract>>>,
) -> Option<Option<SvelteAttribute<'a>>> {
    if matches!(tag.name, "template" | "slot") {
        return None;
    }
    if tag.name == "input" || delegated_id.is_some() {
        return projected_control_id(tag, delegated_id).map(Some);
    }
    if !native_element(tag.name) {
        let content = contents?.get(tag.name)?;
        return (!scopes.shadows(tag.name, tag.start) && content.accepts(tag)).then_some(None);
    }
    let competes = attributes(tag.raw).any(|attr| match attr.name {
        "slot" => true,
        "id" => target.matches(&attr, scopes, tag.start),
        _ => false,
    });
    (!competes).then_some(None)
}

fn projected_control_id<'a>(
    tag: &MarkupTag<'a>,
    delegated_id: Option<SvelteAttribute<'a>>,
) -> Option<SvelteAttribute<'a>> {
    let mut id = delegated_id;
    for attr in attributes(tag.raw) {
        match attr.name {
            "slot" | "..." => return None,
            "id" => {
                id.get_or_insert(attr);
            }
            _ => {}
        }
    }
    id
}

fn empty_text_expression(value: &str) -> bool {
    matches!(value, "false" | "null" | "undefined")
        || value
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .or_else(|| {
                value
                    .strip_prefix('\'')
                    .and_then(|value| value.strip_suffix('\''))
            })
            .or_else(|| {
                value
                    .strip_prefix('`')
                    .and_then(|value| value.strip_suffix('`'))
            })
            .is_some_and(|value| value.trim().is_empty())
}

enum ProjectedTarget<'a> {
    Prop(SvelteAttribute<'a>),
    Slot {
        local: &'a str,
        prefix: &'a str,
        suffix: &'a str,
        wrapper_end: usize,
    },
}

impl ProjectedTarget<'_> {
    fn matches(
        &self,
        id: &SvelteAttribute<'_>,
        scopes: &TemplateScopes<'_>,
        offset: usize,
    ) -> bool {
        match self {
            Self::Prop(target) => {
                (target.dynamic, target.value) == (id.dynamic, id.value)
                    && (!target.dynamic || !scopes.shadows(target.value, offset))
            }
            Self::Slot {
                local,
                prefix,
                suffix,
                wrapper_end,
            } => {
                id.dynamic
                    && interpolation(id.value) == Some((*prefix, *local, *suffix))
                    && !scopes.shadows.iter().any(|(range, names)| {
                        range.start > *wrapper_end
                            && range.contains(&offset)
                            && contains_identifier(names, local)
                    })
            }
        }
    }
}

static STRING_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(export)\s+let\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*(?:""|'')\s*;"#)
        .unwrap()
});
static CONST_BINDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bconst\s+([A-Za-z_$][\w$]*)\s*=").unwrap());
