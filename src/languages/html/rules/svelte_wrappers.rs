use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;
use std::sync::LazyLock;

use regex::Regex;

use super::super::{mask_html_comments, mask_html_raw_text};
use super::imports::{ComponentResolver, default_imports};
use super::{
    MarkupTag, MarkupTagScanner, SCRIPT_CLOSE, SvelteAttribute, TemplateScopes, attributes,
    contains_identifier, expression_end, literal_title_expression,
    mask_javascript_strings_and_comments, overrides,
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

struct LabelContract {
    target: LabelTarget,
    text_prop: String,
    literal_ids: BTreeSet<String>,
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
            for (name, specifier) in default_imports(source) {
                let Some(target) = resolver.resolve(path, specifier) else {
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
                        .insert(name, contract.clone());
                }
                if let Some(contract) = &contracts.content {
                    result
                        .contents
                        .entry(path)
                        .or_default()
                        .insert(name, contract.clone());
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
                    projected_input(markup, &tag, contract, scopes, self.contents.get(path))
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
            if attributes(tag.raw).any(|attr| {
                attr.name == "module" || attr.name == "context" && attr.value == "module"
            }) {
                return None;
            }
            let close = SCRIPT_CLOSE.find(&source[tag.end..])?;
            bindings.collect_script(&source[tag.end..tag.end + close.start()])?;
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
    if !source.contains("<label") || !source.contains("<slot") || !source.contains("export") {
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
        ids.extend(attributes(tag.raw).filter(|attr| attr.name == "id"));
        if !native_element(tag.name)
            || matches!(tag.name, "input" | "select" | "textarea" | "template")
            || overrides(
                tag.raw,
                &[
                    "hidden",
                    "aria-hidden",
                    "style",
                    "style:display",
                    "style:visibility",
                ],
            )
        {
            return None;
        }
        if tag.name == "slot" {
            if !blocks.is_empty() || slot_bindings.is_some() {
                return None;
            }
            slot_bindings = Some(exposed_slot_bindings(&tag)?);
        } else if tag.name == "label" {
            if label.is_some() {
                return None;
            }
            let (contract, end) =
                provider_label(&mut tags, &markup, &tag, &bindings, &scopes, &blocks)?;
            label = Some(contract);
            after = end;
        }
    }
    let exposed = slot_bindings?;
    let mut label = label?;
    if let LabelTarget::Slot { binding, .. } = &label.target
        && !exposed.contains(binding)
    {
        return None;
    }
    for id in ids {
        let literal = if id.dynamic {
            literal_title_expression(id.value)
        } else {
            Some(id.value)
        };
        if let Some(value) = literal {
            if !value.is_empty() {
                label.literal_ids.insert(value.to_owned());
            }
            continue;
        }
        let competes = match &label.target {
            LabelTarget::Prop(prop) => {
                id.value == prop.as_str()
                    || id.value.split_once("||").is_some_and(|(value, fallback)| {
                        value.trim() == prop.as_str() && fallback.trim() == "undefined"
                    })
                    || interpolation(id.value).is_some_and(|(prefix, binding, suffix)| {
                        prefix.is_empty() && binding == prop.as_str() && suffix.is_empty()
                    })
            }
            LabelTarget::Slot {
                binding,
                prefix,
                suffix,
            } => interpolation(id.value).is_some_and(|(start, name, end)| {
                start == prefix.as_str() && name == binding.as_str() && end == suffix.as_str()
            }),
        };
        if competes {
            return None;
        }
    }
    Some(label)
}

fn exposed_slot_bindings(tag: &MarkupTag<'_>) -> Option<BTreeSet<String>> {
    // Named slots and default fallback rendering do not establish projection.
    if !tag.self_closing {
        return None;
    }
    let mut exposed = BTreeSet::new();
    for attr in attributes(tag.raw) {
        if !attr.dynamic || attr.name != attr.value || !identifier(attr.name) {
            return None;
        }
        exposed.insert(attr.name.to_owned());
    }
    Some(exposed)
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
    let target = match target.value.split_once("||") {
        Some((prop, fallback)) if fallback.trim() == "undefined" => prop.trim(),
        None => target.value,
        _ => return None,
    };
    let target_binding = interpolation(target).map_or(target, |(_, binding, _)| binding);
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
        let (prefix, binding, suffix) = interpolation(target)?;
        if !bindings.constants.contains(binding) {
            return None;
        }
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

fn native_element(name: &str) -> bool {
    !name.contains([':', '.', '-']) && !name.bytes().any(|byte| byte.is_ascii_uppercase())
}

fn label_text<'a>(
    tags: &mut MarkupTagScanner<'a>,
    markup: &'a str,
    label: &MarkupTag<'_>,
) -> Option<(&'a str, usize)> {
    let next = tags.next()?;
    let (text, close) = if next.name == "slot"
        && !next.closing
        && !next.self_closing
        && markup[label.end..next.start].trim().is_empty()
        && attributes(next.raw).count() == 1
        && attributes(next.raw)
            .any(|attr| attr.name == "name" && !attr.dynamic && !attr.value.is_empty())
    {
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
        (&markup[label.end..next.start], next)
    };
    if !close.closing || close.name != "label" {
        return None;
    }
    let prop = text.trim().strip_prefix('{')?.strip_suffix('}')?.trim();
    identifier(prop).then_some((prop, close.end))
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

fn projected_input(
    markup: &str,
    wrapper: &MarkupTag<'_>,
    contract: &LabelContract,
    scopes: &TemplateScopes<'_>,
    contents: Option<&BTreeMap<&str, Rc<ContentContract>>>,
) -> Option<usize> {
    projected_control(markup, wrapper, contract, scopes, None, contents)
}

fn projected_control(
    markup: &str,
    wrapper: &MarkupTag<'_>,
    contract: &LabelContract,
    scopes: &TemplateScopes<'_>,
    delegated: Option<(usize, &SvelteAttribute<'_>)>,
    contents: Option<&BTreeMap<&str, Rc<ContentContract>>>,
) -> Option<usize> {
    if overrides(wrapper.raw, &["render", "slot"]) {
        return None;
    }
    let text = attributes(wrapper.raw).find(|attr| attr.name == contract.text_prop)?;
    if text.value.trim().is_empty() || text.dynamic && empty_text_expression(text.value) {
        return None;
    }
    let mut tags = MarkupTagScanner::svelte(markup);
    tags.cursor = wrapper.end;
    let mut input = None;
    for tag in tags {
        if tag.closing && tag.name == wrapper.name {
            let control = input?;
            // Dynamic rendering and repeated controls are not one proven projected input.
            update_blocks(&markup[wrapper.end..tag.start], &mut Vec::new())?;
            return Some(control);
        }
        if !tag.closing {
            let delegated_id = delegated.filter(|(offset, _)| *offset == tag.start);
            let native = native_element(tag.name);
            let known_content = !native
                && delegated_id.is_none()
                && contents
                    .and_then(|bindings| bindings.get(tag.name))
                    .is_some_and(|content| {
                        !scopes.shadows(tag.name, tag.start) && content.accepts(&tag)
                    });
            if (!native && delegated_id.is_none() && !known_content)
                || matches!(tag.name, "template" | "slot")
                || attributes(tag.raw).any(|attr| attr.name == "slot")
            {
                return None;
            }
            if tag.name == "input" || delegated_id.is_some() {
                let native_id = attributes(tag.raw).find(|attr| attr.name == "id");
                let id = delegated_id.map(|(_, id)| id).or(native_id.as_ref())?;
                if input.is_some()
                    || overrides(tag.raw, &[])
                    || !scopes.rendered_together(wrapper.start, tag.start)
                    || !id.dynamic && contract.literal_ids.contains(id.value)
                    || !target_matches(wrapper, contract, id, scopes, tag.start)
                {
                    return None;
                }
                input = Some(tag.start);
            } else if attributes(tag.raw).any(|id| {
                id.name == "id" && target_matches(wrapper, contract, &id, scopes, tag.start)
            }) {
                // A duplicate target on any element makes the projected association ambiguous.
                return None;
            }
        }
    }
    None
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

fn same_target(left: &SvelteAttribute<'_>, right: &SvelteAttribute<'_>) -> bool {
    left.dynamic == right.dynamic && left.value == right.value
}

fn target_matches(
    wrapper: &MarkupTag<'_>,
    contract: &LabelContract,
    id: &SvelteAttribute<'_>,
    scopes: &TemplateScopes<'_>,
    offset: usize,
) -> bool {
    match &contract.target {
        LabelTarget::Prop(prop) => attributes(wrapper.raw)
            .find(|attr| attr.name == prop.as_str())
            .is_some_and(|target| {
                !target.value.is_empty()
                    && if target.dynamic {
                        identifier(target.value) && !scopes.shadows(target.value, offset)
                    } else {
                        !target.value.contains('{')
                    }
                    && same_target(&target, id)
            }),
        LabelTarget::Slot {
            binding,
            prefix,
            suffix,
        } => {
            let Some(local) = attributes(wrapper.raw)
                .find_map(|attr| {
                    let exported = attr.name.strip_prefix("let:")?;
                    (exported == binding.as_str()).then_some(if attr.value.is_empty() {
                        exported
                    } else {
                        attr.value
                    })
                })
                .filter(|local| identifier(local))
            else {
                return false;
            };
            id.dynamic
                && interpolation(id.value).is_some_and(|(start, name, end)| {
                    start == prefix.as_str()
                        && end == suffix.as_str()
                        && name == local
                        && !scopes.shadows.iter().any(|(range, names)| {
                            range.start > wrapper.end
                                && range.contains(&offset)
                                && contains_identifier(names, local)
                        })
                })
        }
    }
}

static STRING_PROP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\b(export)\s+let\s+([A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*(?:""|'')\s*;"#)
        .unwrap()
});
static CONST_BINDING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bconst\s+([A-Za-z_$][\w$]*)\s*=").unwrap());
