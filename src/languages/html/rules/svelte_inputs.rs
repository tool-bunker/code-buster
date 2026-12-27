use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    LabelIndex, MarkupTag, MarkupTagScanner, SCRIPT_CLOSE, attribute, input_does_not_require_label,
    is_void_html_element, line_at,
};
use crate::languages::functions::{
    javascript_braced_expression_end, mask_javascript_strings_and_comments,
};

#[path = "svelte_attributes.rs"]
mod attributes;
pub(super) use attributes::input_has_title;
use attributes::{
    SvelteAttribute, attributes, literal_title_expression, overrides, title_supplies_name,
};
#[path = "svelte_scopes.rs"]
mod scopes;
use scopes::{TemplateScopes, template_expressions};
#[path = "svelte_sdk.rs"]
mod sdk;
use sdk::SdkBindings;
#[path = "svelte_imports.rs"]
mod imports;
pub(super) use imports::ComponentResolver;
#[path = "svelte_delegated.rs"]
mod delegated;
#[path = "svelte_props.rs"]
mod props;
#[path = "svelte_wrappers.rs"]
mod wrappers;
pub(super) use wrappers::ProjectLabels;

pub(super) fn unlabelled_lines(
    path: &str,
    source: &str,
    markup: &str,
    project_labels: &ProjectLabels<'_>,
) -> BTreeSet<usize> {
    let bindings = SdkBindings::from_component(source, markup);
    let scopes = if bindings.is_empty() && !project_labels.has_bindings(path) {
        TemplateScopes::default()
    } else {
        TemplateScopes::new(markup)
    };
    let mut projected = project_labels.labelled_inputs(path, markup, &scopes);
    projected.extend(project_labels.delegated_inputs(path));
    let mut labels = LabelAssociations {
        projected,
        ..LabelAssociations::default()
    };
    let mut findings = BTreeSet::new();
    let mut pending = Vec::new();
    for tag in MarkupTagScanner::svelte(markup) {
        let Some(kind) = labels.visit_tag(markup, &tag, &bindings, &scopes) else {
            continue;
        };
        match InputName::for_tag(&tag, markup, &labels, kind) {
            InputName::Proven | InputName::Opaque => {}
            InputName::PendingTarget => pending.push((tag.start, tag.raw)),
            InputName::Missing => {
                findings.insert(line_at(markup, tag.start));
            }
        }
    }
    // Explicit labels can follow the control; only unresolved IDs need a second look.
    findings.extend(
        pending
            .into_iter()
            .filter(|(_, raw)| !labels.labels_tag(raw))
            .map(|(start, _)| line_at(markup, start)),
    );
    findings
}

#[derive(Default)]
struct LabelAssociations<'a> {
    explicit: LabelIndex<'a>,
    depth: usize,
    implicit: Option<usize>,
    projected: BTreeSet<usize>,
    field_input: Option<usize>,
}

impl<'a> LabelAssociations<'a> {
    fn visit_tag(
        &mut self,
        markup: &str,
        tag: &MarkupTag<'a>,
        bindings: &SdkBindings<'_>,
        scopes: &TemplateScopes<'_>,
    ) -> Option<InputKind> {
        if tag.name == "label" {
            self.visit_label(tag);
            return None;
        }
        if tag.closing {
            return None;
        }
        if bindings.is_field(tag.name) {
            if !scopes.shadows(tag.name, tag.start) {
                self.field_input = bindings.labelled_field_input(markup, tag, scopes);
            }
            return None;
        }
        let kind = bindings.input_kind(tag.name)?;
        (!self.covers(tag.start)
            && !scopes.shadows(tag.name, tag.start)
            && !input_does_not_require_label(tag.raw))
        .then_some(kind)
    }

    fn covers(&self, at: usize) -> bool {
        self.implicit.is_some() || self.field_input == Some(at) || self.projected.contains(&at)
    }

    fn visit_label(&mut self, tag: &MarkupTag<'a>) {
        if tag.closing {
            if self.implicit == Some(self.depth) {
                self.implicit = None;
            }
            self.depth = self.depth.saturating_sub(1);
            return;
        }
        let mut has_for = false;
        for attr in attributes(tag.raw).filter(|attr| attr.name == "for") {
            has_for = true;
            if !attr.value.is_empty() {
                if attr.dynamic {
                    self.explicit.bound_targets.insert(attr.value);
                } else {
                    self.explicit.targets.insert(attr.value);
                }
            }
        }
        if !tag.self_closing {
            self.depth += 1;
            if !has_for && self.implicit.is_none() {
                self.implicit = Some(self.depth);
            }
        }
    }

    fn matches_id(&self, attr: &SvelteAttribute<'_>) -> bool {
        if attr.dynamic {
            self.explicit.bound_targets.contains(attr.value)
        } else {
            self.explicit.targets.contains(attr.value)
        }
    }

    fn labels_tag(&self, tag: &str) -> bool {
        !(self.explicit.targets.is_empty() && self.explicit.bound_targets.is_empty())
            && attributes(tag).any(|attr| attr.name == "id" && self.matches_id(&attr))
    }
}

enum InputKind {
    Native,
    Sdk,
}

impl InputKind {
    fn opaque_attribute(&self, name: &str) -> bool {
        name == "..." || matches!(self, Self::Sdk) && name == "render"
    }
}

enum InputName {
    Proven,
    Opaque,
    PendingTarget,
    Missing,
}

impl InputName {
    fn for_tag(
        tag: &MarkupTag<'_>,
        markup: &str,
        labels: &LabelAssociations<'_>,
        kind: InputKind,
    ) -> Self {
        let evidence = Self::from_attributes(tag.raw, labels, &kind);
        if matches!(evidence, Self::Missing | Self::PendingTarget)
            && matches!(kind, InputKind::Sdk)
            && custom_render_snippet(markup, tag)
        {
            Self::Opaque
        } else {
            evidence
        }
    }

    fn from_attributes(tag: &str, labels: &LabelAssociations<'_>, kind: &InputKind) -> Self {
        let mut title = None;
        let mut duplicate_title = false;
        let mut evidence = Self::Missing;
        for attr in attributes(tag) {
            match attr.name {
                "id" if labels.matches_id(&attr) => return Self::Proven,
                "id" if !attr.value.is_empty() => evidence = Self::PendingTarget,
                "title" => duplicate_title |= title.replace(attr).is_some(),
                name if kind.opaque_attribute(name) => return Self::Opaque,
                _ => {}
            }
        }
        title
            .filter(|attr| !duplicate_title && title_supplies_name(*attr, true))
            .map_or(evidence, |_| Self::Proven)
    }
}

fn binding_names(specifier: &str) -> Option<(&str, &str)> {
    let mut words = specifier.split_ascii_whitespace();
    let symbol = words.next()?;
    let local = match (words.next(), words.next(), words.next()) {
        (None, None, None) => symbol,
        (Some("as"), Some(alias), None) => alias,
        _ => return None,
    };
    Some((symbol, local))
}

static SCRIPT_BINDING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:let|const|var|function|class)\s+([^=;(\n]+)|\bimport\s+([^;]+)").unwrap()
});

fn contains_identifier(source: &str, name: &str) -> bool {
    source
        .split(|character: char| !character.is_alphanumeric() && !matches!(character, '_' | '$'))
        .any(|identifier| identifier == name)
}

fn native_void(name: &str) -> bool {
    !name.bytes().any(|byte| byte.is_ascii_uppercase()) && is_void_html_element(name)
}

fn script_body<'a>(source: &'a str, tag: &MarkupTag<'_>) -> Option<&'a str> {
    let tail = &source[tag.end..];
    Some(&tail[..SCRIPT_CLOSE.find(tail)?.start()])
}

fn module_script(tag: &MarkupTag<'_>) -> bool {
    attributes(tag.raw)
        .any(|attr| attr.name == "module" || attr.name == "context" && attr.value == "module")
}

pub(super) fn top_level_scripts<'a, 'markup>(
    source: &'a str,
    markup: &'markup str,
) -> impl Iterator<Item = (MarkupTag<'markup>, &'a str)> {
    let mut ancestors = Vec::new();
    MarkupTagScanner::svelte(markup).filter_map(move |tag| {
        if tag.closing {
            if let Some(index) = ancestors.iter().rposition(|name| *name == tag.name) {
                ancestors.truncate(index);
            }
            return None;
        }
        let script = if tag.name == "script" && ancestors.is_empty() {
            Some(script_body(source, &tag)?)
        } else {
            None
        };
        if !tag.self_closing && !native_void(tag.name) {
            ancestors.push(tag.name);
        }
        script.map(|script| (tag, script))
    })
}

pub(super) fn expression_end(source: &str, start: usize) -> Option<usize> {
    let first_slash_is_directive = source
        .get(start..)
        .and_then(|expression| expression.strip_prefix("{/"))
        .is_some_and(svelte_block_close);
    javascript_braced_expression_end(source, start, first_slash_is_directive)
}

fn svelte_block_close(after_slash: &str) -> bool {
    matches!(
        after_slash
            .split(|character: char| character.is_ascii_whitespace() || character == '}')
            .next(),
        Some("if" | "each" | "await" | "key" | "snippet")
    )
}

fn custom_render_snippet(markup: &str, tag: &MarkupTag<'_>) -> bool {
    if !tag.self_closing {
        let mut tags = MarkupTagScanner::svelte(markup);
        tags.cursor = tag.end;
        if let Some(close) = tags.find(|next| next.closing && next.name == tag.name) {
            return has_render_snippet(&markup[tag.end..close.start]);
        }
    }
    false
}

fn label_is_hidden(tag: &str) -> bool {
    attributes(tag).any(|attr| match attr.name {
        "hidden" => !attr.dynamic || attr.value != "false",
        "aria-hidden" => attr.value != "false" && (attr.dynamic || attr.value == "true"),
        "style" if !attr.dynamic => attr.value.split(';').any(|declaration| {
            declaration
                .split_once(':')
                .is_some_and(|(property, value)| hidden_style(property.trim(), value.trim()))
        }),
        "style:display" | "style:visibility" => {
            attr.dynamic || hidden_style(&attr.name[6..], attr.value)
        }
        _ => false,
    })
}

fn hidden_style(property: &str, value: &str) -> bool {
    let value = value.split_ascii_whitespace().next().unwrap_or("");
    property.eq_ignore_ascii_case("display") && value.eq_ignore_ascii_case("none")
        || property.eq_ignore_ascii_case("visibility")
            && (value.eq_ignore_ascii_case("hidden") || value.eq_ignore_ascii_case("collapse"))
}

#[derive(Default)]
struct HiddenAncestors<'a> {
    tags: Vec<&'a str>,
    first_hidden: Option<usize>,
}

impl<'a> HiddenAncestors<'a> {
    fn visit(&mut self, tag: &MarkupTag<'a>, is_hidden: impl FnOnce(&str) -> bool) {
        if tag.closing {
            if let Some(index) = self.tags.iter().rposition(|name| *name == tag.name) {
                if self.first_hidden.is_some_and(|hidden| index <= hidden) {
                    self.first_hidden = None;
                }
                self.tags.truncate(index);
            }
        } else if !tag.self_closing && !native_void(tag.name) {
            if self.first_hidden.is_none() && is_hidden(tag.raw) {
                self.first_hidden = Some(self.tags.len());
            }
            self.tags.push(tag.name);
        }
    }

    fn hidden(&self) -> bool {
        self.first_hidden.is_some()
    }
}

fn label_has_text(markup: &str, include_hidden: bool) -> bool {
    let mut ancestors = HiddenAncestors::default();
    let mut after = 0;
    for tag in MarkupTagScanner::svelte(markup) {
        if !ancestors.hidden() && visible_text(&markup[after..tag.start]) {
            return true;
        }
        if !include_hidden {
            ancestors.visit(&tag, label_is_hidden);
        }
        after = tag.end;
    }
    !ancestors.hidden() && visible_text(&markup[after..])
}

fn visible_text(source: &str) -> bool {
    let mut cursor = 0;
    while let Some(&byte) = source.as_bytes().get(cursor) {
        if byte == b'{' {
            let Some(end) = expression_end(source, cursor) else {
                return false;
            };
            let expression = source[cursor + 1..end - 1].trim();
            if !matches!(
                expression,
                "" | "''" | "\"\"" | "null" | "undefined" | "false"
            ) && !expression.starts_with(['#', ':', '/', '@'])
            {
                return true;
            }
            cursor = end;
        } else if !byte.is_ascii_whitespace() {
            return true;
        } else {
            cursor += 1;
        }
    }
    false
}

fn after_keyword<'a>(source: &'a str, keyword: &str) -> Option<&'a str> {
    source.match_indices(keyword).find_map(|(start, _)| {
        let end = start + keyword.len();
        ((start == 0 || source.as_bytes()[start - 1].is_ascii_whitespace())
            && source
                .as_bytes()
                .get(end)
                .is_some_and(u8::is_ascii_whitespace))
        .then(|| source[end..].trim())
    })
}

fn has_render_snippet(markup: &str) -> bool {
    template_expressions(markup)
        .map_while(Result::ok)
        .any(|expression| {
            after_keyword(expression.trim(), "#snippet").is_some_and(|snippet| {
                snippet
                    .split_once('(')
                    .is_some_and(|(name, _)| name.trim() == "render")
            })
        })
}

fn empty_tag_end(tags: &mut MarkupTagScanner<'_>, open: &MarkupTag<'_>) -> Option<usize> {
    if open.self_closing {
        return Some(open.end);
    }
    let closing = tags.next()?;
    (closing.closing
        && closing.name == open.name
        && tags.source[open.end..closing.start].trim().is_empty())
    .then_some(closing.end)
}

#[derive(Default)]
pub(super) struct SubmitHandlers {
    direct: BTreeSet<String>,
    wrappers: BTreeSet<String>,
}

fn legacy_wrappers(script: &str, code: &str, wrappers: &mut BTreeSet<String>) {
    static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\b(import)\s*\{([^{}]*)\}\s*from\s*["']svelte/legacy["']"#).unwrap()
    });
    for import in IMPORT.captures_iter(script) {
        let (Some(keyword), Some(names)) = (import.get(1), import.get(2)) else {
            continue;
        };
        if &code[keyword.range()] != "import" {
            continue;
        }
        let bindings = &code[names.range()];
        for (symbol, local) in bindings.split(',').filter_map(binding_names) {
            if symbol == "preventDefault" {
                wrappers.insert(local.to_owned());
            }
        }
    }
}

// Require a direct binding and an unconditional first statement on the
// handler's own event parameter. A conditional cancellation can still submit.
pub(super) fn cancelling_handlers(source: &str, markup: &str) -> SubmitHandlers {
    static PARAMETER: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\(\s*([\w$]+)\s*(?::[^,()]+)?\)").unwrap());
    let mut handlers = SubmitHandlers::default();
    for (tag, body) in top_level_scripts(source, markup) {
        if module_script(&tag) || !body.contains("preventDefault") {
            continue;
        }
        let code = mask_javascript_strings_and_comments(body);
        legacy_wrappers(body, &code, &mut handlers.wrappers);
        for function in crate::function_sources::javascript_function_regions(&code) {
            let body = &code[function.body.clone()];
            let header = &code[function.start..function.body.start];
            if (header.starts_with("function ") || header.trim_start().starts_with("const "))
                && PARAMETER
                    .captures(header)
                    .is_some_and(|p| cancels_event(&p[1], body))
            {
                handlers.direct.insert(function.name);
            }
        }
    }
    handlers
}

fn cancels_event(parameter: &str, body: &str) -> bool {
    static CANCEL: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*([\w$]+)\s*\.\s*preventDefault\s*\(\s*\)").unwrap());
    CANCEL.captures(body).is_some_and(|c| &c[1] == parameter)
}

fn cancelling_arrow(value: &str) -> bool {
    static ARROW: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*(?:async\s+)?(?:\(\s*([\w$]+)\s*(?::[^,()]+)?\)|([\w$]+))\s*=>\s*\{?")
            .unwrap()
    });
    if !value.contains("preventDefault") {
        return false;
    }
    let code = mask_javascript_strings_and_comments(value);
    let Some(header) = ARROW.captures(&code) else {
        return false;
    };
    let Some(parameter) = header.get(1).or_else(|| header.get(2)) else {
        return false;
    };
    cancels_event(parameter.as_str(), &code[header[0].len()..])
}

pub(super) fn cancels_submit(tag: &str, handlers: &SubmitHandlers) -> bool {
    attributes(tag).any(|a| {
        let mut parts = a.name.split('|');
        match parts.next() {
            Some("on:submit") if parts.any(|part| part == "preventDefault") => true,
            Some("onsubmit" | "on:submit") if a.dynamic => {
                handlers.direct.contains(a.value.trim())
                    || cancelling_arrow(a.value)
                    || a.value
                        .split_once('(')
                        .is_some_and(|(callee, _)| handlers.wrappers.contains(callee.trim()))
            }
            _ => false,
        }
    })
}
