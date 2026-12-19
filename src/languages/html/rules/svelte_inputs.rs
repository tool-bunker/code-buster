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

#[path = "svelte_imports.rs"]
mod imports;
pub(super) use imports::ComponentResolver;
#[path = "svelte_delegated.rs"]
mod delegated;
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
        if bindings.fields.contains(tag.name) {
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

#[derive(Default)]
struct SdkBindings<'a> {
    fields: BTreeSet<&'a str>,
    labels: BTreeSet<&'a str>,
    inputs: BTreeSet<&'a str>,
}

impl<'a> SdkBindings<'a> {
    fn from_component(source: &'a str, markup: &str) -> Self {
        if !source.contains("@ui-sdk/svelte/") {
            return Self::default();
        }
        let mut module = Self::default();
        let mut instance = Self::default();
        let mut instance_scripts = Vec::new();
        for (tag, body) in top_level_scripts(source, markup) {
            if attributes(tag.raw).any(|attr| attr.name == "module")
                || attribute(tag.raw, "context") == "module"
            {
                module.add_imports(body);
            } else {
                instance_scripts.push(body);
                instance.add_imports(body);
            }
        }
        for script in instance_scripts {
            if module.is_empty() {
                break;
            }
            let active = mask_javascript_strings_and_comments(script);
            for binding in SCRIPT_BINDING.captures_iter(&active) {
                let Some(names) = binding.get(1).or_else(|| binding.get(2)) else {
                    continue;
                };
                let names = names.as_str();
                for names_in_role in [&mut module.fields, &mut module.labels, &mut module.inputs] {
                    names_in_role.retain(|name| !contains_identifier(names, name));
                }
            }
        }
        module.fields.extend(instance.fields);
        module.labels.extend(instance.labels);
        module.inputs.extend(instance.inputs);
        module
    }

    fn add_imports(&mut self, script: &'a str) {
        if !script.contains("@ui-sdk/svelte/") {
            return;
        }
        let active = mask_javascript_strings_and_comments(script);
        for import in SDK_IMPORT.captures_iter(script) {
            let (Some(keyword), Some(specifiers), Some(package)) = (
                import.name("keyword"),
                import.name("specifiers"),
                import.name("double").or_else(|| import.name("single")),
            ) else {
                continue;
            };
            if &active[keyword.range()] == "import" {
                self.add_named_bindings(script, &active, specifiers.range(), package.as_str());
            }
        }
    }

    fn add_named_bindings(
        &mut self,
        script: &'a str,
        active: &str,
        specifiers: std::ops::Range<usize>,
        package: &str,
    ) {
        let mut offset = specifiers.start;
        for specifier in active[specifiers].split(',') {
            if let Some((symbol, local)) = binding_names(specifier) {
                let end = offset + specifier.trim_end().len();
                self.add_binding(package, symbol, &script[end - local.len()..end]);
            }
            offset += specifier.len() + 1;
        }
    }

    fn add_binding(&mut self, package: &str, symbol: &str, local: &'a str) {
        if !local.chars().next().is_some_and(char::is_uppercase) {
            return;
        }
        match (package, symbol) {
            ("field", "Field") => self.fields.insert(local),
            ("field", "FieldLabel") => self.labels.insert(local),
            ("input", "Input") => self.inputs.insert(local),
            _ => false,
        };
    }

    fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.labels.is_empty() && self.inputs.is_empty()
    }

    fn input_kind(&self, name: &str) -> Option<InputKind> {
        if name == "input" {
            Some(InputKind::Native)
        } else {
            self.inputs.contains(name).then_some(InputKind::Sdk)
        }
    }

    fn labelled_field_input(
        &self,
        markup: &str,
        field: &MarkupTag<'_>,
        scopes: &TemplateScopes<'_>,
    ) -> Option<usize> {
        if field.self_closing || self.labels.is_empty() || self.inputs.is_empty() {
            return None;
        }
        let mut tags = MarkupTagScanner::svelte(markup);
        tags.cursor = field.end;
        let first = adjacent_tag(&mut tags, field.end)?;
        let input = if self.labels.contains(first.name) {
            let after_label = self.label_end(&mut tags, &first, scopes)?;
            let input = adjacent_tag(&mut tags, after_label)?;
            empty_tag_end(&mut tags, &input)?;
            input
        } else {
            let after_input = empty_tag_end(&mut tags, &first)?;
            let label = adjacent_tag(&mut tags, after_input)?;
            self.label_end(&mut tags, &label, scopes)?;
            first
        };
        if !self.inputs.contains(input.name)
            || scopes.shadows(input.name, input.start)
            || overrides(input.raw, &["render"])
        {
            return None;
        }
        self.closes_field_with_no_other_input(tags, field.name)
            .then_some(input.start)
    }

    fn label_end(
        &self,
        tags: &mut MarkupTagScanner<'_>,
        label: &MarkupTag<'_>,
        scopes: &TemplateScopes<'_>,
    ) -> Option<usize> {
        if !self.labels.contains(label.name)
            || scopes.shadows(label.name, label.start)
            || label.self_closing
            || overrides(label.raw, &["render"])
        {
            return None;
        }
        let markup = tags.source;
        let close = tags
            .find(|tag| {
                tag.name == label.name
                    || self.fields.contains(tag.name)
                    || self.input_kind(tag.name).is_some()
            })
            .filter(|tag| tag.closing && tag.name == label.name)?;
        let body = &markup[label.end..close.start];
        // Explicit aria-labelledby references include hidden label subtrees.
        (!body.contains("{#") && label_has_text(body, label_is_hidden(label.raw)))
            .then_some(close.end)
    }

    fn closes_field_with_no_other_input(
        &self,
        tags: MarkupTagScanner<'_>,
        field_name: &str,
    ) -> bool {
        for tag in tags {
            if self.fields.contains(tag.name) {
                return tag.closing && tag.name == field_name;
            }
            if !tag.closing
                && (self.input_kind(tag.name).is_some() || self.labels.contains(tag.name))
            {
                return false;
            }
        }
        false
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

fn adjacent_tag<'a>(tags: &mut MarkupTagScanner<'a>, after: usize) -> Option<MarkupTag<'a>> {
    let tag = tags.next()?;
    (!tag.closing && tags.source[after..tag.start].trim().is_empty()).then_some(tag)
}

static SDK_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\b(?P<keyword>import)\s*\{(?P<specifiers>[^{}]*)\}\s*from\s*(?:"@ui-sdk/svelte/(?P<double>field|input)"|'@ui-sdk/svelte/(?P<single>field|input)')"#)
        .unwrap()
});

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

struct TemplateScope<'a> {
    name: &'a str,
    start: usize,
    bindings: Vec<&'a str>,
    branch: Option<ConditionalBranch<'a>>,
}

#[derive(Clone, Copy)]
struct ConditionalBranch<'a> {
    group: usize,
    condition: Option<&'a str>,
}

struct RenderRegion<'a> {
    range: std::ops::Range<usize>,
    unproven: bool,
    branch: Option<ConditionalBranch<'a>>,
}

#[derive(Default)]
struct TemplateScopes<'a> {
    shadows: Vec<(std::ops::Range<usize>, &'a str)>,
    render_regions: Vec<RenderRegion<'a>>,
}

impl<'a> TemplateScopes<'a> {
    fn new(markup: &'a str) -> Self {
        let mut result = Self::default();
        let mut stack = Vec::new();
        for token in template_tokens(markup) {
            match token {
                Ok(TemplateToken::Tag(tag)) => result.record_tag(&tag, &mut stack),
                Ok(TemplateToken::Expression { source, span }) => {
                    result.record_expression(source.trim(), span, markup.len(), &mut stack);
                }
                Err(()) => break,
            }
        }
        result.finish(&mut stack, 0, markup.len());
        result
    }

    fn record_tag(&mut self, tag: &MarkupTag<'a>, stack: &mut Vec<TemplateScope<'a>>) {
        if tag.closing {
            self.close(stack, tag.name, tag.start);
        } else if !tag.self_closing && !native_void(tag.name) {
            stack.push(TemplateScope {
                name: tag.name,
                start: tag.end,
                branch: None,
                bindings: attributes(tag.raw)
                    .filter(|attr| attr.name.starts_with("let:"))
                    .map(|attr| {
                        if attr.value.is_empty() {
                            &attr.name[4..]
                        } else {
                            attr.value
                        }
                    })
                    .collect(),
            });
        }
    }

    fn record_expression(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        length: usize,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        if expression.starts_with('#') {
            self.open_block(expression, span, length, stack);
        } else if let Some(name) = expression.strip_prefix('/') {
            if let Some(index) = stack
                .iter()
                .rposition(|scope| scope.name.strip_prefix('#') == Some(name.trim()))
            {
                self.finish(stack, index, span.start);
            }
        } else if expression.starts_with(':') {
            self.switch_branch(expression, span, stack);
        } else if let Some(binding) = expression.strip_prefix("@const ") {
            let names = binding.split_once('=').map_or(binding, |(names, _)| names);
            self.bind_name(stack, names, length);
        }
    }

    fn open_block(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        length: usize,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        // The dispatcher has established the leading ASCII '#'.
        let block = &expression[1..];
        let name = block.split_ascii_whitespace().next().unwrap_or("");
        let bindings = match name {
            "each" => after_keyword(block, "as"),
            "snippet" => block.split_once('(').map(|(_, names)| names),
            "await" => after_keyword(block, "then"),
            _ => None,
        };
        if name == "snippet"
            && let Some((declaration, _)) = block[name.len()..].split_once('(')
        {
            self.bind_name(stack, declaration.trim(), length);
        }
        stack.push(TemplateScope {
            name: &expression[..name.len() + 1],
            start: span.end,
            branch: (name == "if").then(|| ConditionalBranch {
                group: span.start,
                condition: Some(block[name.len()..].trim()),
            }),
            bindings: bindings.into_iter().collect(),
        });
    }

    fn switch_branch(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        let Some(index) = stack.iter().rposition(|scope| scope.name.starts_with('#')) else {
            return;
        };
        let name = stack[index].name;
        let branch = stack[index].branch.map(|branch| ConditionalBranch {
            group: branch.group,
            condition: expression
                .strip_prefix(":else")
                .map(str::trim_start)
                .and_then(|tail| tail.strip_prefix("if"))
                .map(str::trim),
        });
        self.finish(stack, index, span.start);
        let bindings =
            after_keyword(expression, ":then").or_else(|| after_keyword(expression, ":catch"));
        stack.push(TemplateScope {
            name,
            start: span.end,
            branch,
            bindings: bindings.into_iter().collect(),
        });
    }

    fn bind_name(&mut self, stack: &mut [TemplateScope<'a>], names: &'a str, length: usize) {
        if let Some(scope) = stack.last_mut() {
            scope.bindings.push(names);
        } else {
            self.shadows.push((0..length, names));
        }
    }

    fn close(&mut self, stack: &mut Vec<TemplateScope<'a>>, name: &str, end: usize) {
        if let Some(index) = stack.iter().rposition(|scope| scope.name == name) {
            self.finish(stack, index, end);
        }
    }

    fn finish(&mut self, stack: &mut Vec<TemplateScope<'a>>, index: usize, end: usize) {
        for scope in stack.drain(index..) {
            if scope.name.starts_with('#') {
                self.render_regions.push(RenderRegion {
                    range: scope.start..end,
                    unproven: matches!(scope.name, "#each" | "#snippet"),
                    branch: scope.branch,
                });
            }
            self.shadows.extend(
                scope
                    .bindings
                    .into_iter()
                    .map(|names| (scope.start..end, names)),
            );
        }
    }

    fn shadows(&self, name: &str, offset: usize) -> bool {
        self.shadows
            .iter()
            .any(|(range, bindings)| range.contains(&offset) && contains_identifier(bindings, name))
    }

    fn rendered_together(&self, label: usize, control: usize) -> bool {
        self.render_regions.iter().all(|region| {
            !(region.unproven && (region.range.contains(&label) || region.range.contains(&control)))
                && (!region.range.contains(&label) || region.range.contains(&control))
        })
    }

    fn exclusive(&self, left: usize, right: usize) -> bool {
        self.render_regions
            .iter()
            .filter(|region| region.range.contains(&left))
            .filter_map(|region| {
                region
                    .branch
                    .map(|branch| (branch.group, region.range.start))
            })
            .any(|(group, start)| {
                self.render_regions.iter().any(|region| {
                    region.range.contains(&right)
                        && region.range.start != start
                        && region.branch.is_some_and(|branch| branch.group == group)
                })
            })
    }

    fn conditions(&self, offset: usize) -> impl Iterator<Item = (&'a str, bool, usize)> + '_ {
        self.render_regions
            .iter()
            .filter(move |region| region.range.contains(&offset))
            .filter_map(|region| {
                region
                    .branch
                    .map(|branch| (region.range.start, branch.group))
            })
            .flat_map(move |(start, group)| {
                self.render_regions.iter().filter_map(move |region| {
                    let branch = region.branch?;
                    if branch.group != group || region.range.start > start {
                        return None;
                    }
                    branch.condition.map(|expression| {
                        (
                            expression,
                            region.range.start == start,
                            region.range.start - 1,
                        )
                    })
                })
            })
    }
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

enum TemplateToken<'a> {
    Tag(MarkupTag<'a>),
    Expression {
        source: &'a str,
        span: std::ops::Range<usize>,
    },
}

fn template_tokens(markup: &str) -> impl Iterator<Item = Result<TemplateToken<'_>, ()>> {
    let mut cursor = 0;
    let mut tags = MarkupTagScanner::svelte(markup);
    std::iter::from_fn(move || {
        while let Some(&byte) = markup.as_bytes().get(cursor) {
            match byte {
                b'<' => {
                    tags.cursor = cursor;
                    if let Some(tag) = tags.next().filter(|tag| tag.start == cursor) {
                        cursor = tag.end;
                        return Some(Ok(TemplateToken::Tag(tag)));
                    }
                }
                b'{' => {
                    let start = cursor;
                    let Some(end) = expression_end(markup, start) else {
                        cursor = markup.len();
                        return Some(Err(()));
                    };
                    cursor = end;
                    return Some(Ok(TemplateToken::Expression {
                        source: &markup[start + 1..end - 1],
                        span: start..end,
                    }));
                }
                _ => {}
            }
            cursor += 1;
        }
        None
    })
}

fn template_expressions(markup: &str) -> impl Iterator<Item = Result<&str, ()>> {
    template_tokens(markup).filter_map(|token| match token {
        Ok(TemplateToken::Tag(_)) => None,
        Ok(TemplateToken::Expression { source, .. }) => Some(Ok(source)),
        Err(()) => Some(Err(())),
    })
}

#[derive(Clone, Copy)]
struct SvelteAttribute<'a> {
    name: &'a str,
    value: &'a str,
    dynamic: bool,
}

fn attributes(tag: &str) -> impl Iterator<Item = SvelteAttribute<'_>> {
    let name_end = tag
        .bytes()
        .position(attribute_separator)
        .unwrap_or(tag.len());
    let mut remaining = &tag[name_end..];
    std::iter::from_fn(move || {
        let rest = remaining.trim_ascii_start();
        match rest.as_bytes().first()? {
            b'/' | b'>' => None,
            b'{' => {
                let (value, tail) = braced_attribute(rest)?;
                remaining = tail;
                let name = if value.starts_with("...") {
                    "..."
                } else {
                    value
                };
                Some(SvelteAttribute {
                    name,
                    value,
                    dynamic: true,
                })
            }
            _ => {
                let end = rest
                    .bytes()
                    .position(|byte| byte == b'=' || attribute_separator(byte))
                    .unwrap_or(rest.len());
                let (name, tail) = rest.split_at(end);
                let tail = tail.trim_ascii_start();
                let (value, dynamic, tail) = match tail.strip_prefix('=') {
                    Some(value) => attribute_value(value.trim_ascii_start())?,
                    None => ("", false, tail),
                };
                remaining = tail;
                Some(SvelteAttribute {
                    name,
                    value,
                    dynamic,
                })
            }
        }
    })
}

fn attribute_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || matches!(byte, b'/' | b'>')
}

fn braced_attribute(source: &str) -> Option<(&str, &str)> {
    let end = expression_end(source, 0)?;
    Some((source[1..end - 1].trim(), &source[end..]))
}

fn attribute_value(source: &str) -> Option<(&str, bool, &str)> {
    match source.as_bytes().first() {
        Some(b'{') => {
            let (value, tail) = braced_attribute(source)?;
            Some((value, true, tail))
        }
        Some(&quote @ (b'\'' | b'"')) => {
            let body = &source[1..];
            let (value, tail) = body.split_once(char::from(quote)).unwrap_or((body, ""));
            if value.starts_with('{')
                && let Some((expression, "")) = braced_attribute(value)
            {
                return Some((expression, true, tail));
            }
            Some((value, false, tail))
        }
        _ => {
            let end = source
                .bytes()
                .position(attribute_separator)
                .unwrap_or(source.len());
            Some((&source[..end], false, &source[end..]))
        }
    }
}

pub(super) fn input_has_title(tag: &str, svelte: bool) -> bool {
    let mut titles = attributes(tag).filter(|attribute| {
        if svelte {
            attribute.name == "title"
        } else {
            attribute.name.eq_ignore_ascii_case("title")
        }
    });
    let Some(title) = titles.next() else {
        return false;
    };
    if titles.next().is_some() {
        return false;
    }
    title_supplies_name(title, svelte)
}

fn title_supplies_name(title: SvelteAttribute<'_>, svelte: bool) -> bool {
    match (svelte, title.dynamic) {
        (true, true) => literal_title_has_text(title.value),
        (true, false) => interpolated_title_has_text(title.value).unwrap_or(false),
        (false, true) => false,
        (false, false) => {
            !title.value.contains(['{', '}'])
                && !title.value.contains("<%")
                && title_has_text(title.value, true)
        }
    }
}

fn interpolated_title_has_text(mut rest: &str) -> Option<bool> {
    let mut named = false;
    while let Some(start) = rest.find('{') {
        let end = expression_end(rest, start)?;
        let expression = rest[start + 1..end - 1].trim();
        if expression.starts_with(['#', ':', '/', '@']) {
            return None;
        }
        named = named || title_has_text(&rest[..start], true) || literal_title_has_text(expression);
        rest = &rest[end..];
    }
    Some(named || title_has_text(rest, true))
}

fn literal_title_has_text(expression: &str) -> bool {
    literal_title_expression(expression).is_some_and(|value| title_has_text(value, false))
}

fn literal_title_expression(expression: &str) -> Option<&str> {
    let quote = *expression.as_bytes().first()?;
    if !matches!(quote, b'\'' | b'"' | b'`')
        || expression.len() < 2
        || expression.as_bytes().last() != Some(&quote)
    {
        return None;
    }
    let value = &expression[1..expression.len() - 1];
    (!(value.contains('\\')
        || value.as_bytes().contains(&quote)
        || quote == b'`' && value.contains("${")))
    .then_some(value)
}

fn title_has_text(mut value: &str, references: bool) -> bool {
    while let Some(character) = value.chars().next() {
        if character.is_whitespace() {
            value = &value[character.len_utf8()..];
        } else if references && character == '&' {
            let Some(length) = blank_reference_len(value) else {
                return true;
            };
            value = &value[length..];
        } else {
            return true;
        }
    }
    false
}

fn blank_reference_len(source: &str) -> Option<usize> {
    if let Some(tail) = source.strip_prefix("&nbsp") {
        if tail.starts_with(';') {
            return Some(6);
        }
        if !tail
            .as_bytes()
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'=')
        {
            return Some(5);
        }
    }
    if let Some(number) = source.strip_prefix("&#") {
        let (digits, radix, prefix) = match number.as_bytes().first() {
            Some(b'x' | b'X') => (&number[1..], 16, 3),
            _ => (number, 10, 2),
        };
        let length = digits
            .bytes()
            .take_while(|byte| {
                if radix == 16 {
                    byte.is_ascii_hexdigit()
                } else {
                    byte.is_ascii_digit()
                }
            })
            .count();
        let codepoint = u32::from_str_radix(&digits[..length], radix).ok()?;
        // HTML maps 0x85 to an ellipsis, not Unicode whitespace.
        if codepoint == 0x85 || !char::from_u32(codepoint)?.is_whitespace() {
            return None;
        }
        let end = prefix + length;
        return Some(end + usize::from(source.as_bytes().get(end) == Some(&b';')));
    }
    let (name, _) = source.strip_prefix('&')?.split_once(';')?;
    matches!(
        name,
        "MediumSpace"
            | "NewLine"
            | "NonBreakingSpace"
            | "Tab"
            | "ThickSpace"
            | "ThinSpace"
            | "VeryThinSpace"
            | "emsp13"
            | "emsp14"
            | "emsp"
            | "ensp"
            | "hairsp"
            | "numsp"
            | "puncsp"
            | "thinsp"
    )
    .then_some(name.len() + 2)
}

fn overrides(tag: &str, names: &[&str]) -> bool {
    attributes(tag).any(|attr| attr.name == "..." || names.contains(&attr.name))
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
