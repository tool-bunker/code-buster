use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;

use super::{
    LabelIndex, MarkupTag, MarkupTagScanner, SCRIPT_CLOSE, attribute, input_does_not_require_label,
    is_void_html_element, line_at,
};
use crate::languages::functions::{
    javascript_regex_literal_end_after_token, javascript_token_allows_regex,
    mask_javascript_strings_and_comments,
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
    let scopes = if bindings.fields.is_empty()
        && bindings.labels.is_empty()
        && bindings.inputs.is_empty()
        && !project_labels.has_bindings(path)
    {
        TemplateScopes::default()
    } else {
        TemplateScopes::new(markup)
    };
    let mut projected_labels = project_labels.labelled_inputs(path, markup, &scopes);
    projected_labels.extend(project_labels.delegated_inputs(path));
    let mut labels = LabelIndex::default();
    for tag in MarkupTagScanner::svelte(markup).filter(|tag| !tag.closing && tag.name == "label") {
        for attr in attributes(tag.raw).filter(|attr| attr.name == "for" && !attr.value.is_empty())
        {
            if attr.dynamic {
                labels.bound_targets.insert(attr.value);
            } else {
                labels.targets.insert(attr.value);
            }
        }
    }
    let mut findings = BTreeSet::new();
    let mut labelled_control = None;
    let mut native_labels = Vec::new();
    for tag in MarkupTagScanner::svelte(markup) {
        if tag.name == "label" {
            if tag.closing {
                native_labels.pop();
            } else if !tag.self_closing {
                native_labels.push(!attributes(tag.raw).any(|attr| attr.name == "for"));
            }
        }
        if tag.closing {
            continue;
        }
        if scopes.shadows(tag.name, tag.start) {
            continue;
        }
        if bindings.fields.contains(tag.name) {
            labelled_control = bindings.labelled_field_input(markup, &tag, &scopes);
            continue;
        }
        if !bindings.is_input(tag.name) || labelled_control == Some(tag.start) {
            continue;
        }
        if bindings.inputs.contains(tag.name) && custom_render(markup, &tag) {
            continue;
        }
        let labelled = projected_labels.contains(&tag.start)
            || native_labels.iter().any(|implicit| *implicit)
            || attributes(tag.raw).any(|attr| {
                attr.name == "..."
                    || attr.name == "id"
                        && if attr.dynamic {
                            labels.bound_targets.contains(attr.value)
                        } else {
                            labels.targets.contains(attr.value)
                        }
            });
        if !(labelled || input_does_not_require_label(tag.raw) || input_has_title(tag.raw, true)) {
            findings.insert(line_at(markup, tag.start));
        }
    }
    findings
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
        let mut ancestors = Vec::new();
        for tag in MarkupTagScanner::svelte(markup) {
            if tag.closing {
                if let Some(index) = ancestors.iter().rposition(|name| *name == tag.name) {
                    ancestors.truncate(index);
                }
                continue;
            }
            if tag.name == "script" && ancestors.is_empty() {
                let Some(close) = SCRIPT_CLOSE.find(&source[tag.end..]) else {
                    continue;
                };
                let body = &source[tag.end..tag.end + close.start()];
                if attributes(tag.raw).any(|attr| attr.name == "module")
                    || attribute(tag.raw, "context") == "module"
                {
                    module.add_imports(body);
                } else {
                    instance_scripts.push(body);
                    instance.add_imports(body);
                }
            }
            if !tag.self_closing && !native_void(tag.name) {
                ancestors.push(tag.name);
            }
        }
        for script in instance_scripts {
            let active = mask_javascript_strings_and_comments(script);
            for binding in SCRIPT_BINDING.captures_iter(&active) {
                let Some(names) = binding.get(1).or_else(|| binding.get(2)) else {
                    continue;
                };
                let names = names.as_str();
                module
                    .fields
                    .retain(|name| !contains_identifier(names, name));
                module
                    .labels
                    .retain(|name| !contains_identifier(names, name));
                module
                    .inputs
                    .retain(|name| !contains_identifier(names, name));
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

    fn is_input(&self, name: &str) -> bool {
        name == "input" || self.inputs.contains(name)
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
            empty_control_end(&mut tags, &input)?;
            input
        } else {
            let after_input = empty_control_end(&mut tags, &first)?;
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
        for tag in tags {
            if tag.name == label.name {
                let body = &markup[label.end..tag.start];
                // Explicit aria-labelledby references include hidden label subtrees.
                return (tag.closing
                    && !body.contains("{#")
                    && label_has_text(body, label_is_hidden(label.raw)))
                .then_some(tag.end);
            }
            if self.fields.contains(tag.name) || self.is_input(tag.name) {
                return None;
            }
        }
        None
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
            if !tag.closing && (self.is_input(tag.name) || self.labels.contains(tag.name)) {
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
        let mut cursor = 0;
        while cursor < markup.len() {
            match markup.as_bytes()[cursor] {
                b'<' => {
                    if let Some(end) = result.record_tag(markup, cursor, &mut stack) {
                        cursor = end;
                        continue;
                    }
                }
                b'{' => {
                    let Some(end) = expression_end(markup, cursor) else {
                        break;
                    };
                    let expression = markup[cursor + 1..end - 1].trim();
                    result.record_expression(expression, cursor..end, markup.len(), &mut stack);
                    cursor = end;
                    continue;
                }
                _ => {}
            }
            cursor += 1;
        }
        result.finish(&mut stack, 0, markup.len());
        result
    }

    fn record_tag(
        &mut self,
        markup: &'a str,
        offset: usize,
        stack: &mut Vec<TemplateScope<'a>>,
    ) -> Option<usize> {
        let mut tags = MarkupTagScanner::svelte(markup);
        tags.cursor = offset;
        let tag = tags.next().filter(|tag| tag.start == offset)?;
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
        Some(tag.end)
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
    let bytes = source.as_bytes();
    let mut index = start + 1;
    let mut depth = 1usize;
    let mut templates = Vec::new();
    let mut in_template = false;
    let mut regex_allowed = true;
    while let Some(&byte) = bytes.get(index) {
        if in_template {
            match byte {
                b'\\' => index += 1 + usize::from(index + 1 < bytes.len()),
                b'`' => {
                    depth = templates.pop()?;
                    in_template = false;
                    regex_allowed = false;
                    index += 1;
                }
                b'$' if bytes.get(index + 1) == Some(&b'{') => {
                    depth = 1;
                    in_template = false;
                    regex_allowed = true;
                    index += 2;
                }
                _ => index += 1,
            }
            continue;
        }
        match byte {
            b'`' => {
                templates.push(depth);
                in_template = true;
                index += 1;
                continue;
            }
            b'\'' | b'"' => {
                let quote = byte;
                index += 1;
                while let Some(&byte) = bytes.get(index) {
                    index += 1;
                    if byte == b'\\' {
                        index += usize::from(index < bytes.len());
                    } else if byte == quote {
                        break;
                    }
                }
                regex_allowed = false;
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'*') => {
                index += 2;
                let end = source[index..].find("*/")?;
                index += end + 2;
                continue;
            }
            b'/' if bytes.get(index + 1) == Some(&b'/') => {
                index += source[index..].find('\n')?;
                continue;
            }
            b'/' => {
                let closes_block = index == start + 1
                    && matches!(
                        source[index + 1..]
                            .split(|character: char| character.is_ascii_whitespace()
                                || character == '}')
                            .next(),
                        Some("if" | "each" | "await" | "key" | "snippet")
                    );
                if !closes_block
                    && let Some(end) =
                        javascript_regex_literal_end_after_token(source, index, regex_allowed)
                {
                    index = end;
                    regex_allowed = false;
                    continue;
                }
            }
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    if templates.is_empty() {
                        return Some(index + 1);
                    }
                    in_template = true;
                }
            }
            _ => {}
        }
        if byte.is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let token_start = index;
        index += 1;
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || byte >= 0x80 {
            while bytes.get(index).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || *byte >= 0x80
            }) {
                index += 1;
            }
        } else if matches!(byte, b'+' | b'-') && bytes.get(index) == Some(&byte) {
            index += 1;
        }
        regex_allowed = javascript_token_allows_regex(&source[token_start..index], regex_allowed);
    }
    None
}

struct SvelteAttribute<'a> {
    name: &'a str,
    value: &'a str,
    dynamic: bool,
}

fn attributes(tag: &str) -> impl Iterator<Item = SvelteAttribute<'_>> {
    let mut cursor = tag
        .find(|character: char| character.is_ascii_whitespace() || matches!(character, '/' | '>'))
        .unwrap_or(tag.len());
    std::iter::from_fn(move || {
        let bytes = tag.as_bytes();
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        if matches!(bytes.get(cursor), None | Some(b'/' | b'>')) {
            return None;
        }
        if bytes[cursor] == b'{' {
            let end = expression_end(tag, cursor)?;
            let name = tag[cursor + 1..end - 1].trim();
            cursor = end;
            return Some(SvelteAttribute {
                name: if name.starts_with("...") { "..." } else { name },
                value: name,
                dynamic: true,
            });
        }
        let start = cursor;
        while bytes
            .get(cursor)
            .is_some_and(|byte| !byte.is_ascii_whitespace() && !matches!(byte, b'=' | b'/' | b'>'))
        {
            cursor += 1;
        }
        let name = &tag[start..cursor];
        while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
            cursor += 1;
        }
        let mut value = "";
        let mut dynamic = false;
        if bytes.get(cursor) == Some(&b'=') {
            cursor += 1;
            while bytes.get(cursor).is_some_and(u8::is_ascii_whitespace) {
                cursor += 1;
            }
            let start = cursor;
            match bytes.get(cursor) {
                Some(b'{') => {
                    cursor = expression_end(tag, cursor)?;
                    value = tag[start + 1..cursor - 1].trim();
                    dynamic = true;
                }
                Some(quote @ (b'\'' | b'"')) => {
                    let quote = *quote;
                    cursor += 1;
                    while bytes.get(cursor).is_some_and(|byte| *byte != quote) {
                        cursor += 1;
                    }
                    value = &tag[start + 1..cursor];
                    if value.starts_with('{') && expression_end(value, 0) == Some(value.len()) {
                        value = value[1..value.len() - 1].trim();
                        dynamic = true;
                    }
                    cursor += usize::from(cursor < bytes.len());
                }
                _ => {
                    while bytes.get(cursor).is_some_and(|byte| {
                        !byte.is_ascii_whitespace() && !matches!(byte, b'/' | b'>')
                    }) {
                        cursor += 1;
                    }
                    value = &tag[start..cursor];
                }
            }
        }
        Some(SvelteAttribute {
            name,
            value,
            dynamic,
        })
    })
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
    if title.dynamic {
        return svelte
            && literal_title_expression(title.value)
                .is_some_and(|value| title_has_text(value, false));
    }
    if !svelte {
        return !title.value.contains(['{', '}'])
            && !title.value.contains("<%")
            && title_has_text(title.value, true);
    }
    let mut rest = title.value;
    let mut named = false;
    while let Some(start) = rest.find('{') {
        named |= title_has_text(&rest[..start], true);
        let Some(end) = expression_end(rest, start) else {
            return false;
        };
        let expression = rest[start + 1..end - 1].trim();
        if expression.starts_with(['#', ':', '/', '@']) {
            return false;
        }
        named |=
            literal_title_expression(expression).is_some_and(|value| title_has_text(value, false));
        rest = &rest[end..];
    }
    named || title_has_text(rest, true)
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

fn custom_render(markup: &str, tag: &MarkupTag<'_>) -> bool {
    if overrides(tag.raw, &["render"]) {
        return true;
    }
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
        "style:display" => attr.dynamic || hidden_style("display", attr.value),
        "style:visibility" => attr.dynamic || hidden_style("visibility", attr.value),
        _ => false,
    })
}

fn hidden_style(property: &str, value: &str) -> bool {
    let value = value.split_ascii_whitespace().next().unwrap_or("");
    property.eq_ignore_ascii_case("display") && value.eq_ignore_ascii_case("none")
        || property.eq_ignore_ascii_case("visibility")
            && (value.eq_ignore_ascii_case("hidden") || value.eq_ignore_ascii_case("collapse"))
}

fn label_has_text(markup: &str, include_hidden: bool) -> bool {
    let mut hidden = Vec::new();
    let mut after = 0;
    for tag in MarkupTagScanner::svelte(markup) {
        if (include_hidden || !hidden.iter().any(|(_, hidden)| *hidden))
            && visible_text(&markup[after..tag.start])
        {
            return true;
        }
        if !include_hidden {
            if tag.closing {
                if let Some(index) = hidden.iter().rposition(|(name, _)| *name == tag.name) {
                    hidden.truncate(index);
                }
            } else if !tag.self_closing && !native_void(tag.name) {
                hidden.push((tag.name, label_is_hidden(tag.raw)));
            }
        }
        after = tag.end;
    }
    (include_hidden || !hidden.iter().any(|(_, hidden)| *hidden)) && visible_text(&markup[after..])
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
    let mut cursor = 0;
    while cursor < markup.len() {
        match markup.as_bytes()[cursor] {
            b'<' => {
                let mut tags = MarkupTagScanner::svelte(markup);
                tags.cursor = cursor;
                if let Some(tag) = tags.next().filter(|tag| tag.start == cursor) {
                    cursor = tag.end;
                    continue;
                }
            }
            b'{' => {
                let Some(end) = expression_end(markup, cursor) else {
                    return false;
                };
                let expression = markup[cursor + 1..end - 1].trim();
                if let Some(snippet) = after_keyword(expression, "#snippet") {
                    if snippet
                        .split_once('(')
                        .is_some_and(|(name, _)| name.trim() == "render")
                    {
                        return true;
                    }
                }
                cursor = end;
                continue;
            }
            _ => {}
        }
        cursor += 1;
    }
    false
}

fn empty_control_end(tags: &mut MarkupTagScanner<'_>, control: &MarkupTag<'_>) -> Option<usize> {
    if control.self_closing {
        return Some(control.end);
    }
    let closing = tags.next()?;
    (closing.closing
        && closing.name == control.name
        && tags.source[control.end..closing.start].trim().is_empty())
    .then_some(closing.end)
}
