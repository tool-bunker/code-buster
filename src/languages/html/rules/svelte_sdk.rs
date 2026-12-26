use super::{
    InputKind, MarkupTag, MarkupTagScanner, SCRIPT_BINDING, TemplateScopes, attribute, attributes,
    binding_names, contains_identifier, empty_tag_end, label_has_text, label_is_hidden,
    mask_javascript_strings_and_comments, overrides, top_level_scripts,
};
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

#[derive(Default)]
pub(super) struct SdkBindings<'a> {
    fields: BTreeSet<&'a str>,
    labels: BTreeSet<&'a str>,
    inputs: BTreeSet<&'a str>,
}

impl<'a> SdkBindings<'a> {
    pub(super) fn from_component(source: &'a str, markup: &str) -> Self {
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

    pub(super) fn is_empty(&self) -> bool {
        self.fields.is_empty() && self.labels.is_empty() && self.inputs.is_empty()
    }

    pub(super) fn is_field(&self, name: &str) -> bool {
        self.fields.contains(name)
    }

    pub(super) fn input_kind(&self, name: &str) -> Option<InputKind> {
        if name == "input" {
            Some(InputKind::Native)
        } else {
            self.inputs.contains(name).then_some(InputKind::Sdk)
        }
    }

    pub(super) fn labelled_field_input(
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

fn adjacent_tag<'a>(tags: &mut MarkupTagScanner<'a>, after: usize) -> Option<MarkupTag<'a>> {
    let tag = tags.next()?;
    (!tag.closing && tags.source[after..tag.start].trim().is_empty()).then_some(tag)
}

static SDK_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)\b(?P<keyword>import)\s*\{(?P<specifiers>[^{}]*)\}\s*from\s*(?:"@ui-sdk/svelte/(?P<double>field|input)"|'@ui-sdk/svelte/(?P<single>field|input)')"#)
        .unwrap()
});
