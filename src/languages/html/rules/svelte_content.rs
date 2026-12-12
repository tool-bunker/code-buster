use super::super::delegated::public_default;
use super::super::{empty_tag_end, native_void};
use super::{
    MarkupTag, MarkupTagScanner, attributes, identifier, mask_html_comments, mask_html_raw_text,
    native_element, update_blocks,
};

#[derive(Default)]
pub(super) struct ContentContract {
    default_slot: bool,
    element: Option<(String, String)>,
}

impl ContentContract {
    pub(super) fn from_source(source: &str) -> Option<Self> {
        let comments = mask_html_comments(source);
        let markup = mask_html_raw_text(&comments);
        let mut contract = Self::default();
        let mut blocks = Vec::new();
        let mut after = 0;
        let mut foreign_content = false;
        let mut tags = MarkupTagScanner::svelte(&markup);
        while let Some(tag) = tags.next() {
            update_blocks(&markup[after..tag.start], &mut blocks)?;
            after = tag.end;
            if tag.closing {
                continue;
            }
            if !content_tag(&tag) {
                return None;
            }
            match tag.name {
                "slot" => after = contract.record_slot(&tag, &mut tags, !blocks.is_empty())?,
                "svelte:element" => contract.record_element(&comments, &markup, &tag)?,
                "svg" | "math" => foreign_content = true,
                _ => {}
            }
        }
        update_blocks(&markup[after..], &mut blocks)?;
        (blocks.is_empty() && !(foreign_content && contract.default_slot)).then_some(contract)
    }

    fn record_slot<'a>(
        &mut self,
        tag: &MarkupTag<'a>,
        tags: &mut MarkupTagScanner<'a>,
        in_block: bool,
    ) -> Option<usize> {
        let mut attrs = attributes(tag.raw);
        let default = match (attrs.next(), attrs.next()) {
            (None, None) => true,
            (Some(attr), None)
                if attr.name == "name" && !attr.dynamic && !attr.value.is_empty() =>
            {
                false
            }
            _ => return None,
        };
        let end = empty_tag_end(tags, tag)?;
        if default && (self.default_slot || in_block) {
            return None;
        }
        self.default_slot |= default;
        Some(end)
    }

    fn record_element(&mut self, source: &str, markup: &str, tag: &MarkupTag<'_>) -> Option<()> {
        if self.element.is_some() {
            return None;
        }
        let element = attributes(tag.raw).find(|attr| attr.name == "this")?;
        if !element.dynamic || !identifier(element.value) {
            return None;
        }
        let default = public_default(source, markup, element.value)??;
        if !native_container(default) {
            return None;
        }
        self.element = Some((element.value.to_owned(), default.to_owned()));
        Some(())
    }

    pub(super) fn accepts(&self, call: &MarkupTag<'_>) -> bool {
        if !self.default_slot && !call.self_closing {
            return false;
        }
        let mut element = None;
        for attr in attributes(call.raw) {
            if matches!(attr.name, "..." | "id" | "for" | "render" | "slot" | "is") {
                return false;
            }
            let Some((prop, _)) = &self.element else {
                continue;
            };
            if attr.name.strip_prefix("bind:") == Some(prop.as_str()) {
                return false;
            }
            if attr.name == prop {
                if attr.dynamic || element.is_some() {
                    return false;
                }
                element = Some(attr.value);
            }
        }
        self.element
            .as_ref()
            .is_none_or(|(_, default)| native_container(element.unwrap_or(default)))
    }
}

fn content_tag(tag: &MarkupTag<'_>) -> bool {
    (native_element(tag.name) || tag.name == "svelte:element")
        && !(labelable_element(tag.name)
            || matches!(tag.name, "label" | "template")
            || attributes(tag.raw).any(|attr| {
                matches!(attr.name, "..." | "render" | "slot")
                    || ["id", "for", "is"]
                        .iter()
                        .any(|name| attr.name.eq_ignore_ascii_case(name))
                    || attr.name.starts_with("use:")
            }))
}

fn native_container(name: &str) -> bool {
    name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        && !(native_void(name)
            || labelable_element(name)
            || matches!(
                name,
                "svg" | "math" | "script" | "style" | "slot" | "template" | "label"
            ))
}

fn labelable_element(name: &str) -> bool {
    matches!(
        name,
        "button" | "input" | "meter" | "output" | "progress" | "select" | "textarea"
    )
}
