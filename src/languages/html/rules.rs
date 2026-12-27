use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::languages::line_at;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

mod media;
mod templates;
#[cfg(test)]
mod tests;
use media::analyze_media_accessibility;
use templates::{
    has_jekyll_seo_tag_in_head, has_markup_template_in_head, mutually_exclusive,
    template_conditions,
};
mod submit_listeners;
#[cfg(test)]
mod svelte_alias_tests;
#[cfg(test)]
mod svelte_delegated_tests;
mod svelte_inputs;
#[cfg(test)]
mod svelte_label_tests;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let sources = context.sources();
    let mut findings = Vec::new();
    let resolver = svelte_inputs::ComponentResolver::new(context.auxiliary_files());
    let project_labels = svelte_inputs::ProjectLabels::new(sources, &resolver);
    for (path, source) in sources.iter().filter(|(path, _)| is_markup_path(path)) {
        analyze_file(path, source, &project_labels, &mut findings);
    }
    findings
}

fn is_markup_path(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    path.ends_with(".html") || path.ends_with(".htm") || path.ends_with(".svelte")
}

fn analyze_file(
    path: &str,
    source: &str,
    project_labels: &svelte_inputs::ProjectLabels<'_>,
    findings: &mut Vec<Finding>,
) {
    let markup = mask_html_comments(source);
    let active_markup = mask_escaped_markup(&markup);
    let semantic_markup = mask_html_raw_text(&active_markup);
    let is_svelte = path.to_ascii_lowercase().ends_with(".svelte");
    analyze_media_accessibility(path, &semantic_markup, is_svelte, findings);
    let lines = source.split('\n').collect::<Vec<_>>();
    let masked_lines = active_markup.split('\n').collect::<Vec<_>>();
    let input_label_lines = if is_svelte {
        svelte_inputs::unlabelled_lines(path, &active_markup, &semantic_markup, project_labels)
    } else {
        inputs_without_label(&active_markup)
    };

    {
        let mut analyzer = HtmlLineAnalyzer {
            path,
            is_svelte,
            inline_scripts: executable_inline_script_lines(&active_markup),
            blank_targets: blank_targets_without_rel(&active_markup),
            images_without_alt: start_tags_without_attribute(&active_markup, &IMG_TAG, &HAS_ALT),
            inputs_without_label: input_label_lines,
            forms_without_method: forms_without_native_method(
                &active_markup,
                &semantic_markup,
                is_svelte,
            ),
            template_conditions: template_conditions(&lines),
            ids: BTreeMap::new(),
            blank_target_reported: false,
            findings,
        };
        for (index, raw) in lines.iter().enumerate() {
            analyzer.analyze_line(index, raw, masked_lines[index]);
        }
    }

    report_document_findings(path, source, &active_markup, findings);
}

struct HtmlLineAnalyzer<'a> {
    path: &'a str,
    is_svelte: bool,
    inline_scripts: BTreeSet<usize>,
    blank_targets: BTreeSet<usize>,
    images_without_alt: BTreeSet<usize>,
    inputs_without_label: BTreeSet<usize>,
    forms_without_method: BTreeSet<usize>,
    template_conditions: Vec<BTreeSet<String>>,
    ids: BTreeMap<String, Vec<BTreeSet<String>>>,
    blank_target_reported: bool,
    findings: &'a mut Vec<Finding>,
}

impl HtmlLineAnalyzer<'_> {
    fn analyze_line(&mut self, index: usize, raw: &str, masked: &str) {
        let lower = raw.trim().to_ascii_lowercase();
        let active_lower = masked.trim().to_ascii_lowercase();
        let line = index + 1;

        self.report_inline_script(line);
        self.report_inline_event(line, &lower);
        self.report_blank_target(line);
        self.report_missing_alt(line);
        self.report_insecure_resource(line, &active_lower);
        self.track_id(index, line, masked);
        self.report_missing_input_label(line);
        self.report_missing_form_method(line);
    }

    fn report_inline_script(&mut self, line: usize) {
        if !self.is_svelte && self.inline_scripts.contains(&line) {
            self.findings.push(finding(
                "html-inline-script",
                self.path,
                line,
                "inline script block",
            ));
        }
    }

    fn report_inline_event(&mut self, line: usize, lower: &str) {
        if !self.is_svelte && INLINE_EVENT.is_match(lower) {
            self.findings.push(finding(
                "html-inline-event",
                self.path,
                line,
                "inline event handler",
            ));
        }
    }

    fn report_blank_target(&mut self, line: usize) {
        if self.blank_targets.contains(&line) && !self.blank_target_reported {
            self.blank_target_reported = true;
            self.findings.push(finding(
                "html-blank-no-rel",
                self.path,
                line,
                "target blank link lacks rel",
            ));
        }
    }

    fn report_missing_alt(&mut self, line: usize) {
        if self.images_without_alt.contains(&line) {
            self.findings.push(finding(
                "html-img-alt",
                self.path,
                line,
                "image missing alt text",
            ));
        }
    }

    fn report_insecure_resource(&mut self, line: usize, active_lower: &str) {
        if has_insecure_http_resource(active_lower) {
            self.findings.push(finding(
                "html-http-resource",
                self.path,
                line,
                "insecure HTTP resource",
            ));
        }
    }

    fn track_id(&mut self, index: usize, line: usize, masked: &str) {
        let id = attribute(masked, "id");
        if id.is_empty() {
            return;
        }

        let previous = self.ids.entry(id.to_owned()).or_default();
        if previous
            .iter()
            .any(|conditions| !mutually_exclusive(conditions, &self.template_conditions[index]))
        {
            self.findings.push(finding(
                "html-duplicate-id",
                self.path,
                line,
                &format!("duplicate id attribute: {id}"),
            ));
        }
        previous.push(self.template_conditions[index].clone());
    }

    fn report_missing_input_label(&mut self, line: usize) {
        if self.inputs_without_label.contains(&line) {
            self.findings.push(finding(
                "html-input-label",
                self.path,
                line,
                "input lacks obvious label",
            ));
        }
    }

    fn report_missing_form_method(&mut self, line: usize) {
        if self.forms_without_method.contains(&line) {
            self.findings.push(finding(
                "html-form-method",
                self.path,
                line,
                "form has no explicit method",
            ));
        }
    }
}

fn report_document_findings(path: &str, source: &str, markup: &str, findings: &mut Vec<Finding>) {
    let document = markup.to_ascii_lowercase();
    let is_document = HTML_START.is_match(markup);
    let is_javadoc_package = path
        .rsplit(['/', '\\'])
        .next()
        .is_some_and(|name| name.eq_ignore_ascii_case("package.html"));
    if !is_document || is_javadoc_package {
        return;
    }
    let has_templated_head = has_markup_template_in_head(source);
    let has_templated_title = has_templated_head || has_jekyll_seo_tag_in_head(source);
    let has_lang = HTML_WITH_LANG.is_match(markup);
    let has_viewport = has_start_tag_with_attribute_value(markup, &META_TAG, "name", "viewport");
    let is_redirect =
        has_start_tag_with_attribute_value(markup, &META_TAG, "http-equiv", "refresh");
    let has_title = TITLE_CONTENT.is_match(&document);

    if !has_lang {
        findings.push(finding(
            "html-missing-lang",
            path,
            1,
            "html document missing lang",
        ));
    }
    if !has_viewport && !has_templated_head && !is_redirect {
        findings.push(finding(
            "html-missing-viewport",
            path,
            1,
            "missing viewport meta",
        ));
    }
    if !has_title && !has_templated_title {
        findings.push(finding(
            "html-missing-title",
            path,
            1,
            "document missing title",
        ));
    }
}

pub(crate) fn module_scripts(source: &str) -> Vec<String> {
    let markup = mask_html_raw_text(&mask_html_comments(source));
    MarkupTagScanner::new(&markup)
        .filter(|tag| !tag.closing && tag.name.eq_ignore_ascii_case("script"))
        .filter(|tag| attribute(tag.raw, "type").eq_ignore_ascii_case("module"))
        .map(|tag| attribute(tag.raw, "src").to_owned())
        .filter(|src| !src.is_empty())
        .collect()
}

pub(crate) fn component_scripts(source: &str) -> Vec<&str> {
    let markup = mask_html_raw_text(&mask_html_comments(source));
    svelte_inputs::top_level_scripts(source, &markup)
        .map(|(_, script)| script)
        .collect()
}

fn mask_html_comments(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for comment in HTML_COMMENT.find_iter(source) {
        for byte in &mut bytes[comment.start()..comment.end()] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("masked HTML must remain UTF-8")
}

fn mask_escaped_markup(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for escaped in ESCAPED_MARKUP.find_iter(source) {
        for byte in &mut bytes[escaped.start()..escaped.end()] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("masked escaped markup must remain UTF-8")
}
fn mask_html_raw_text(source: &str) -> String {
    let mut bytes = source.as_bytes().to_vec();
    for capture in RAW_TEXT_ELEMENT.captures_iter(source) {
        let Some(content) = capture.get(1) else {
            continue;
        };
        for byte in &mut bytes[content.start()..content.end()] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    String::from_utf8(bytes).expect("masked HTML raw text must remain UTF-8")
}

struct MarkupTag<'a> {
    raw: &'a str,
    name: &'a str,
    start: usize,
    end: usize,
    closing: bool,
    self_closing: bool,
}

struct MarkupTagScanner<'a> {
    source: &'a str,
    bytes: &'a [u8],
    cursor: usize,
    svelte: bool,
}

impl<'a> MarkupTagScanner<'a> {
    fn new(source: &'a str) -> Self {
        Self {
            source,
            bytes: source.as_bytes(),
            cursor: 0,
            svelte: false,
        }
    }

    fn svelte(source: &'a str) -> Self {
        Self {
            svelte: true,
            ..Self::new(source)
        }
    }

    fn tag_end(&self, mut index: usize) -> Option<usize> {
        let mut braces = 0usize;
        while let Some(&byte) = self.bytes.get(index) {
            match byte {
                delimiter @ (b'"' | b'\'' | b'`') => {
                    index = self.quoted_end(index + 1, delimiter)?;
                    continue;
                }
                b'{' if self.svelte => {
                    index = svelte_inputs::expression_end(self.source, index)?;
                    continue;
                }
                b'{' => braces += 1,
                b'}' => braces = braces.saturating_sub(1),
                b'>' if braces == 0 => return Some(index + 1),
                _ => {}
            }
            index += 1;
        }
        None
    }

    fn quoted_end(&self, mut index: usize, delimiter: u8) -> Option<usize> {
        while let Some(&byte) = self.bytes.get(index) {
            match byte {
                b'\\' => index += 2,
                byte if byte == delimiter => return Some(index + 1),
                _ => index += 1,
            }
        }
        None
    }
}

impl<'a> Iterator for MarkupTagScanner<'a> {
    type Item = MarkupTag<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        while self.cursor < self.bytes.len() {
            if self.svelte && self.bytes[self.cursor] == b'{' {
                self.cursor = svelte_inputs::expression_end(self.source, self.cursor)?;
                continue;
            }
            if self.bytes[self.cursor] != b'<' {
                self.cursor += 1;
                continue;
            }
            let start = self.cursor;
            let mut index = start + 1;
            let closing = self.bytes.get(index) == Some(&b'/');
            index += usize::from(closing);
            let name_start = index;
            if !self.bytes.get(index).is_some_and(u8::is_ascii_alphabetic) {
                self.cursor = index.saturating_add(1);
                continue;
            }
            while self.bytes.get(index).is_some_and(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b':' | b'.' | b'_' | b'$')
            }) {
                index += 1;
            }
            let name_end = index;
            let Some(end) = self.tag_end(index) else {
                self.cursor = index;
                continue;
            };
            self.cursor = end;
            let self_closing = self.bytes[start..end - 1]
                .iter()
                .rev()
                .find(|byte| !byte.is_ascii_whitespace())
                == Some(&b'/');
            return Some(MarkupTag {
                raw: &self.source[start..end],
                name: &self.source[name_start..name_end],
                start,
                end,
                closing,
                self_closing,
            });
        }
        None
    }
}

fn is_native_markup_tag(name: &str, expected: &str, is_svelte: bool) -> bool {
    if is_svelte {
        name == expected
    } else {
        name.eq_ignore_ascii_case(expected)
    }
}

fn is_void_html_element(name: &str) -> bool {
    [
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param",
        "source", "track", "wbr",
    ]
    .iter()
    .any(|candidate| name.eq_ignore_ascii_case(candidate))
}

#[derive(Default)]
struct LabelIndex<'a> {
    targets: BTreeSet<&'a str>,
    bound_targets: BTreeSet<&'a str>,
}

fn index_labels(source: &str) -> LabelIndex<'_> {
    let mut index = LabelIndex::default();
    for label in LABEL_TAG.find_iter(source) {
        let tag = label.as_str();
        let target = attribute(tag, "for");
        if !target.is_empty() {
            index.targets.insert(target);
        }
        let bound_target = bound_attribute(tag, "for");
        if !bound_target.is_empty() {
            index.bound_targets.insert(bound_target);
        }
    }
    index
}

fn inputs_without_label(source: &str) -> BTreeSet<usize> {
    let labels = index_labels(source);
    INPUT_TAG
        .find_iter(source)
        .filter_map(|input| {
            qualify_unlabelled_input(source, input.as_str(), input.start(), &labels)
        })
        .map(|offset| line_at(source, offset))
        .collect()
}

fn qualify_unlabelled_input(
    source: &str,
    tag: &str,
    offset: usize,
    labels: &LabelIndex<'_>,
) -> Option<usize> {
    if input_does_not_require_label(tag) || input_has_label(source, tag, offset, labels) {
        return None;
    }
    Some(offset)
}

fn input_does_not_require_label(tag: &str) -> bool {
    let input_type = attribute(tag, "type");
    ["hidden", "submit", "button", "reset"]
        .iter()
        .any(|candidate| input_type.eq_ignore_ascii_case(candidate))
        || HIDDEN_ATTRIBUTE.is_match(tag)
        || input_type.eq_ignore_ascii_case("image") && !attribute(tag, "alt").is_empty()
        || !attribute(tag, "is").is_empty() && !attribute(tag, "label").is_empty()
        || ARIA_LABEL.is_match(tag)
}

fn input_has_label(source: &str, tag: &str, offset: usize, labels: &LabelIndex<'_>) -> bool {
    let id = attribute(tag, "id");
    let bound_id = bound_attribute(tag, "id");
    !id.is_empty() && labels.targets.contains(id)
        || !bound_id.is_empty() && labels.bound_targets.contains(bound_id)
        || is_inside_label(source, offset)
        || svelte_inputs::input_has_title(tag, false)
}

fn is_inside_label(source: &str, offset: usize) -> bool {
    let prefix = &source[..offset];
    let opening = LABEL_TAG
        .find_iter(prefix)
        .last()
        .map_or(usize::MAX, |matched| matched.start());
    let closing = LABEL_CLOSE
        .find_iter(prefix)
        .last()
        .map_or(usize::MAX, |matched| matched.start());
    match (opening, closing) {
        (usize::MAX, _) => false,
        (_, usize::MAX) => true,
        _ => opening > closing,
    }
}

fn start_tags_without_attribute(
    source: &str,
    tag: &Regex,
    attribute_pattern: &Regex,
) -> BTreeSet<usize> {
    tag.find_iter(source)
        .filter(|matched| !attribute_pattern.is_match(matched.as_str()))
        .map(|matched| line_at(source, matched.start()))
        .collect()
}

fn has_start_tag_with_attribute_value(
    source: &str,
    tag: &Regex,
    attribute_name: &str,
    attribute_value: &str,
) -> bool {
    tag.find_iter(source).any(|matched| {
        attribute(matched.as_str(), attribute_name).eq_ignore_ascii_case(attribute_value)
    })
}

fn forms_without_native_method(source: &str, markup: &str, svelte: bool) -> BTreeSet<usize> {
    if !FORM_START.is_match(markup) {
        return BTreeSet::new();
    }
    let tags = if svelte {
        MarkupTagScanner::svelte(markup)
    } else {
        MarkupTagScanner::new(markup)
    };
    let handlers = svelte.then(|| svelte_inputs::cancelling_handlers(source, markup));
    let cancelled = if svelte {
        BTreeSet::new()
    } else {
        submit_listeners::cancelled_forms(source, markup)
    };
    tags.filter(|tag| !tag.closing && is_native_markup_tag(tag.name, "form", svelte))
        .filter(|tag| !cancelled.contains(&tag.start))
        .filter(|tag| !METHOD_ATTRIBUTE.is_match(tag.raw))
        .filter(|tag| match &handlers {
            Some(handlers) => !svelte_inputs::cancels_submit(tag.raw, handlers),
            None => !prevents_native_form_submission(tag.raw),
        })
        .map(|tag| line_at(source, tag.start))
        .collect()
}

fn prevents_native_form_submission(tag: &str) -> bool {
    // A Thymeleaf fragment replaces the entire tag, including its attributes.
    attribute(tag, "th:replace").trim().starts_with("~{")
        || FORM_PREVENT_MODIFIER.is_match(tag)
        || ON_SUBMIT.is_match(tag) && (PREVENT_DEFAULT.is_match(tag) || RETURN_FALSE.is_match(tag))
}

fn blank_targets_without_rel(source: &str) -> BTreeSet<usize> {
    let mut result = BTreeSet::new();
    for anchor in ANCHOR_TAG.find_iter(source) {
        let tag = anchor.as_str();
        let Some(target) = BLANK_TARGET.find(tag) else {
            continue;
        };
        if REL_ATTRIBUTE.is_match(tag) {
            continue;
        }
        result.insert(line_at(source, anchor.start() + target.start()));
    }
    result
}

fn executable_inline_script_lines(source: &str) -> BTreeSet<usize> {
    let mut result = BTreeSet::new();
    let mut cursor = 0usize;
    while cursor < source.len() {
        let Some(opening) = SCRIPT_TAG.find(&source[cursor..]) else {
            break;
        };
        let opening_start = cursor + opening.start();
        let opening_end = cursor + opening.end();
        let tag = &source[opening_start..opening_end];
        if is_executable_inline_script_tag(tag) {
            result.insert(line_at(source, opening_start));
        }
        let Some(closing) = SCRIPT_CLOSE.find(&source[opening_end..]) else {
            break;
        };
        cursor = opening_end + closing.end();
    }
    result
}

fn is_executable_inline_script_tag(tag: &str) -> bool {
    if SRC_ATTRIBUTE.is_match(tag) || NONCE_ATTRIBUTE.is_match(tag) {
        return false;
    }
    let script_type = attribute(tag, "type");
    script_type.is_empty()
        || ["module", "text/javascript", "application/javascript"]
            .iter()
            .any(|value| script_type.eq_ignore_ascii_case(value))
}

fn has_insecure_http_resource(line: &str) -> bool {
    if HTTP_SOURCE.is_match(line) || HTTP_BASE_OR_USE.is_match(line) {
        return true;
    }
    LINK_TAG.find_iter(line).any(|matched| {
        let tag = matched.as_str();
        HTTP_HREF.is_match(tag) && attribute(tag, "rel").trim() != "profile"
    })
}

fn attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    attribute_value(&ATTRIBUTE, tag, name)
}

fn bound_attribute<'a>(tag: &'a str, name: &str) -> &'a str {
    attribute_value(&BOUND_ATTRIBUTE, tag, name).trim()
}

fn attribute_value<'a>(pattern: &Regex, tag: &'a str, name: &str) -> &'a str {
    pattern
        .captures_iter(tag)
        .find_map(|capture| {
            let attribute = capture.get(1)?;
            if !attribute.as_str().eq_ignore_ascii_case(name) {
                return None;
            }
            capture
                .get(2)
                .or_else(|| capture.get(3))
                .map(|value| value.as_str())
        })
        .unwrap_or("")
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("HTML rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: line,
        message: message.to_owned(),
        confidence: "medium".to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static HTML_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?s)<!--.*?(?:-->|$)").unwrap());
static HTML_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<html\b").unwrap());
static HTML_WITH_LANG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<html\b[^>]*\blang\s*=").unwrap());
static TITLE_CONTENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<title(?:\s[^>]*)?>\s*[^<\s]").unwrap());
static INLINE_EVENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\son(?:click|load|change|submit|error)\s*=").unwrap());
static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|\s)([A-Za-z_][A-Za-z0-9_:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap()
});
static BOUND_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:^|\s)(?::|v-bind:)([A-Za-z_][A-Za-z0-9_-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')"#,
    )
    .unwrap()
});
static LABEL_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<label\b[^>]*>").unwrap());
static LABEL_CLOSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)</label\s*>").unwrap());
static INPUT_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<input\b[^>]*>").unwrap());
static IMG_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<img\b[^>]*>").unwrap());
static META_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<meta\b[^>]*>").unwrap());
static FORM_START: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)<form\b").unwrap());
static ANCHOR_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<a\b[^>]*>").unwrap());
static LINK_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"<link\b[^>]*>").unwrap());
static SCRIPT_TAG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?is)<script\b[^>]*>").unwrap());
static SCRIPT_CLOSE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)</script\s*>").unwrap());
static HAS_ALT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\balt\s*=").unwrap());
static HIDDEN_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|\s)hidden(?:\s|/?>|=)").unwrap());
static ARIA_LABEL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\baria-label(?:ledby)?\s*=").unwrap());
static METHOD_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bmethod\s*=").unwrap());
static FORM_PREVENT_MODIFIER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:@|v-on:)submit(?:\.[\w-]+)*\.prevent(?:\.[\w-]+)*\s*=").unwrap()
});
static ON_SUBMIT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bonsubmit\b").unwrap());
static PREVENT_DEFAULT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bpreventdefault\s*\(").unwrap());
static RETURN_FALSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\breturn\s+false\b").unwrap());
static BLANK_TARGET: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)target\s*=\s*["']_blank["']"#).unwrap());
static REL_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\brel\s*=").unwrap());
static SRC_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)\bsrc\s*=").unwrap());
static NONCE_ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\bnonce\s*=|\{\{[^}]*\bnonce(?:_?attribute)?\b[^}]*\}\})").unwrap()
});
static HTTP_SOURCE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\s(?:src|srcset)\s*=\s*["']http://"#).unwrap());
static HTTP_BASE_OR_USE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"<(?:base|use)\b[^>]*\shref\s*=\s*["']http://"#).unwrap());
static HTTP_HREF: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\shref\s*=\s*["']http://"#).unwrap());
static RAW_TEXT_ELEMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?is)<(?:script|style)\b[^>]*>(.*?)</(?:script|style)\s*>").unwrap()
});
static ESCAPED_MARKUP: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?:&lt;|&#0*60;|&#x0*3c;)[^\n>]*(?:>|&gt;)").unwrap());
