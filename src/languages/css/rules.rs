mod blocks;
mod selectors;
#[cfg(test)]
mod tests;

pub(crate) use blocks::visit_token_blocks;
use blocks::{analyze_structured_css, mask_css_comments};
use selectors::{selector_depth, selector_list};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::rule_catalog;

pub fn analyze(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, original) in sources
        .iter()
        .filter(|(path, _)| path.to_ascii_lowercase().ends_with(".css"))
    {
        analyze_file(path, original, &mut findings);
    }
    findings
}
pub(crate) fn analyze_svelte_styles(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in sources
        .iter()
        .filter(|(path, _)| path.to_ascii_lowercase().ends_with(".svelte"))
    {
        for capture in SVELTE_STYLE_BLOCK.captures_iter(source) {
            let (Some(attributes), Some(body)) = (capture.get(1), capture.get(2)) else {
                continue;
            };
            if SVELTE_STYLE_LANGUAGE
                .captures(attributes.as_str())
                .and_then(|capture| capture.get(1).or_else(|| capture.get(2)))
                .is_some_and(|language| !language.as_str().eq_ignore_ascii_case("css"))
            {
                continue;
            }
            let css = mask_css_comments(body.as_str());
            let line_offset = source.as_bytes()[..body.start()]
                .iter()
                .filter(|byte| **byte == b'\n')
                .count();
            analyze_structured_css(path, &css, line_offset, &mut findings);
        }
    }
    findings
}

fn analyze_file(path: &str, original: &str, findings: &mut Vec<Finding>) {
    let source = mask_css_comments(original);
    let lower_source = source.to_ascii_lowercase();
    let lines = source.split('\n').collect::<Vec<_>>();
    let saw_reduced_motion = lower_source.contains("prefers-reduced-motion");
    analyze_structured_css(path, &source, 0, findings);
    let mut state = CssBlockState::default();

    for (index, raw) in lines.iter().enumerate() {
        let line = raw.trim();
        let lower = line.to_ascii_lowercase();
        let line_number = index + 1;
        analyze_selector(path, line, line_number, &mut state, findings);
        analyze_important(path, &lower, line_number, findings);
        analyze_z_index(path, &lower, line_number, findings);
        analyze_fixed_font(path, &lower, line_number, &mut state, findings);
        analyze_vendor_prefix(path, &lower, &lower_source, line_number, findings);
        analyze_duplicate_property(path, &lower, line_number, &mut state, findings);
        analyze_motion(
            path,
            &lower,
            line_number,
            saw_reduced_motion,
            &mut state,
            findings,
        );
        if line.contains('}') {
            state.in_block = false;
            state.in_tailwind_utility = false;
        }
    }
}

#[derive(Default)]
struct CssBlockState {
    in_block: bool,
    properties: BTreeMap<String, String>,
    previous_property: Option<String>,
    in_tailwind_utility: bool,
    fixed_font_reported: bool,
    motion_reported_in_block: bool,
}

fn analyze_selector(
    path: &str,
    line: &str,
    line_number: usize,
    state: &mut CssBlockState,
    findings: &mut Vec<Finding>,
) {
    if !line.contains('{') {
        return;
    }
    state.in_block = true;
    state.properties.clear();
    state.previous_property = None;
    state.motion_reported_in_block = false;
    state.in_tailwind_utility = line.starts_with("@utility ");
    let selector = line.split('{').next().unwrap_or_default().trim();
    if selector.starts_with('@') {
        return;
    }
    if selector_list(selector)
        .into_iter()
        .any(|part| selector_depth(part) > 4)
    {
        findings.push(finding(
            "css-selector-depth",
            path,
            line_number,
            "deep CSS selector",
        ));
    }
}

fn analyze_important(path: &str, lower: &str, line_number: usize, findings: &mut Vec<Finding>) {
    if lower.contains("!important") {
        findings.push(finding(
            "css-important",
            path,
            line_number,
            "!important used",
        ));
    }
}

fn analyze_z_index(path: &str, lower: &str, line_number: usize, findings: &mut Vec<Finding>) {
    let excessive = Z_INDEX
        .captures(lower)
        .and_then(|capture| capture.get(1))
        .and_then(|value| value.as_str().parse::<u64>().ok())
        .is_some_and(|value| value > 1000);
    if excessive {
        findings.push(finding(
            "css-high-z-index",
            path,
            line_number,
            "very high z-index",
        ));
    }
}

fn analyze_fixed_font(
    path: &str,
    lower: &str,
    line_number: usize,
    state: &mut CssBlockState,
    findings: &mut Vec<Finding>,
) {
    if !state.fixed_font_reported && FIXED_FONT_PX.is_match(lower) {
        findings.push(finding(
            "css-fixed-font-px",
            path,
            line_number,
            "font size uses px",
        ));
        state.fixed_font_reported = true;
    }
}

fn analyze_vendor_prefix(
    path: &str,
    lower: &str,
    lower_source: &str,
    line_number: usize,
    findings: &mut Vec<Finding>,
) {
    let Some(prefixed) = PREFIXED_PROPERTY.captures(lower) else {
        return;
    };
    let standard = prefixed.get(1).unwrap().as_str();
    if VENDOR_ONLY_PROPERTIES.contains(&standard)
        || standard_property_exists(lower_source, standard)
    {
        return;
    }
    findings.push(finding(
        "css-vendor-prefix-only",
        path,
        line_number,
        "vendor-prefixed property",
    ));
}

fn analyze_duplicate_property(
    path: &str,
    lower: &str,
    line_number: usize,
    state: &mut CssBlockState,
    findings: &mut Vec<Finding>,
) {
    if !state.in_block {
        return;
    }
    let Some(declaration) = DECLARATION.captures(lower) else {
        return;
    };
    let property = declaration.get(1).unwrap().as_str().to_owned();
    let value = declaration.get(2).unwrap().as_str().trim().to_owned();
    if let Some(previous) = state.properties.get(&property)
        && !compatible_duplicate_property(state, &property, previous, &value)
    {
        findings.push(finding(
            "css-duplicate-property",
            path,
            line_number,
            &format!("duplicate CSS property: {property}"),
        ));
    }
    state.properties.insert(property.clone(), value);
    state.previous_property = Some(property);
}

fn compatible_duplicate_property(
    state: &CssBlockState,
    property: &str,
    previous: &str,
    current: &str,
) -> bool {
    is_wide_gamut_color_fallback(previous, current)
        || is_incomplete_multiline_gradient_fallback(property, previous, current)
        || state.previous_property.as_deref() == Some(property)
            && (is_compatibility_value_fallback(property, previous, current)
                || state.in_tailwind_utility
                    && property.starts_with("--")
                    && are_disjoint_tailwind_value_overloads(previous, current))
}

fn analyze_motion(
    path: &str,
    lower: &str,
    line_number: usize,
    saw_reduced_motion: bool,
    state: &mut CssBlockState,
    findings: &mut Vec<Finding>,
) {
    if has_motion_declaration(lower) && !saw_reduced_motion && !state.motion_reported_in_block {
        state.motion_reported_in_block = true;
        findings.push(finding(
            "css-animation-no-reduced-motion",
            path,
            line_number,
            "motion without reduced-motion guard",
        ));
    }
}

fn standard_property_exists(source: &str, property: &str) -> bool {
    Regex::new(&format!(r"(?:^|[;{{])\s*{}\s*:", regex::escape(property)))
        .unwrap()
        .is_match(source)
}

fn is_compatibility_value_fallback(property: &str, previous: &str, current: &str) -> bool {
    previous != current
        && (is_standard_to_vendor_value_fallback(previous, current)
            || is_logical_text_align_fallback(property, previous, current)
            || is_equivalent_alpha_color_fallback(previous, current)
            || is_solid_to_gradient_background_fallback(property, previous, current)
            || (["''", "\"\""].contains(&previous) && current == "none"))
}

fn are_disjoint_tailwind_value_overloads(previous: &str, current: &str) -> bool {
    fn signatures(value: &str) -> Option<BTreeSet<&str>> {
        let capture = TAILWIND_VALUE.captures(value)?;
        Some(
            capture
                .get(1)?
                .as_str()
                .split(',')
                .map(str::trim)
                .filter(|signature| !signature.is_empty())
                .collect(),
        )
    }
    let Some(previous) = signatures(previous) else {
        return false;
    };
    let Some(current) = signatures(current) else {
        return false;
    };
    previous.is_disjoint(&current)
}

fn is_logical_text_align_fallback(property: &str, previous: &str, current: &str) -> bool {
    property == "text-align"
        && ["left", "right"].contains(&previous)
        && ["start", "end"].contains(&current)
}

fn is_standard_to_vendor_value_fallback(previous: &str, current: &str) -> bool {
    has_vendor_compatibility_value(previous) != has_vendor_compatibility_value(current)
}

fn has_vendor_compatibility_value(value: &str) -> bool {
    VENDOR_VALUE.is_match(value) || MICROSOFT_GRADIENT.is_match(value)
}

fn is_wide_gamut_color_fallback(previous: &str, current: &str) -> bool {
    !previous.contains("color(display-p3") && current.contains("color(display-p3")
}

fn is_solid_to_gradient_background_fallback(property: &str, previous: &str, current: &str) -> bool {
    property == "background"
        && current.contains("gradient(")
        && (previous.starts_with('#')
            || ["rgb(", "rgba(", "hsl(", "hsla("]
                .iter()
                .any(|prefix| previous.starts_with(prefix)))
}

fn is_incomplete_multiline_gradient_fallback(
    property: &str,
    previous: &str,
    current: &str,
) -> bool {
    property == "background" && previous == current && current.ends_with("gradient(")
}

fn is_equivalent_alpha_color_fallback(previous: &str, current: &str) -> bool {
    let Some(hex) = HEX_COLOR.captures(previous) else {
        return false;
    };
    let Some(rgba) = RGBA_COLOR.captures(current) else {
        return false;
    };
    let (Some(digits), Some(rgba_red), Some(rgba_green), Some(rgba_blue)) =
        (hex.get(1), rgba.get(1), rgba.get(2), rgba.get(3))
    else {
        return false;
    };
    let digits = digits.as_str();
    let Ok(color) = u32::from_str_radix(digits, 16) else {
        return false;
    };
    let (red, green, blue) = if digits.len() == 3 {
        (
            ((color >> 8) & 0xf) * 17,
            ((color >> 4) & 0xf) * 17,
            (color & 0xf) * 17,
        )
    } else {
        ((color >> 16) & 0xff, (color >> 8) & 0xff, color & 0xff)
    };
    let (Ok(rgba_red), Ok(rgba_green), Ok(rgba_blue)) = (
        rgba_red.as_str().parse::<u32>(),
        rgba_green.as_str().parse::<u32>(),
        rgba_blue.as_str().parse::<u32>(),
    ) else {
        return false;
    };
    red == rgba_red && green == rgba_green && blue == rgba_blue
}

fn has_motion_declaration(line: &str) -> bool {
    let Some(declaration) = MOTION_DECLARATION.captures(line) else {
        return false;
    };
    let property = declaration.get(1).unwrap().as_str();
    let Some(value) = declaration.get(2).map(|value| value.as_str().trim()) else {
        return false;
    };
    if [
        "none",
        "initial",
        "inherit",
        "unset",
        "revert",
        "revert-layer",
    ]
    .contains(&value)
    {
        return false;
    }
    if property == "transition" && changes_only_non_motion_properties(value) {
        return false;
    }
    if value.contains("var(") || value.contains("calc(") {
        return true;
    }
    MOTION_DURATION.captures_iter(value).any(|capture| {
        capture
            .get(1)
            .and_then(|duration| duration.as_str().parse::<f64>().ok())
            .is_some_and(|duration| duration > 0.0)
    })
}

fn changes_only_non_motion_properties(value: &str) -> bool {
    value.split(',').all(|transition| {
        transition
            .split_ascii_whitespace()
            .next()
            .is_some_and(|property| NON_MOTION_TRANSITION_PROPERTIES.contains(&property))
    })
}

fn finding(code: &str, path: &str, line: usize, message: &str) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("CSS rule metadata must exist");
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

const VENDOR_ONLY_PROPERTIES: [&str; 9] = [
    "box-orient",
    "font-smoothing",
    "osx-font-smoothing",
    "overflow-scrolling",
    "overflow-style",
    "tap-highlight-color",
    "text-fill-color",
    "text-stroke",
    "touch-callout",
];
const NON_MOTION_TRANSITION_PROPERTIES: &[&str] = &[
    "background-color",
    "border-bottom-color",
    "border-color",
    "border-left-color",
    "border-right-color",
    "border-top-color",
    "box-shadow",
    "color",
    "column-rule-color",
    "opacity",
    "outline-color",
    "text-decoration-color",
    "text-decoration",
    "text-shadow",
];

static Z_INDEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"z-index\s*:\s*(\d+)").unwrap());
static FIXED_FONT_PX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"font-size\s*:[^;]*\dpx").unwrap());
static PREFIXED_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^-(?:webkit|moz|ms|o)-([a-z-]+)\s*:").unwrap());
static DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-z-]+)\s*:\s*([^;}]+)").unwrap());
static TAILWIND_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"--value\(([^)]+)\)").unwrap());
static VENDOR_VALUE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"-(?:webkit|moz|ms|o)-").unwrap());
static MICROSOFT_GRADIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"progid\s*:\s*dximagetransform\.microsoft\.gradient\s*\(").unwrap()
});
static HEX_COLOR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^#([0-9a-f]{3}|[0-9a-f]{6})$").unwrap());
static RGBA_COLOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^rgba\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,").unwrap()
});
static MOTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:-(?:webkit|moz|ms|o)-)?(animation|transition)\s*:\s*([^;}]+)").unwrap()
});
static MOTION_DURATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d*\.?\d+)(?:ms|s)\b").unwrap());
static SVELTE_STYLE_BLOCK: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?is)<style\b([^>]*)>(.*?)</style\s*>").unwrap());
static SVELTE_STYLE_LANGUAGE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)\blang\s*=\s*(?:"([^"]+)"|'([^']+)')"#).unwrap());
