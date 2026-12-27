use super::*;

fn findings(source: &str) -> Vec<Finding> {
    analyze(&BTreeMap::from([(
        "style.css".to_owned(),
        source.to_owned(),
    )]))
}

#[test]
fn reports_complete_css_source_rule_family() {
    let source = r#"* .a .b .c .d > span {
  color: red;
  color: blue !important;
  font-size: 12px;
  z-index: 9999;
  animation: pulse 1s;
  -webkit-transform: scale(1);
}"#;
    assert_eq!(
        findings(source)
            .into_iter()
            .map(|finding| finding.code)
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "css-animation-no-reduced-motion".to_owned(),
            "css-duplicate-property".to_owned(),
            "css-fixed-font-px".to_owned(),
            "css-high-z-index".to_owned(),
            "css-important".to_owned(),
            "css-selector-depth".to_owned(),
            "css-universal-selector".to_owned(),
            "css-vendor-prefix-only".to_owned(),
        ])
    );
}

#[test]
fn groups_fixed_pixel_font_evidence_per_file() {
    let selected = findings(
        ".title { font-size: 18px; }\n.subtitle { font-size: 14px; }\nbody { font-size: 1rem; }",
    )
    .into_iter()
    .filter(|finding| finding.code == "css-fixed-font-px")
    .collect::<Vec<_>>();

    assert_eq!(selected.len(), 1);
    assert_eq!(selected[0].line, 1);
}

#[test]
fn accepts_compatibility_accessibility_and_reset_contracts() {
    let source = r#"* {
  box-sizing: border-box;
}
.item {
  display: -webkit-flex;
  display: flex;
  transition: none;
  -webkit-transform: scale(1);
  transform: scale(1);
}
@media (prefers-reduced-motion: reduce) {
  .item { animation: pulse 1s; }
}"#;
    let codes = findings(source)
        .into_iter()
        .map(|finding| finding.code)
        .collect::<BTreeSet<_>>();
    assert!(!codes.contains("css-universal-selector"));
    assert!(!codes.contains("css-duplicate-property"));
    assert!(!codes.contains("css-animation-no-reduced-motion"));
    assert!(!codes.contains("css-vendor-prefix-only"));
}

#[test]
fn recognizes_inline_box_sizing_resets_without_hiding_other_universal_rules() {
    let source = r#"* { box-sizing: border-box; }
* { /* Reset the box model. */ -webkit-box-sizing: border-box; box-sizing: border-box }
* { box-sizing: border-box; --accent: red; }
* {
    box-sizing: border-box;
    color: red; }
.preview * { box-sizing: border-box; }"#;
    let lines = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "css-universal-selector")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, vec![3, 4, 7]);
}

#[test]
fn accepts_wide_gamut_and_gradient_fallbacks_but_reports_overrides() {
    let source = r#".wide {
  background: #ffcbc4;
  background: color(display-p3 1 0.83 0.8);
}
.pattern {
  background: repeating-linear-gradient(45deg, #c6feff 0, #c6feff 1em);
  background-color: #ffd2ec;
  background: repeating-linear-gradient(45deg, color(display-p3 0.82 0.99 1) 0, color(display-p3 0.82 0.99 1) 1em);
  background-color: color(display-p3 1 0.83 0.92);
}
.multiline {
  background: repeating-linear-gradient(
    45deg, #c6feff 0, #c6feff 1em
  );
  background-color: #ffd2ec;
  background: repeating-linear-gradient(
    45deg, color(display-p3 0.82 0.99 1) 0, color(display-p3 0.82 0.99 1) 1em
  );
}
.gradient {
  background: rgb(124, 213, 255);
  background: linear-gradient(83deg, red, blue);
}
.override {
  display: block;
  display: flex;
}"#;
    let duplicates = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "css-duplicate-property")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();

    assert_eq!(duplicates, vec![26]);
}

#[test]
fn ignores_cosmetic_transitions_but_reports_spatial_motion() {
    let source = r#".button {
  transition: border-color 0.3s, box-shadow 0.3s, text-decoration 0.2s;
}
.panel {
  transition: transform 0.3s;
}"#;
    let motion = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "css-animation-no-reduced-motion")
        .collect::<Vec<_>>();

    assert_eq!(motion.len(), 1);
    assert_eq!(motion[0].line, 5);
}

#[test]
fn groups_vendor_and_standard_motion_declarations_per_block() {
    let source = r#".cursor {
  -webkit-animation: blink 1s infinite;
  animation: blink 1s infinite;
}
.panel {
  transition: transform 0.3s;
}"#;
    let motion = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "css-animation-no-reduced-motion")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();

    assert_eq!(motion, [2, 6]);
}

#[test]
fn reports_explicit_and_layout_transitions_and_suppressed_focus() {
    let source = r#".button:focus-visible {
  outline:
    none;
  transition:
    all 200ms ease;
}
.panel {
  transition-property:
    width,
    opacity;
}
@keyframes expand {
  from { height: 0; }
  to { height: 10rem; }
}"#;
    let found = findings(source);
    let lines = |code: &str| {
        found
            .iter()
            .filter(|finding| finding.code == code)
            .map(|finding| finding.line)
            .collect::<Vec<_>>()
    };

    assert_eq!(lines("css-transition-all"), vec![4]);
    assert_eq!(lines("css-layout-property-animation"), vec![8, 13, 14]);
    assert_eq!(lines("css-focus-indicator-suppressed"), vec![2]);
}

#[test]
fn accepts_composited_motion_and_visible_focus_contracts() {
    let source = r#".button:focus {
  outline: none;
}
.button:focus-visible {
  outline: 2px solid currentColor;
}
.link:focus-visible {
  outline: 0;
  box-shadow: 0 0 0 3px currentColor;
}
.summary:focus {
  box-shadow: 0 0 0 3px currentColor;
}
.summary:focus-visible {
  outline: none;
}
.close:hover,
.close:focus-visible {
  outline: none;
  border-color: currentColor;
}
.menu:hover,
.menu:focus-visible {
  outline: none;
  background-color: CanvasText;
}
.mouse-only:focus:not(:focus-visible) {
  outline: none;
}
a:not([href]):focus {
  outline: none;
}
.panel {
  transition: transform 200ms ease, opacity 200ms ease;
}
@keyframes enter {
  from { transform: translateY(1rem); opacity: 0; }
  to { transform: translateY(0); opacity: 1; }
}"#;
    let codes = findings(source)
        .into_iter()
        .map(|finding| finding.code)
        .collect::<BTreeSet<_>>();

    assert!(!codes.contains("css-transition-all"));
    assert!(!codes.contains("css-layout-property-animation"));
    assert!(!codes.contains("css-focus-indicator-suppressed"));
}

#[test]
fn analyzes_plain_css_inside_svelte_style_blocks() {
    let source = r#"<script>
  const example = "transition: all 1s";
</script>
<style>
  .panel { transition: all 200ms; }
  @keyframes grow { to { height: 10rem; } }
</style>
<style lang="scss">
  .ignored { transition: all 1s; }
</style>"#;
    let found = analyze_svelte_styles(&BTreeMap::from([(
        "Component.svelte".to_owned(),
        source.to_owned(),
    )]));
    let evidence = found
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        evidence,
        vec![
            ("css-transition-all".to_owned(), 5),
            ("css-layout-property-animation".to_owned(), 6),
        ]
    );
}

#[test]
fn ignores_new_css_rule_text_inside_comments_and_strings() {
    let source = r#"/* .fake:focus-visible { outline: none; transition: all 1s; } */
.real::before {
  content: ".fake { transition: width 1s; }";
}"#;
    let codes = findings(source)
        .into_iter()
        .map(|finding| finding.code)
        .collect::<BTreeSet<_>>();

    assert!(!codes.contains("css-transition-all"));
    assert!(!codes.contains("css-layout-property-animation"));
    assert!(!codes.contains("css-focus-indicator-suppressed"));
}

#[test]
fn masks_comments_without_masking_comment_tokens_in_strings() {
    let source = r#"/* .fake { color: red !important; } */
.real::before {
  content: "/* !important */";
}"#;
    let important = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "css-important")
        .collect::<Vec<_>>();
    assert_eq!(important.len(), 1);
    assert_eq!(important[0].line, 3);
}

#[test]
fn handles_valid_and_malformed_alpha_color_fallbacks() {
    assert!(is_equivalent_alpha_color_fallback(
        "#fff",
        "rgba(255, 255, 255, 0.5)"
    ));
    assert!(is_equivalent_alpha_color_fallback(
        "#123456",
        "rgba(18, 52, 86, 0.25)"
    ));
    assert!(!is_equivalent_alpha_color_fallback(
        "#12xz56",
        "rgba(18, 52, 86, 0.25)"
    ));
    assert!(!is_equivalent_alpha_color_fallback(
        "#123456",
        "rgba(18, nope, 86, 0.25)"
    ));
}

#[test]
fn ignores_malformed_motion_duration_values() {
    assert!(!has_motion_declaration("animation: pulse .s"));
    assert!(!has_motion_declaration("transition: opacity ms"));
}
