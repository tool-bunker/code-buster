use super::*;

fn analyze_sources(sources: &BTreeMap<String, String>) -> Vec<Finding> {
    super::analyze(&SourceAnalysisContext::unchanged(sources))
}

fn codes(source: &str) -> BTreeSet<String> {
    analyze_sources(&BTreeMap::from([(
        "index.html".to_owned(),
        source.to_owned(),
    )]))
    .into_iter()
    .map(|finding| finding.code)
    .collect()
}

#[test]
fn reports_complete_html_source_rule_family() {
    let source = r#"<html>
<head><script>alert(1)</script></head>
<body onclick="run()">
<a target="_blank">open</a>
<img src="http://example.test/image.png">
<input id="name">
<div id="same"></div>
<span id="same"></span>
<form></form>
</body></html>"#;
    assert_eq!(
        codes(source),
        BTreeSet::from([
            "html-blank-no-rel".to_owned(),
            "html-duplicate-id".to_owned(),
            "html-form-method".to_owned(),
            "html-http-resource".to_owned(),
            "html-img-alt".to_owned(),
            "html-inline-event".to_owned(),
            "html-inline-script".to_owned(),
            "html-input-label".to_owned(),
            "html-missing-lang".to_owned(),
            "html-missing-title".to_owned(),
            "html-missing-viewport".to_owned(),
        ])
    );
}

#[test]
fn accepts_accessible_secure_document_contracts() {
    let source = r#"<!doctype html>
<html lang="en">
<head>
  <title>Account</title>
  <meta name="viewport" content="width=device-width">
  <script src="app.js"></script>
</head>
<body>
  <a target="_blank" rel="noopener">open</a>
  <img src="https://example.test/logo.png" alt="Logo">
  <label for="name">Name</label><input id="name">
  <input is="emby-input" label="Server">
  <form method="post"></form>
</body>
</html>"#;
    assert!(codes(source).is_empty());
}

#[test]
fn groups_blank_target_evidence_per_file() {
    let source = r#"<html lang="en">
<head><title>Links</title><meta name="viewport" content="width=device-width"></head>
<body>
  <a target="_blank">first</a>
  <a target="_blank">second</a>
</body></html>"#;
    let findings = analyze_sources(&BTreeMap::from([(
        "index.html".to_owned(),
        source.to_owned(),
    )]))
    .into_iter()
    .filter(|finding| finding.code == "html-blank-no-rel")
    .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 4);
}

#[test]
fn handles_multiline_tags_templates_and_svelte_branches() {
    let source = r#"<html
 lang="en">
<head>{% seo %}<meta
 name="viewport"
 content="width=device-width"></head>
<body>
<label
 for="name">Name</label>
<input
 id="name">
<a
 target="_blank"
 rel="noopener">open</a>
</body></html>"#;
    let findings = analyze_sources(&BTreeMap::from([(
        "index.html".to_owned(),
        source.to_owned(),
    )]));
    assert!(findings.is_empty());

    let svelte = r#"{#if first}<section id="panel"></section>
{:else}<section id="panel"></section>{/if}"#;
    assert!(
        analyze_sources(&BTreeMap::from([(
            "component.svelte".to_owned(),
            svelte.to_owned()
        )]))
        .into_iter()
        .all(|finding| finding.code != "html-duplicate-id")
    );
}

#[test]
fn svelte_input_labels_require_real_sdk_imports_and_a_shared_field() {
    let source = r#"<script lang="ts">
import { Field, FieldLabel as Caption } from "@ui-sdk/svelte/field";
import {
  Input /* renamed control */ as TextBox,
} from '@ui-sdk/svelte/input';
const example = '<Input />';
</script>
<Field><Caption>Name</Caption><TextBox /></Field>
<Field>
  <TextBox oninput={(event) => record(event)} />
  <Caption><b>{label}</b></Caption>
</Field>
<Field><TextBox /></Field>
<Field><Caption>Sibling field</Caption></Field><TextBox />
<Field>{#if show}<Caption>Name</Caption>{:else}<TextBox />{/if}</Field>
<Field><Caption>Name</Caption><input /></Field>
<Field><Caption aria-hidden="true">Hidden</Caption><TextBox /></Field>
<Field><Caption> </Caption><TextBox /></Field>
<Field><Caption>Name</Caption><TextBox id="unrelated" /></Field>
<Field><Caption>Name</Caption><TextBox /><TextBox /></Field>
<TextBox aria-label="Explicit name" />
<label for="native">Native name</label><input id="native" />"#;
    assert_eq!(
        label_finding_lines("Fields.svelte", source),
        vec![13, 14, 15, 16, 18, 20]
    );
}

#[test]
fn svelte_input_labels_reject_foreign_components_and_example_imports() {
    let source = r#"<script>
import { Field, FieldLabel } from './components';
import { Input } from '@ui-sdk/svelte/input';
const example = `import { Field, FieldLabel } from '@ui-sdk/svelte/field'`;
// import { Field, FieldLabel } from '@ui-sdk/svelte/field'
</script>
<Field><FieldLabel>Name</FieldLabel><Input /></Field>"#;
    assert_eq!(label_finding_lines("Foreign.svelte", source), vec![7]);
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input } from './components';
</script>
<Field><FieldLabel>Name</FieldLabel><Input /></Field>"#;
    assert!(label_finding_lines("Foreign.svelte", source).is_empty());
}

#[test]
fn svelte_input_labels_keep_lowercase_import_aliases_native() {
    let source = r#"<script>
import { Field, FieldLabel, Field as field } from '@ui-sdk/svelte/field';
import { Input, Input as input } from '@ui-sdk/svelte/input';
</script>
<Field><FieldLabel>Name</FieldLabel><input /></Field>
<field><FieldLabel>Name</FieldLabel><Input /></field>
<Field><FieldLabel>Name</FieldLabel><Input /></Field>"#;
    assert_eq!(label_finding_lines("Aliases.svelte", source), vec![5, 6]);
}

#[test]
fn svelte_input_labels_keep_component_identities_and_template_scopes() {
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input, Input as TextBox } from '@ui-sdk/svelte/input';
</script>
<Input />
<input />
<INPUT />
<Input.Other />
{#each components as Input}<Input />{/each}
<Input />
{#snippet example(TextBox)}<TextBox />{/snippet}
<TextBox />
<Wrapper let:Input><Input /></Wrapper>
<Input />
<div>{@const Input = Component}<Input /></div>
<Input />
{#each fields as Field}<Field><FieldLabel>Name</FieldLabel><TextBox /></Field>{/each}
<Field><FieldLabel>Name</FieldLabel><TextBox /></Field>"#;
    assert_eq!(
        label_finding_lines("Identity.svelte", source),
        vec![5, 6, 10, 12, 14, 16, 17]
    );
}

#[test]
fn svelte_input_labels_ignore_expression_examples_and_nested_script_imports() {
    let source = r#"<script>
import { Input } from '@ui-sdk/svelte/input';
const example = '<Input />';
</script>
{'<Input />'}
{`<Input />`}
{(() => { /* <Input /> */ return '<Input />'; })()}
<!-- <Input /> -->
<Input
  data-example="a string with render={custom} id='example'"
  oninput={() => { /* } > */ update(); }}
/>
<div><script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
</script></div>
<Field><FieldLabel>Name</FieldLabel><Input /></Field>"#;
    assert_eq!(label_finding_lines("Examples.svelte", source), vec![9, 16]);
}

#[test]
fn svelte_input_labels_keep_scanning_after_nested_template_interpolations() {
    for expression in [
        r#"{`outer ${`{`}`}"#,
        r#"{`outer ${`middle ${`{<Input />}`}`}`}"#,
        r#"{`é ${`inner ${/[{}]/.test(value) ? '{' : '}'}`}`}"#,
        r#"{`outer ${/* } <Input /> */ `inner ${'{'}`} tail`}"#,
        r#"{`outer ${/* note */ /[}]/.test(value) ? `é ${'{'}` : '}'}`}"#,
        r#"{`escaped \${literal} ${`inner \` ${"}"}`}`}"#,
        r#"<div data-value={`outer ${`{`}`}></div>"#,
    ] {
        let source = format!(
            "<script>import {{ Input }} from '@ui-sdk/svelte/input';</script>\n\
                 {expression}\n<input />\n<Input />\n<input title=\"Name\" />"
        );
        assert_eq!(
            label_finding_lines("NestedTemplates.svelte", &source),
            vec![3, 4],
            "{expression}"
        );
    }
    let source = r#"<script>import { Input } from '@ui-sdk/svelte/input';</script>
{`outer ${// } <Input />
`inner ${/[}]/.test(value) /* { */ ? `é ${'{'}` : '}'}`}`}
<input />
<Input />"#;
    assert_eq!(
        label_finding_lines("MultilineTemplates.svelte", source),
        vec![4, 5]
    );
}

#[test]
fn svelte_input_labels_keep_scanning_after_deeply_nested_templates() {
    let source = format!(
        "{{{}'{{'{}}}\n<input />",
        "`outer ${".repeat(4096),
        "}`".repeat(4096)
    );
    assert_eq!(
        label_finding_lines("DeepTemplates.svelte", &source),
        vec![2]
    );
}

#[test]
fn svelte_sdk_inputs_require_matching_explicit_native_label_targets() {
    let source = r#"<script>
import { Input } from '@ui-sdk/svelte/input';
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
</script>
<label for="other">Name <Input id="actual" /></label>
<label for="">Name <Input /></label>
<label for={other}>Name <Input id={actual} /></label>
<label>Name <span><Input /></span></label>
<label for="matching">Name <Input id="matching" /></label>
<label for={target}>Name <Input id={target} /></label>
<Field><FieldLabel for="other">Name</FieldLabel><Input id="actual" /></Field>
<label for="external">Name</label><Input id="external" />
<Input />
<Input id="late-sdk" />
<input id={lateNative} />
<label for="late-sdk">Later SDK name</label>
<label for={lateNative}>Later native name</label><input id="orphan" />"#;
    assert_eq!(
        label_finding_lines("NativeSdkLabels.svelte", source),
        vec![5, 6, 7, 13, 17]
    );
}

#[test]
fn svelte_input_labels_separate_module_and_instance_bindings() {
    let source = r#"<script module>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input, Input as TextBox } from '@ui-sdk/svelte/input';
</script>
<script>
import { Input } from './named-component';
const Field = OtherField;
</script>
<Input />
<TextBox />
<Field><FieldLabel>Name</FieldLabel><TextBox /></Field>"#;
    assert_eq!(label_finding_lines("Scripts.svelte", source), vec![10, 11]);
}

#[test]
fn svelte_input_labels_check_visible_text_and_structural_overrides() {
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input } from '@ui-sdk/svelte/input';
</script>
<Field><FieldLabel hidden={false}>Name</FieldLabel><Input bind:value={name} /></Field>
<Field><FieldLabel><span hidden>Name</span></FieldLabel><Input /></Field>
<Field><FieldLabel>{""}</FieldLabel><Input /></Field>
<Field><FieldLabel hidden>Name</FieldLabel><Input /></Field>
<Field><FieldLabel title="for=example render=custom">Name</FieldLabel><Input /></Field>
<Field><FieldLabel><span hidden>*</span>Name</FieldLabel><Input /></Field>
<Field><FieldLabel>Name</FieldLabel><Input {id} /></Field>
<Field><FieldLabel {...labelProps}>Name</FieldLabel><Input /></Field>
<Input render={custom} />
<Input {...controlProps} />
<Input>{#snippet render({ props })}<input {...props} aria-label="Custom" />{/snippet}</Input>
<label for={nameId}>Name</label><Input id={nameId} />
<Input id={otherId} />
<Field><FieldLabel for="different">Name</FieldLabel><Input id="actual" /></Field>
<Field><FieldLabel hidden="{false}" title="style='display:none'">Name</FieldLabel><Input /></Field>"#;
    assert_eq!(
        label_finding_lines("Visibility.svelte", source),
        vec![6, 7, 12, 17]
    );
}

#[test]
fn svelte_input_labels_include_hidden_referenced_label_subtrees() {
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input } from '@ui-sdk/svelte/input';
</script>
<Field><FieldLabel hidden>Name</FieldLabel><Input /></Field>
<Field><FieldLabel aria-hidden="true">Name</FieldLabel><Input /></Field>
<Field><FieldLabel style="display:none"><span hidden>Name</span></FieldLabel><Input /></Field>
<Field><FieldLabel><span hidden>Name</span></FieldLabel><Input /></Field>
<Field><FieldLabel hidden><span> </span></FieldLabel><Input /></Field>
<Field><FieldLabel hidden>{""}</FieldLabel><Input /></Field>"#;
    assert_eq!(
        label_finding_lines("Referenced.svelte", source),
        vec![8, 9, 10]
    );
}

#[test]
fn svelte_input_labels_group_repeated_controls_by_source_line() {
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input } from '@ui-sdk/svelte/input';
</script>
<Field><FieldLabel>First</FieldLabel><Input /></Field>
<Field><FieldLabel>Second</FieldLabel><Input /></Field>
<Field><FieldLabel>Ambiguous</FieldLabel><Input /><Input /></Field>
<Input /><Input />
<Input />"#;
    let findings = analyze_sources(&BTreeMap::from([(
        "Grouped.svelte".to_owned(),
        source.to_owned(),
    )]))
    .into_iter()
    .filter(|finding| finding.code == "html-input-label")
    .collect::<Vec<_>>();
    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![7, 8, 9]
    );
    assert!(findings.iter().all(|finding| {
        finding.path == "Grouped.svelte"
            && finding.confidence == "medium"
            && finding.end_line == finding.line
            && finding.related_files.is_empty()
    }));
}

#[test]
fn svelte_input_labels_do_not_borrow_labels_from_expression_strings() {
    let source = r#"<script>
import { Input } from '@ui-sdk/svelte/input';
</script>
{'<label for="example">Example</label>'}<Input id="example" />
{'<label>'}<input />
{/<Input[}>]/.test(value)}
<Input {...props} />
<input {...props} />
<Input>
  {#snippet
    render({ props })}
    <input {...props} />
  {/snippet}
</Input>"#;
    assert_eq!(
        label_finding_lines("LiteralLabels.svelte", source),
        vec![4, 5]
    );
}

#[test]
fn svelte_input_labels_support_multiline_shadowing_and_await_branches() {
    let source = r#"<script>
import { Input } from '@ui-sdk/svelte/input';
</script>
{#each components as
  Input}<Input />{:else}<Input />{/each}
{#await promise}<Input />{:then Input}<Input />{:catch error}<Input />{/await}
<Input />"#;
    assert_eq!(
        label_finding_lines("Branches.svelte", source),
        vec![5, 6, 7]
    );
}

#[test]
fn svelte_input_labels_accept_empty_paired_controls_and_shadow_snippet_names() {
    let source = r#"<script>
import { Field, FieldLabel } from '@ui-sdk/svelte/field';
import { Input } from '@ui-sdk/svelte/input';
</script>
<Field><FieldLabel>Name</FieldLabel><Input></Input></Field>
<Field><Input></Input><FieldLabel>Name</FieldLabel></Field>
<Field><FieldLabel><span style:display="none">Hidden</span></FieldLabel><Input /></Field>
<div>{#snippet Input(props)}<span />{/snippet}<Input /></div>
<Input />"#;
    assert_eq!(label_finding_lines("Paired.svelte", source), vec![7, 9]);
}

#[test]
fn native_input_titles_supply_literal_names_without_accepting_blank_values() {
    let source = r#"<input title="Area code">
<INPUT TITLE='Search'>
<input title=Search>
<input title="Find &amp; replace">
<input
 type="text"
 title="First three digits">
<input title="&#83;">
<input title="&#x0053;">
<input title="">
<input title=" &#32;&Tab;&#x2003;&nbsp ">
<input title="&#X00A0;&ThickSpace;&NonBreakingSpace;">
<input title=" &#133; ">
<input title="&nbsp=">
<input data-title="Search">
<input title>
<input title="{{ title }}">
<!-- <input title="Commented example"> -->
<input data-example="title='Search'">"#;
    for source in [source.to_owned(), source.replace('\n', "\r\n")] {
        let findings = analyze_sources(&BTreeMap::from([("Titles.html".to_owned(), source)]))
            .into_iter()
            .filter(|finding| finding.code == "html-input-label")
            .collect::<Vec<_>>();
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![10, 11, 12, 15, 16, 17, 19]
        );
        assert!(findings.iter().all(|finding| finding.path == "Titles.html"
            && finding.confidence == "medium"
            && finding.end_line == finding.line
            && finding.related_files.is_empty()));
    }
}

#[test]
fn svelte_input_titles_require_literal_text_in_native_attribute_values() {
    let source = r#"<script>import {Input} from '@ui-sdk/svelte/input'; let title=''; let value='';</script>
<input title="Search"/>
<input title={'Search'}/>
<input title={`Search`}/>
<input title={` ${value} `}/>
<input title="Search {value}"/>
<input title="{value} search"/>
<input title=" {value} "/>
<input title="{'Search'} {value}"/>
<input title={'&nbsp;'}/>
<input title="&nbsp;"/>
<input title={title}/>
<input {title}/>
<input title="{title}"/>
<input title={'  '}/>
<input/>
<Input title="Search"/>
<Input title={title}/>
<Custom title="Search"><input/></Custom>
<input data-example="title='Search'"/>
<!-- <input title="Commented example"/> -->
{'<input title="Example"/>'}
<input title={'\u0020'}/>"#;
    for source in [source.to_owned(), source.replace('\n', "\r\n")] {
        assert_eq!(
            label_finding_lines("Titles.svelte", &source),
            vec![5, 8, 11, 12, 13, 14, 15, 16, 18, 19, 20, 23]
        );
    }
}

#[test]
fn html_input_titles_do_not_use_encoded_whitespace_as_names() {
    for reference in [
        "&MediumSpace;",
        "&NewLine;",
        "&NonBreakingSpace;",
        "&Tab;",
        "&ThickSpace;",
        "&ThinSpace;",
        "&VeryThinSpace;",
        "&emsp13;",
        "&emsp14;",
        "&emsp;",
        "&ensp;",
        "&hairsp;",
        "&nbsp",
        "&nbsp;",
        "&numsp;",
        "&puncsp;",
        "&thinsp;",
    ] {
        let source =
            format!("<input title=\"{reference}\">\n<input title=\"Search{reference}\">\n<input>");
        assert_eq!(
            label_finding_lines("Blank.html", &source),
            vec![1, 3],
            "{reference}"
        );
    }
    for codepoint in [
        9, 10, 11, 12, 13, 32, 160, 5760, 8192, 8193, 8194, 8195, 8196, 8197, 8198, 8199, 8200,
        8201, 8202, 8232, 8233, 8239, 8287, 12288,
    ] {
        let source = format!(
            "<input title=\"&#{codepoint};\">\n<input title=\"&#x{codepoint:x};\">\n<input title=\"&#X00{codepoint:X};\">\n<input title=\"Named\">\n<input>"
        );
        assert_eq!(
            label_finding_lines("Blank.html", &source),
            vec![1, 2, 3, 5],
            "{codepoint}"
        );
    }
}

fn label_finding_lines(path: &str, source: &str) -> Vec<usize> {
    analyze_sources(&BTreeMap::from([(path.to_owned(), source.to_owned())]))
        .into_iter()
        .filter(|finding| finding.code == "html-input-label")
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn ignores_escaped_markup_examples_when_tracking_ids() {
    let source = r#"<html lang="en">
<head><title>Examples</title><meta name="viewport" content="width=device-width"></head>
<body>
<pre>&lt;style id="sample"></pre>
<pre>&lt;style id="sample"></pre>
</body></html>"#;

    assert!(!codes(source).contains("html-duplicate-id"));
}

#[test]
fn reports_unmuted_autoplay_and_unlabelled_graphics() {
    let source = r#"<video
  autoplay
  src="intro.mp4"></video>
<svg>
  <path d="M0 0h10v10z"></path>
</svg>
<canvas></canvas>"#;
    let findings = analyze_sources(&BTreeMap::from([(
        "index.html".to_owned(),
        source.to_owned(),
    )]));
    let lines = |code: &str| {
        findings
            .iter()
            .filter(|finding| finding.code == code)
            .map(|finding| finding.line)
            .collect::<Vec<_>>()
    };

    assert_eq!(lines("html-video-autoplay-unmuted"), vec![1]);
    assert_eq!(lines("html-graphic-accessibility-name"), vec![4, 7]);
}

#[test]
fn accepts_muted_video_and_accessible_or_decorative_graphics() {
    let source = r#"<video autoplay muted src="intro.mp4"></video>
<video controls src="interview.mp4"></video>
<svg aria-hidden="true"><path></path></svg>
<svg role="presentation"><path></path></svg>
<svg><title>Quarterly sales</title><path></path></svg>
<button aria-label="Save"><svg><path></path></svg></button>
<canvas>Quarterly sales chart</canvas>
<svg><symbol id="check"><path></path></symbol></svg>
<script>const sample = '<video autoplay><svg></svg>';</script>
<!-- <video autoplay></video><canvas></canvas> -->"#;
    let new_codes = codes(source)
        .into_iter()
        .filter(|code| {
            code == "html-video-autoplay-unmuted" || code == "html-graphic-accessibility-name"
        })
        .collect::<BTreeSet<_>>();

    assert!(new_codes.is_empty());
}

#[test]
fn accepts_dynamic_svelte_media_accessibility_bindings_and_components() {
    let source = r#"<video autoplay={start} muted={silent}></video>
<svg aria-label={iconName}><path></path></svg>
<svg onmousemove={(event) => { point = event.clientX; }} role="presentation"></svg>
<svg {...restProps}><path></path></svg>
<Button title="Toggle theme"><svg><path></path></svg></Button>
<Video autoplay></Video>
<Canvas></Canvas>"#;
    let findings = analyze_sources(&BTreeMap::from([(
        "component.svelte".to_owned(),
        source.to_owned(),
    )]));

    assert!(findings.into_iter().all(|finding| {
        finding.code != "html-video-autoplay-unmuted"
            && finding.code != "html-graphic-accessibility-name"
    }));
}

#[test]
fn skips_malformed_attribute_and_branch_structures() {
    assert_eq!(attribute(r#"<div id="panel">"#, "id"), "panel");
    assert_eq!(attribute("<div id=panel>", "id"), "");
    assert_eq!(bound_attribute(r#"<input :id="'panel'">"#, "id"), "'panel'");
    assert_eq!(bound_attribute("<input :id=panel>", "id"), "");

    let malformed = BTreeSet::from(["@svelte:branch".to_owned()]);
    let valid = BTreeSet::from(["@svelte:branch:1".to_owned()]);
    assert!(!mutually_exclusive(&malformed, &valid));

    let source = r#"{:else}<div id="panel"></div>
<div id="panel"></div>{/if}"#;
    assert!(codes(source).contains("html-duplicate-id"));
}

#[test]
fn incomplete_head_does_not_hide_valid_document_findings() {
    let source = r#"<html lang="en">
<head>{% seo %}
<body><img src="https://example.test/image.png"></body></html>"#;

    assert!(!has_markup_template_in_head(source));
    assert!(!has_jekyll_seo_tag_in_head(source));
    assert_eq!(
        codes(source),
        BTreeSet::from([
            "html-img-alt".to_owned(),
            "html-missing-title".to_owned(),
            "html-missing-viewport".to_owned(),
        ])
    );
}
#[test]
fn skips_javadoc_package_metadata_and_redirect_viewports() {
    let package = analyze_sources(&BTreeMap::from([(
        "src/api/package.html".to_owned(),
        "<html><head></head><body>Package documentation</body></html>".to_owned(),
    )]));
    assert!(package.into_iter().all(|finding| {
        !matches!(
            finding.code.as_str(),
            "html-missing-lang" | "html-missing-title" | "html-missing-viewport"
        )
    }));

    let redirect = r#"<html lang="en"><head>
<meta http-equiv="refresh" content="0;url=api/index.html">
<title>Redirect</title></head><body></body></html>"#;
    assert!(!codes(redirect).contains("html-missing-viewport"));
}
