use std::collections::BTreeMap;

use super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;

const FIELD: &str = r#"<script lang="ts">
export let label = '';
export let forId: string = '';
</script>
<div>
{#if label}<label for={forId || undefined}>{label}</label>{/if}
<div><slot /></div>
</div>"#;

const ROW: &str = r#"<script>
export let label = '';
const labelId = `setting-${unique()}`;
</script>
<div>
<label for={`${labelId}-control`}><slot name="label">{label}</slot></label>
<div><slot {labelId} /></div>
</div>"#;

fn lines(caller: &str, provider: &str) -> Vec<usize> {
    component_lines(caller, provider, &[])
}

fn component_lines(caller: &str, provider: &str, components: &[(&str, &str)]) -> Vec<usize> {
    let mut sources = BTreeMap::from([
        ("src/pages/Page.svelte".to_owned(), caller.to_owned()),
        ("src/Field.svelte".to_owned(), provider.to_owned()),
    ]);
    sources.extend(
        components
            .iter()
            .map(|(path, source)| ((*path).to_owned(), (*source).to_owned())),
    );
    analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|finding| {
            finding.code == "html-input-label" && finding.path == "src/pages/Page.svelte"
        })
        .map(|finding| {
            assert_eq!(finding.confidence, "medium");
            assert_eq!(finding.end_line, finding.line);
            assert_eq!(finding.message, "input lacks obvious label");
            finding.line
        })
        .collect()
}

#[test]
fn svelte_project_labels_resolve_relative_default_imports_and_aliases() {
    let caller = r#"<script>import LocalField from '../Field.svelte';</script>
<LocalField label={translate('Name')} forId="name">
  <div><input id="name" /></div>
</LocalField>
<LocalField label="Email" forId={target}><input id={target} /></LocalField>
<input id="name" />"#;
    assert_eq!(lines(caller, FIELD), vec![6]);
    assert_eq!(lines(caller, "<slot />"), vec![3, 5, 6]);
}

#[test]
fn svelte_project_labels_retain_mismatched_absent_or_empty_caller_evidence() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Name" forId="name"><input id="different" /></Field>
<Field forId="name"><input id="name" /></Field>
<Field label="" forId="name"><input id="name" /></Field>
<Field label={''} forId="name"><input id="name" /></Field>
<Field label="Name"><input id="name" /></Field>
<Field label="Name" forId="name"><input /></Field>
<Field label="Name" forId={makeId()}><input id={makeId()} /></Field>
<Field label="Name" forId="prefix-{makeId()}"><input id="prefix-{makeId()}" /></Field>
<Field label="Name" forId="name" {...props}><input id="name" /></Field>
<Field label={``} forId="name"><input id="name" /></Field>
<Field label={`  `} forId="name"><input id="name" /></Field>"#;
    assert_eq!(lines(caller, FIELD), (2..=12).collect::<Vec<_>>());
}

#[test]
fn svelte_project_labels_do_not_certify_unknown_named_or_nonrendered_children() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Unknown label="Name" forId="name"><input id="name" /></Unknown>
<Field label="Name" forId="name"><Unknown><input id="name" /></Unknown></Field>
<Field label="Name" forId="name"><div slot="other"><input id="name" /></div></Field>
<Field label="Name" forId="name">{#snippet child()}<input id="name" />{/snippet}</Field>
<Field label="Name" forId="name">{#if other}<input id="name" />{:else}<input id="other" />{/if}</Field>
<Field label="Name" forId="name"><input id="name" /><input type="hidden" /></Field>"#;
    assert_eq!(lines(caller, FIELD), vec![2, 3, 4, 5, 6, 7]);
}

#[test]
fn svelte_project_labels_reject_competing_target_ids_on_non_input_elements() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Name" forId="name"><button id="name">Other</button><input id="name" /></Field>
<Field label="Name" forId="name"><div id="name"><input id="name" /></div></Field>
<Field label="Name" forId={target}><span id={target}></span><input id={target} /></Field>
<Field label="Name" forId="name"><input id="name" /><button id="name">Other</button></Field>
<Field label="Name" forId="name"><button id="other">Other</button><div id={unrelated}><input id="name" /></div></Field>
<Field label="Name" forId={target}><div id={unrelated}><input id={target} /></div></Field>"#;
    assert_eq!(lines(caller, FIELD), vec![2, 3, 4, 5]);
}

#[test]
fn svelte_project_labels_reject_competing_slot_binding_targets() {
    let caller = r#"<script>import Row from '../Field.svelte';</script>
<Row label="Name" let:labelId><button id={`${labelId}-control`}>Other</button><input id={`${labelId}-control`} /></Row>
<Row label="Name" let:labelId><div id={`${labelId}-control`}><input id={`${labelId}-control`} /></div></Row>
<Row label="Name" let:labelId><span id={`${labelId}-other`}></span><input id={`${labelId}-control`} /></Row>"#;
    assert_eq!(lines(caller, ROW), vec![2, 3]);
}

#[test]
fn svelte_project_labels_reject_competing_provider_target_ids() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Name" forId="name"><input id="name" /></Field>"#;
    for provider in [
        FIELD.replace("<div>", "<div id={forId}>"),
        FIELD.replace("<label for=", "<label id={forId} for="),
        FIELD.replace("<div>", "<div id={`${forId}`}>"),
        FIELD.replace("<div>", "<div id={'name'}>"),
        FIELD.replace("<div>", "<div id={forId||undefined}>"),
        FIELD.replace(
            "<div><slot /></div>",
            "<div id={forId || undefined}><slot /></div>",
        ),
        FIELD.replace("<div>", "<div id=\"name\">"),
    ] {
        assert_eq!(lines(caller, &provider), vec![2], "{provider}");
    }
    for provider in [
        FIELD.replace("<div>", "<div id=\"decoration\">"),
        FIELD.replace("<div>", "<div id={containerId}>"),
    ] {
        assert!(lines(caller, &provider).is_empty(), "{provider}");
    }
    let static_provider = FIELD.replace("<div>", "<div id=\"name\">");
    let other = caller.replace("\"name\"", "\"other\"");
    assert!(lines(&other, &static_provider).is_empty());

    let slot_caller = r#"<script>import Row from '../Field.svelte';</script>
<Row label="Name" let:labelId><input id={`${labelId}-control`} /></Row>"#;
    let competing_slot = ROW.replace("<div>", "<div id={`${labelId}-control`}>");
    assert_eq!(lines(slot_caller, &competing_slot), vec![2]);
    let unrelated_slot = ROW.replace("<div>", "<div id={`${labelId}-decoration`}>");
    assert!(lines(slot_caller, &unrelated_slot).is_empty());
}

#[test]
fn svelte_project_labels_require_rendered_provider_labels_and_default_slots() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Name" forId="name"><input id="name" /></Field>"#;
    for provider in [
        FIELD.replace("for={forId || undefined}", "for={other}"),
        FIELD.replace("{label}</label>", "{description}</label>"),
        FIELD.replace("{#if label}", "{#if enabled}"),
        FIELD.replace("<slot />", "<slot name=\"other\" />"),
        FIELD.replace("<slot />", "{#if enabled}<slot />{/if}"),
        FIELD.replace("<slot />", "{#snippet child()}<slot />{/snippet}"),
        FIELD.replace("<slot />", ""),
        FIELD.replace("<slot />", "<input id={forId} /><slot />"),
        FIELD.replace("<div><slot /></div>", "<Unknown><slot /></Unknown>"),
        FIELD.replace("<label for=", "<label {...props} for="),
        FIELD.replace(
            "export let label = '';",
            "export let label = ''; label = '';",
        ),
    ] {
        assert_eq!(lines(caller, &provider), vec![2], "{provider}");
    }
}

#[test]
fn svelte_project_labels_respect_import_identity_and_lexical_shadowing() {
    let caller = r#"<script>
import Field from '../Field.svelte';
const fake = "import Fake from '../Field.svelte'";
// import Commented from '../Field.svelte';
</script>
{#each components as Field}<Field label="Name" forId="name"><input id="name" /></Field>{/each}
<div let:Field><Field label="Name" forId="name"><input id="name" /></Field></div>
<Fake label="Name" forId="name"><input id="name" /></Fake>
<Commented label="Name" forId="name"><input id="name" /></Commented>
<Field label="Name" forId="name"><input id="name" /></Field>"#;
    assert_eq!(lines(caller, FIELD), vec![6, 7, 8, 9]);
    for script in [
        "import type Field from '../Field.svelte';",
        "import Field from '$lib/Field.svelte';",
        "import Field from '../Missing.svelte';",
        "import Field from '../../outside/Field.svelte';",
        "import Field from '../Field.svelte'; const Field = other;",
    ] {
        let caller = format!(
            "<script>{script}</script>\n<Field label=\"Name\" forId=\"name\"><input id=\"name\" /></Field>"
        );
        assert_eq!(lines(&caller, FIELD), vec![2], "{script}");
    }
    let module_shadow = r#"<script module>import Field from '../Field.svelte';</script>
<script>const Field = other;</script>
<Field label="Name" forId="name"><input id="name" /></Field>"#;
    assert_eq!(lines(module_shadow, FIELD), vec![3]);
    for late_script in ["import Field from '../Field.svelte';", "Field = other;"] {
        let caller = format!(
            "<script>import Field from '../Field.svelte';</script>\n<script module>{late_script}</script>\n<Field label=\"Name\" forId=\"name\"><input id=\"name\" /></Field>"
        );
        assert_eq!(lines(&caller, FIELD), vec![3], "{late_script}");
    }
}

#[test]
fn svelte_project_labels_follow_default_slot_bindings_and_single_interpolations() {
    let caller = r#"<script>import Row from '../Field.svelte';</script>
<Row label="Count" let:labelId><input id={`${labelId}-control`} /></Row>
<Row label="Count" let:labelId={local}><div><input id={`${local}-control`} /></div></Row>
<Row label="Count" let:labelId><input id={`${labelId}-wrong`} /></Row>
<Row label="Count"><input id={`${labelId}-control`} /></Row>
<Row label="Count" let:labelId>{#each values as labelId}<input id={`${labelId}-control`} />{/each}</Row>
<Row label="Count" let:labelId><div let:labelId><input id={`${labelId}-control`} /></div></Row>
<Row label={''} let:labelId><input id={`${labelId}-control`} /></Row>
<Row label="Count" let:labelId><span slot="label">Other</span><input id={`${labelId}-control`} /></Row>"#;
    assert_eq!(lines(caller, ROW), vec![4, 5, 6, 7, 8, 9]);
    for provider in [
        ROW.replace("<slot {labelId} />", "<slot {different} />"),
        ROW.replace("const labelId", "let labelId"),
        ROW.replace("<slot {labelId} />", "{#if enabled}<slot {labelId} />{/if}"),
    ] {
        assert_eq!(lines(caller, &provider), (2..=9).collect::<Vec<_>>());
    }
}

#[test]
fn svelte_project_labels_do_not_treat_arbitrary_ids_as_names() {
    let source = r#"<script lang="ts">let { id }: { id: string } = $props();</script>
<input {id} />
<input id="local-id" />"#;
    assert_eq!(lines(source, FIELD), vec![2, 3]);
}

#[test]
fn svelte_project_labels_retain_whitespace_text_and_shadowed_dynamic_targets() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label=" " forId="name"><input id="name" /></Field>
<Field label={'  '} forId="name"><input id="name" /></Field>
<Field label={null} forId="name"><input id="name" /></Field>
<Field label="Name" forId={target}>{#each values as target}<input id={target} />{/each}</Field>
<div>{@const Field = other}<Field label="Name" forId="name"><input id="name" /></Field></div>"#;
    assert_eq!(lines(caller, FIELD), vec![2, 3, 4, 5, 6]);
}

#[test]
fn svelte_project_labels_retain_dynamic_rendering_and_repeated_controls() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Name" forId="name"><input id="name" />{@render other()}</Field>
<Field label="Name" forId="name">{@html content}<input id="name" /></Field>
<Field label="Name" forId="name">{#each values as value}<input id="name" />{/each}</Field>
<Field label="Name" forId="name"><template><input id="name" /></template></Field>
<Field label="Name" forId="name"><slot><input id="name" /></slot></Field>
<Field label="Name" forId="name">{'@render ignored()'}<input id="name" /></Field>"#;
    assert_eq!(lines(caller, FIELD), vec![2, 3, 4, 5, 6]);
    assert_eq!(
        lines(
            "<script>import Field from '../Field.svelte';</script>\n<Field label=\"Name\" forId=\"name\"><input id=\"name\" /></Field>",
            &FIELD.replace("<slot />", "{@render other()}<slot />"),
        ),
        vec![2],
    );
}

#[test]
fn svelte_project_labels_ignore_unrelated_short_slot_wrapper_attributes() {
    let caller = r#"<script>import Row from '../Field.svelte';</script>
<Row x id="" label="Count" let:labelId><input id={`${labelId}-control`} /></Row>"#;
    assert!(lines(caller, ROW).is_empty());
    assert!(lines(caller, &ROW.replace("name=\"label\"", "name=\"caption\"")).is_empty());
}

const CONTENT_FRAME: &str = r#"<script>export let as = 'div';</script>
<svelte:element this={as}><slot /></svelte:element>
<slot name="help"></slot>"#;

const CONTENT_ICON: &str = r#"<script>export let className: string = 'spin';</script>
<div><svg class={className}><style>.spin { animation: turn 1s linear; }</style><path d="M0 0" /></svg></div>"#;

#[test]
fn svelte_project_labels_follow_resolved_content_without_borrowing_names() {
    let caller = r#"<script>import Field from '../Field.svelte'; import Frame from '../Frame.svelte'; import Icon from '../Icon.svelte';</script>
<Field label="Name" forId="name"><Frame><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame><Frame><input id="name" /></Frame></Frame></Field>
<Field label="Name" forId="name"><input id="name" /><button>{#if loading}<Icon />{:else}<span>Update</span>{/if}</button></Field>
<Field label="Name" forId="name"><Frame><input id="different" /></Frame></Field>
<Field label="Name" forId="name"><Unknown><input id="name" /></Unknown></Field>
<Field label="Name" forId="name"><Frame as={kind}><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as="input"><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame bind:as><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Icon id="name" /><input id="name" /></Field>
<Frame><input id="name" /></Frame>
<Field label="Name" forId="name"><Frame><input slot="help" id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame {...props}><input id="name" /></Frame></Field>
{#each values as Frame}<Field label="Name" forId="name"><Frame><input id="name" /></Frame></Field>{/each}
<Field label="Name" forId="name"><Frame as="span"><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Icon><input id="name" /></Icon></Field>
<Field label="Name" forId="name"><Icon {...props} /><input id="name" /></Field>
<Field label="" forId="name"><Frame><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as="svg"><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as="slot"><input id="name" /></Frame></Field>
<input />
<Field label="Name" forId="name"><Frame as="di{suffix}"><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as=""><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as="123"><input id="name" /></Frame></Field>
<Field label="Name" forId="name"><Frame as="h2"><input id="name" /></Frame></Field>"#;
    for ending in ["\n", "\r\n"] {
        assert_eq!(
            component_lines(
                &caller.replace('\n', ending),
                &FIELD.replace('\n', ending),
                &[
                    ("src/Frame.svelte", &CONTENT_FRAME.replace('\n', ending)),
                    ("src/Icon.svelte", &CONTENT_ICON.replace('\n', ending)),
                ],
            ),
            vec![
                5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 18, 19, 20, 21, 22, 23, 24
            ],
        );
    }
}

#[test]
fn svelte_project_labels_keep_unproven_component_content_opaque() {
    let caller = r#"<script>import Field from '../Field.svelte'; import Frame from '../Frame.svelte';</script>
<Field label="Name" forId="name"><Frame><input id="name" /></Frame></Field>
<input />"#;
    for frame in [
        "<div>{#if enabled}<slot />{/if}</div>",
        "<div>{#each values as value}<slot />{/each}</div>",
        "<slot /><slot />",
        "<slot name=\"help\" />",
        "<slot><input /></slot>",
        "<Unknown><slot /></Unknown>",
        "<svelte:component this={component}><slot /></svelte:component>",
        "<div {...props}><slot /></div>",
        "<div id={target}><slot /></div>",
        "<div use:replace><slot /></div>",
        "<div><input /><slot /></div>",
        "<slot />{@html content}",
        "<slot />{@render content()}",
        "<slot /><slot name=\"help\"><input /></slot>",
        "<svg><slot /></svg>",
        "<script>const sample = '<slot />';</script><div />",
        "<!-- <slot /> --><div />",
        "<script>export let as='div'; as='input';</script><svelte:element this={as}><slot /></svelte:element>",
        "<script>export let as='svg';</script><svelte:element this={as}><slot /></svelte:element>",
        "<script>export let as='di{suffix}';</script><svelte:element this={as}><slot /></svelte:element>",
        "<script>export let as='123';</script><svelte:element this={as}><slot /></svelte:element>",
    ] {
        assert_eq!(
            component_lines(caller, FIELD, &[("src/Frame.svelte", frame)]),
            vec![2, 3],
            "{frame}",
        );
    }
    let leaf_caller = r#"<script>import Field from '../Field.svelte'; import Icon from '../Icon.svelte';</script>
<Field label="Name" forId="name"><input id="name" /><Icon /></Field>
<input />"#;
    for icon in [
        "<svg id=\"name\"><path /></svg>",
        "<div ID=\"name\" />",
        "<button />",
        "<input id=\"name\" />",
        "<label for=\"name\">Other</label>",
        "<Unknown />",
        "{@html content}",
    ] {
        assert_eq!(
            component_lines(leaf_caller, FIELD, &[("src/Icon.svelte", icon)]),
            vec![2, 3],
            "{icon}",
        );
    }
}

#[test]
fn svelte_project_labels_keep_expression_boundaries_and_forward_native_targets() {
    let caller = r#"<script>import Field from '../Field.svelte';</script>
<Field label="Åssociate" forId="one">
  {#if enabled}<input data-check={count++ / 2 + (/[}>]/.test(value) ? count : 0)}
    data-template={`π ${`nested ${flag ? '}' : /* } */ /}/.test(value)}`}`} id="one" />{/if}
</Field>
<input {id} />
<input id="{id}" />
<input id=static />
<input id="id" />
<input title="Name" title="Other name" />
<label for={id}>Dynamic name</label>
<label for="static">Static name</label>
<input />"#;
    assert_eq!(lines(caller, FIELD), vec![9, 10, 13]);
}
