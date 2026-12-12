use std::collections::{BTreeMap, BTreeSet};

use super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;

const REQUIRED: &str = r#"<script lang="ts">
interface Props { id: string; value?: number }
let { id, value = $bindable() }: Props = $props();
</script>
<input {id} type="number" bind:value />"#;

const DEFAULT_SUFFIX: &str = r#"<script lang="ts">
export let id = 'tts-voice';
const listboxId = `${id}-options`;
const values = voices.map((voice) => { const id = voice.id; return id; });
</script>
<input id={`${id}-input`} aria-controls={listboxId} />"#;

const FIELD: &str = r#"<script>
export let label = '';
export let forId: string = '';
</script>
<div>{#if label}<label for={forId || undefined}>{label}</label>{/if}<slot /></div>"#;

const CONDITIONAL_SWITCH: &str = r#"<script lang="ts">
import Input from './Input.svelte';
export let id = 'switch';
export let mode: 'inline' | 'dropdown' | 'off' = 'inline';
</script>
{#if mode === 'dropdown'}
<input id={`${id}-input`} aria-label="Search"/>
{:else}
<Input {id}/>
{/if}"#;

fn findings(files: &[(&str, &str)], auxiliary: &[(&str, &str)]) -> Vec<(String, usize)> {
    let sources = files
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect::<BTreeMap<_, _>>();
    let auxiliary = auxiliary
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect::<BTreeMap<_, _>>();
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    analyze(&SourceAnalysisContext::with_auxiliary(
        &sources, &base, &changed, false, &auxiliary,
    ))
    .into_iter()
    .filter(|finding| finding.code == "html-input-label")
    .map(|finding| {
        assert_eq!(finding.message, "input lacks obvious label");
        assert_eq!(finding.confidence, "medium");
        assert_eq!(finding.end_line, finding.line);
        (finding.path, finding.line)
    })
    .collect()
}

fn producer(caller: &str, provider: &str) -> Vec<(String, usize)> {
    findings(
        &[("src/Input.svelte", provider), ("src/Page.svelte", caller)],
        &[],
    )
}

fn required_advisory() -> Vec<(String, usize)> {
    vec![("src/Input.svelte".to_owned(), 5)]
}

fn switch_findings(wrapper: &str, caller: &str) -> Vec<(String, usize)> {
    findings(
        &[
            ("src/Input.svelte", DEFAULT_SUFFIX),
            ("src/Switch.svelte", wrapper),
            ("src/Page.svelte", caller),
        ],
        &[],
    )
}

#[test]
fn svelte_delegated_labels_distinguish_exclusive_branches_from_duplicate_ids() {
    let caller = r#"<script>import Voice from './Input.svelte'; let engine='one';</script>
{#if engine === 'one'}
<label for="tts-voice-input">One</label><Voice/>
{:else if engine === 'two'}
<label for="tts-voice-input">Two</label><Voice/>
{:else}
<label for="tts-voice-input">Other</label><Voice/>
{/if}
<input/>"#;
    assert_eq!(
        producer(caller, DEFAULT_SUFFIX),
        vec![("src/Page.svelte".to_owned(), 9)]
    );
    let nested = "<script>import Voice from './Input.svelte'; let first=true; let second=true;</script>\n{#if first}{#if second}<label for=\"tts-voice-input\">A</label><Voice/>{:else}<label for=\"tts-voice-input\">B</label><Voice/>{/if}{:else}<label for=\"tts-voice-input\">C</label><Voice/>{/if}\n<input/>";
    assert_eq!(
        producer(nested, DEFAULT_SUFFIX),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
    for conflicting in [
        "<label for=\"tts-voice-input\">Name</label>{#if first}<Voice/>{/if}{#if second}<Voice/>{/if}",
        "{#if first}<label for=\"tts-voice-input\">Name</label><Voice/><Voice/>{/if}",
        "{#if first}<label for=\"tts-voice-input\">Name</label>{:else}<Voice/>{/if}",
    ] {
        let source = format!(
            "<script>import Voice from './Input.svelte'; let first=true; let second=true;</script>\n{conflicting}"
        );
        assert_eq!(
            producer(&source, DEFAULT_SUFFIX),
            vec![("src/Input.svelte".to_owned(), 6)],
            "{conflicting}"
        );
    }
}

#[test]
fn svelte_delegated_labels_name_active_callers_and_exclude_literal_disabled_branches() {
    let caller = r#"<script>import Switch from './Switch.svelte'; let requested='inline';</script>
<label for="active-input">Name</label><Switch id="active" mode="inline"/>
<Switch mode="dropdown"/>
<input/>"#;
    assert_eq!(
        switch_findings(CONDITIONAL_SWITCH, caller),
        vec![("src/Page.svelte".to_owned(), 4)]
    );
    let dynamic_named = caller.replace("mode=\"inline\"", "mode={requested}");
    assert_eq!(
        switch_findings(CONDITIONAL_SWITCH, &dynamic_named),
        vec![("src/Page.svelte".to_owned(), 4)]
    );
    let inactive = "<script>import Switch from './Switch.svelte';</script>\n<Switch mode=\"dropdown\"/>\n<input/>";
    assert_eq!(
        switch_findings(CONDITIONAL_SWITCH, inactive),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
    assert_eq!(
        switch_findings(CONDITIONAL_SWITCH, ""),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
}

#[test]
fn svelte_delegated_labels_retain_active_dynamic_bound_and_spread_callers() {
    for call in [
        "<Switch/>",
        "<Switch mode=\"inline\"/>",
        "<Switch mode={requested}/>",
        "<Switch bind:mode/>",
        "<Switch mode=\"dropdown\" {...props}/>",
        "<Switch mode=\"drop{suffix}\"/>",
        "<Switch mode/>",
    ] {
        let caller = format!(
            "<script>import Switch from './Switch.svelte'; let requested='inline'; let mode='inline'; const props={{mode:'inline'}}; const suffix='other';</script>\n{call}"
        );
        assert_eq!(
            switch_findings(CONDITIONAL_SWITCH, &caller),
            vec![("src/Input.svelte".to_owned(), 6)],
            "{call}"
        );
    }
    let mutated = CONDITIONAL_SWITCH.replace("</script>", "mode = 'inline';</script>");
    let bare = "<script>import Switch from './Switch.svelte';</script><Switch mode=\"dropdown\"/>";
    assert_eq!(
        switch_findings(&mutated, bare),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
}

#[test]
fn svelte_delegated_labels_use_literal_defaults_and_elseif_activation_paths() {
    let caller = "<script>import Switch from './Switch.svelte';</script>\n<Switch/>\n<input/>";
    let inactive_default = CONDITIONAL_SWITCH.replace("= 'inline';", "= 'dropdown';");
    assert_eq!(
        switch_findings(&inactive_default, caller),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
    let props = CONDITIONAL_SWITCH.replace(
        "export let id = 'switch';\nexport let mode: 'inline' | 'dropdown' | 'off' = 'inline';",
        "let {id='switch', mode='dropdown'} = $props();",
    );
    assert_eq!(
        switch_findings(&props, caller),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
    let elseif = CONDITIONAL_SWITCH.replace(
        "{:else}",
        "{:else if mode === 'off'}<span>Off</span>{:else}",
    );
    let caller = "<script>import Switch from './Switch.svelte';</script>\n<Switch mode=\"off\"/><Switch mode=\"dropdown\"/>\n<label for=\"active-input\">Name</label><Switch id=\"active\" mode=\"inline\"/>\n<input/>";
    assert_eq!(
        switch_findings(&elseif, caller),
        vec![("src/Page.svelte".to_owned(), 4)]
    );
    let inequality = CONDITIONAL_SWITCH.replace(
        "{#if mode === 'dropdown'}\n<input id={`${id}-input`} aria-label=\"Search\"/>\n{:else}\n<Input {id}/>",
        "{#if (mode !== 'dropdown')}\n<Input {id}/>\n{:else}\n<input id={`${id}-input`} aria-label=\"Search\"/>",
    );
    assert_eq!(
        switch_findings(&inequality, caller),
        vec![
            ("src/Input.svelte".to_owned(), 6),
            ("src/Page.svelte".to_owned(), 4)
        ]
    );
    let named = "<script>import Switch from './Switch.svelte';</script>\n<label for=\"active-input\">Name</label><Switch id=\"active\" mode=\"inline\"/><Switch mode=\"dropdown\"/>\n<input/>";
    assert_eq!(
        switch_findings(&inequality, named),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
}

#[test]
fn svelte_delegated_labels_do_not_exclude_shadowed_or_compound_conditions() {
    let caller =
        "<script>import Switch from './Switch.svelte';</script><Switch mode=\"dropdown\"/>";
    let compound = CONDITIONAL_SWITCH
        .replace("export let id", "const allow=false; export let id")
        .replace("mode === 'dropdown'", "mode === 'dropdown' && allow");
    assert_eq!(
        switch_findings(&compound, caller),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
    let shadowed = CONDITIONAL_SWITCH.replace(
        "{#if mode === 'dropdown'}\n<input id={`${id}-input`} aria-label=\"Search\"/>\n{:else}\n<Input {id}/>\n{/if}",
        "<input id={`${id}-input`} aria-label=\"Search\"/>\n{#each ['inline'] as mode}{#if mode === 'inline'}<Input {id}/>{/if}{/each}",
    );
    assert_eq!(
        switch_findings(&shadowed, caller),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
    let conditional =
        CONDITIONAL_SWITCH.replace("<Input {id}/>", "{#each [1,2] as item}<Input {id}/>{/each}");
    let active = "<script>import Switch from './Switch.svelte';</script><label for=\"named-input\">Name</label><Switch id=\"named\" mode=\"inline\"/>";
    assert_eq!(
        switch_findings(&conditional, active),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
}

#[test]
fn svelte_labels_retain_external_hidden_and_mixed_variant_name_gaps() {
    let external = "<script>import {Label} from '@example/ui'; const id='name'; const hideLabel=true;</script>\n{#if !hideLabel}<Label for={id}>Name</Label>{/if}\n<input {id}/>";
    assert_eq!(
        findings(&[("src/Page.svelte", external)], &[]),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
    let variant = "<script>const id='name'; const label='Name'; const color=true;</script>\n<label for={id}>{label}</label>\n<input id={color ? `${id}-picker` : id}/>";
    assert_eq!(
        findings(&[("src/Page.svelte", variant)], &[]),
        vec![("src/Page.svelte".to_owned(), 3)]
    );
}

#[test]
fn svelte_projected_labels_allow_unrelated_repeated_siblings() {
    for body in [
        "<input id=\"name\"/><datalist>{#each items as item}<option value={item}/>{/each}</datalist>",
        "{#each items as item}<span>{item}</span>{/each}<input id=\"name\"/>",
        "<input id=\"name\"/><datalist>{#each items as item}<option value={item}/>{:else}<option value=\"none\"/>{/each}</datalist>",
    ] {
        let caller = format!(
            "<script>import Field from './Field.svelte'; const items=['one','two'];</script>\n<Field label=\"Name\" forId=\"name\">\n{body}\n</Field>\n<input/>"
        );
        assert_eq!(
            findings(
                &[("src/Field.svelte", FIELD), ("src/Page.svelte", &caller)],
                &[]
            ),
            vec![("src/Page.svelte".to_owned(), 5)],
            "{body}"
        );
    }
}

#[test]
fn svelte_projected_labels_keep_repeated_and_unknown_rendering_visible() {
    for body in [
        "{#each items as item}<input id=\"name\"/>{/each}",
        "<input id=\"name\"/>{@html arbitrary}",
        "<input id=\"name\"/>{@render arbitrary()}",
        "{#snippet arbitrary()}<span>Name</span>{/snippet}<input id=\"name\"/>",
    ] {
        let caller = format!(
            "<script>import Field from './Field.svelte'; const items=['one','two'];</script>\n<Field label=\"Name\" forId=\"name\">\n{body}\n</Field>\n<input/>"
        );
        assert_eq!(
            findings(
                &[("src/Field.svelte", FIELD), ("src/Page.svelte", &caller)],
                &[]
            ),
            vec![
                ("src/Page.svelte".to_owned(), 3),
                ("src/Page.svelte".to_owned(), 5)
            ],
            "{body}"
        );
    }
    let repeated_wrapper = "<script>import Field from './Field.svelte'; const items=['one','two'];</script>\n{#each items as item}<Field label=\"Name\" forId=\"name\"><input id=\"name\"/></Field>{/each}\n<input/>";
    assert_eq!(
        findings(
            &[
                ("src/Field.svelte", FIELD),
                ("src/Page.svelte", repeated_wrapper)
            ],
            &[]
        ),
        vec![
            ("src/Page.svelte".to_owned(), 2),
            ("src/Page.svelte".to_owned(), 3)
        ]
    );
}

#[test]
fn svelte_delegated_labels_require_actual_observed_names_for_required_props() {
    let caller = r#"<script>import Numeric from './Input.svelte'; const id = unique();</script>
<label for="latitude-input-{id}">Latitude</label>
<Numeric id="latitude-input-{id}" />
<label for="longitude-input-{id}">{translate('Longitude')}</label>
<Numeric id="longitude-input-{id}" />"#;
    assert!(producer(caller, REQUIRED).is_empty());
    assert_eq!(producer("", REQUIRED), required_advisory());
    for call in [
        "<Numeric />",
        "<Numeric id=\"unlabelled\" />",
        "<Numeric id={makeId()} />",
        "<Numeric id=\"latitude-input-{id}\" {...props} />",
    ] {
        let source = format!("{caller}\n{call}");
        assert_eq!(producer(&source, REQUIRED), required_advisory(), "{call}");
    }
}

#[test]
fn svelte_delegated_labels_resolve_configured_aliases_without_equating_ids_to_names() {
    let named = r#"<script>import Numeric from '#lib/Input.svelte';</script>
<label for="latitude">Latitude</label><Numeric id="latitude" />"#;
    let config = [("package.json", r##"{"imports":{"#lib/*":"./src/*"}}"##)];
    assert!(
        findings(
            &[("src/Input.svelte", REQUIRED), ("src/Page.svelte", named)],
            &config
        )
        .is_empty()
    );
    assert_eq!(
        findings(
            &[("src/Input.svelte", REQUIRED), ("src/Page.svelte", named)],
            &[]
        ),
        required_advisory()
    );
    let bare = named.replace("<label for=\"latitude\">Latitude</label>", "");
    assert_eq!(
        findings(
            &[("src/Input.svelte", REQUIRED), ("src/Page.svelte", &bare)],
            &config
        ),
        required_advisory()
    );
}

#[test]
fn svelte_delegated_labels_resolve_extensionless_exact_aliases() {
    let named = r#"<script>import Numeric from '#numeric';</script>
<label for="latitude">Latitude</label><Numeric id="latitude" />"#;
    assert!(
        findings(
            &[("src/Input.svelte", REQUIRED), ("src/Page.svelte", named)],
            &[(
                "package.json",
                r##"{"imports":{"#numeric":"./src/Input.svelte"}}"##
            )]
        )
        .is_empty()
    );
}

#[test]
fn svelte_delegated_labels_observe_default_ids_and_native_suffix_mapping() {
    let caller = r#"<script>import Voice from './Input.svelte';</script>
<label for="tts-voice-input">TTS Voice</label><Voice />
<label for="realtime-voice-input">Realtime Voice</label><Voice id="realtime-voice" />"#;
    assert!(producer(caller, DEFAULT_SUFFIX).is_empty());
    for bad in [
        "<Voice />",
        "<Voice id=\"realtime-voice\" />",
        "<Voice id=\"other\" />",
    ] {
        let unnamed = format!(
            "<script>import Voice from './Input.svelte';</script>\n<label for=\"wrong\">Voice</label>{bad}"
        );
        assert_eq!(
            producer(&unnamed, DEFAULT_SUFFIX),
            vec![("src/Input.svelte".to_owned(), 6)],
            "{bad}"
        );
    }
}

#[test]
fn svelte_delegated_labels_reuse_source_proven_native_label_wrappers() {
    let caller = r#"<script>import Voice from './Input.svelte'; import Field from './Field.svelte';</script>
<Field label={translate('Voice')} forId="tts-voice-input"><Voice /></Field>"#;
    let files = [
        ("src/Input.svelte", DEFAULT_SUFFIX),
        ("src/Field.svelte", FIELD),
        ("src/Page.svelte", caller),
    ];
    assert!(findings(&files, &[]).is_empty());
    for bad in [
        caller.replace("tts-voice-input", "wrong"),
        caller.replace("label={translate('Voice')}", "label=\"\""),
        caller.replace("<Voice />", "<Voice /><Voice />"),
    ] {
        assert_eq!(
            findings(
                &[
                    ("src/Input.svelte", DEFAULT_SUFFIX),
                    ("src/Field.svelte", FIELD),
                    ("src/Page.svelte", &bad)
                ],
                &[]
            ),
            vec![("src/Input.svelte".to_owned(), 6)]
        );
    }
    assert_eq!(
        findings(
            &[
                ("src/Input.svelte", DEFAULT_SUFFIX),
                ("src/Field.svelte", "<slot />"),
                ("src/Page.svelte", caller)
            ],
            &[]
        ),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
}

#[test]
fn svelte_delegated_labels_keep_one_valid_and_one_invalid_file_visible_at_producer() {
    let valid = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    let invalid =
        "<script>import Input from './Input.svelte';</script>\n<Input id=\"unlabelled\" />";
    assert_eq!(
        findings(
            &[
                ("src/Input.svelte", REQUIRED),
                ("src/Good.svelte", valid),
                ("src/Bad.svelte", invalid)
            ],
            &[]
        ),
        required_advisory()
    );
}

#[test]
fn svelte_delegated_labels_retain_escaped_or_unknown_consumer_identity() {
    let valid = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    for other in [
        "<script>import Input from './Input.svelte'; register(Input);</script>",
        "<script>import Input from './Input.svelte'; const Input = Other;</script><Input id=\"name\" />",
        "<script>import Input from './Input.svelte'; Input = Other;</script><Input id=\"name\" />",
        "<script module>import Input from './Input.svelte'; export { Input };</script>",
        "<script>import Input from './Input.svelte';</script><svelte:component this={Input} />",
        "<script>import Input from './Input.svelte';</script>{@const Control = Input}<Control />",
        "<script>import Input from './Input.svelte';</script>{#each controls as Input}<Input />{/each}",
    ] {
        assert_eq!(
            findings(
                &[
                    ("src/Input.svelte", REQUIRED),
                    ("src/Good.svelte", valid),
                    ("src/Other.svelte", other)
                ],
                &[]
            ),
            required_advisory(),
            "{other}"
        );
    }
    assert_eq!(
        producer(
            "<script>import Input from './Missing.svelte';</script><Input id=\"name\" />",
            REQUIRED
        ),
        required_advisory()
    );
}

#[test]
fn svelte_delegated_labels_retain_reexported_or_indirect_consumers() {
    let valid = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    for other in [
        "export { default as Input } from './Input.svelte';",
        "export {\n default as Input\n} from './Input.svelte';",
        "import * as Controls from './Input.svelte';",
        "import { default as Input } from './Input.svelte';",
        "import {\n default as Input\n} from './Input.svelte';",
        "const Input = import('./Input.svelte');",
        "const Input = import(`./Input.svelte`);",
        "const Input = require('./Input.svelte');",
        "import './Input.svelte';",
    ] {
        for (path, source) in [
            ("src/Other.ts", other.to_owned()),
            ("src/Other.svelte", format!("<script>{other}</script>")),
            (
                "src/Other.svelte",
                format!("<script module>{other}</script>"),
            ),
            (
                "src/Other.svelte",
                format!("<p>It's a control.</p><script>{other}</script>"),
            ),
        ] {
            assert_eq!(
                findings(
                    &[
                        ("src/Input.svelte", REQUIRED),
                        ("src/Good.svelte", valid),
                        (path, &source)
                    ],
                    &[]
                ),
                required_advisory(),
                "{path}: {other}"
            );
        }
    }
}

#[test]
fn svelte_delegated_labels_require_distinct_rendered_control_ids() {
    let valid = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    for duplicate in [
        "<Input id=\"name\" />",
        "<input id=\"name\" />",
        "<div id=\"name\"></div>",
    ] {
        assert_eq!(
            producer(&format!("{valid}{duplicate}"), REQUIRED),
            required_advisory(),
            "{duplicate}"
        );
    }
    let aliases = "<script>import Input from './Input.svelte'; import Other from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" /><Other id=\"name\" />";
    assert_eq!(producer(aliases, REQUIRED), required_advisory());
    let other = "<script>export let target: string;</script>\n<input id={target} />";
    let caller = "<script>import Input from './Input.svelte'; import Other from './OtherInput.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" /><Other target=\"name\" />";
    assert_eq!(
        findings(
            &[
                ("src/Input.svelte", REQUIRED),
                ("src/OtherInput.svelte", other),
                ("src/Page.svelte", caller)
            ],
            &[]
        ),
        vec![
            ("src/Input.svelte".to_owned(), 5),
            ("src/OtherInput.svelte".to_owned(), 2)
        ]
    );
}

#[test]
fn svelte_delegated_labels_keep_named_and_empty_label_consumers_separate() {
    let good = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    for label in [
        "<label for=\"name\"></label>",
        "<label for=\"name\"> </label>",
        "<label for=\"other\">Other</label>",
        "<label for=\"name\">{#if enabled}Name{/if}</label>",
        "<label for=\"name\"><span hidden>Name</span></label>",
        "<div hidden><label for=\"name\">Name</label></div>",
        "<label for=\"name\" {...props}>Name</label>",
        "<label for=\"name\" style={style}>Name</label>",
        "<label for=\"other\" for=\"name\">Name</label>",
    ] {
        let bad = format!(
            "<script>import Input from './Input.svelte';</script>\n{label}<Input id=\"name\" />"
        );
        assert_eq!(
            findings(
                &[
                    ("src/Input.svelte", REQUIRED),
                    ("src/Good.svelte", good),
                    ("src/Bad.svelte", &bad)
                ],
                &[]
            ),
            required_advisory(),
            "{label}"
        );
    }
}

#[test]
fn svelte_delegated_labels_ignore_comment_and_string_pseudoconsumers() {
    let caller = r#"<script>
import Input from './Input.svelte';
const example = 'register(Input)';
// register(Input)
</script>
<label for="name">Name</label><Input id="name" />
<!-- <Input /> -->"#;
    assert!(producer(caller, REQUIRED).is_empty());
}

#[test]
fn svelte_delegated_labels_keep_mutated_or_shadowed_id_ownership_uncertain() {
    let named = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    for provider in [
        REQUIRED.replace(
            "let { id, value = $bindable() }: Props = $props();",
            "let { id, value = $bindable() }: Props = $props(); id = other;",
        ),
        REQUIRED.replace(
            "let { id, value = $bindable() }: Props = $props();",
            "let { id, value = $bindable() }: Props = $props(); ({ id } = other);",
        ),
        REQUIRED.replace("<input", "{#each values as id}<input") + "{/each}",
        REQUIRED.replace("<input", "<Unknown bind:value={id} /><input"),
        REQUIRED.replace(
            "<input",
            "<button onclick={() => id = 'other'}>Change</button><input",
        ),
    ] {
        let actual = producer(named, &provider);
        assert_eq!(actual.len(), 1, "{provider}");
        assert_eq!(actual[0].0, "src/Input.svelte");
    }
    let shadowed = r#"<script>import Input from './Input.svelte';</script>
<label for={id}>Name</label>{#each ids as id}<Input {id} />{/each}"#;
    assert_eq!(producer(shadowed, REQUIRED), required_advisory());
}

#[test]
fn svelte_delegated_labels_reject_destructuring_writes_to_public_id_defaults() {
    let caller = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input />";
    for statement in [
        "[id, other] = ['actual', 0];",
        "[other, id] = [0, 'actual'];",
        "({ id, other } = source);",
        "({ key: id, other } = source);",
        "[{ key: [id, other] }] = source;",
        "[...id] = source;",
        "({ nested: { ...id } } = source);",
        "[id = 'actual', other] = source;",
        "for ([id, other] of values) {}",
        "function local() { let id = 'local'; id++; } ({ key: id } = source);",
    ] {
        let provider = format!(
            "<script>\nexport let id = 'name'; let other;\n{statement}\n</script>\n<input {{id}} />"
        );
        assert_eq!(
            producer(caller, &provider),
            vec![("src/Input.svelte".to_owned(), 5)],
            "{statement}"
        );
    }
}

#[test]
fn svelte_delegated_labels_preserve_reads_members_and_local_destructuring_shadows() {
    let caller = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input />";
    for statement in [
        "consume([id, other]);",
        "({ id: other } = source);",
        "({ [id]: other } = source);",
        "[other = id] = source;",
        "({ key: other = id } = source);",
        "[state.id, other] = source;",
        "[state[id], other] = source;",
        "({ key: state[id] } = source);",
        "function local() { let id = 'local'; [id, other] = source; }",
        "function local() { let { key: id = 'local' } = source; [id, other] = source; }",
        "function local() { let [id, other] = source; ({ id, other } = source); }",
        "function local() { { const id = 'local'; [id] = source; } { let {key: id} = source; id++; } consume(id); }",
        "const example = '[id, other] = source'; /* ({ id, other } = source) */",
    ] {
        let provider = format!(
            "<script>\nexport let id = 'name'; let other;\n{statement}\n</script>\n<input {{id}} />"
        );
        assert!(producer(caller, &provider).is_empty(), "{statement}");
    }
}

#[test]
fn svelte_delegated_labels_reject_template_destructuring_writes_to_public_ids() {
    let caller = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input />";
    let provider = r#"<script>export let id = 'name'; let other;</script>
<button onclick={() => { [id, other] = ['actual', 0]; }}>Change</button>
<input {id} />"#;
    assert_eq!(
        producer(caller, provider),
        vec![("src/Input.svelte".to_owned(), 3)]
    );
}

#[test]
fn svelte_delegated_labels_require_visible_corendered_nonempty_label_evidence() {
    for label in [
        "<label for=\"name\"></label>",
        "<label for=\"name\"> </label>",
        "<label for=\"name\" hidden>Name</label>",
        "<label for=\"name\" style=\"display:none\">Name</label>",
        "{#if enabled}<label for=\"name\">Name</label>{/if}",
        "{#snippet unused()}<label for=\"name\">Name</label>{/snippet}",
        "&lt;label for=\"name\">Name&lt;/label>",
    ] {
        let caller = format!(
            "<script>import Input from './Input.svelte';</script>\n{label}<Input id=\"name\" />"
        );
        assert_eq!(producer(&caller, REQUIRED), required_advisory(), "{label}");
    }
    let same_branch = "<script>import Input from './Input.svelte';</script>\n{#if enabled}<label for=\"name\">Name</label><Input id=\"name\" />{/if}";
    assert!(producer(same_branch, REQUIRED).is_empty());
    let unrelated_loop = "<script>import Input from './Input.svelte';</script>\n{#each options as option}<span>{option}</span>{/each}<label for=\"name\">Name</label><Input id=\"name\" />";
    assert!(producer(unrelated_loop, REQUIRED).is_empty());
}

#[test]
fn svelte_delegated_labels_follow_source_proven_forwarding_chains() {
    let forwarding = r#"<script>import Input from './Input.svelte'; export let id = 'forwarded';</script>
<div><Input {id} /></div>"#;
    let named = r#"<script>import Forward from './Forward.svelte';</script>
<label for="outer-input">Name</label><Forward id="outer" />"#;
    assert!(
        findings(
            &[
                ("src/Input.svelte", DEFAULT_SUFFIX),
                ("src/Forward.svelte", forwarding),
                ("src/Page.svelte", named)
            ],
            &[]
        )
        .is_empty()
    );
    let bare = named.replace("<label for=\"outer-input\">Name</label>", "");
    assert_eq!(
        findings(
            &[
                ("src/Input.svelte", DEFAULT_SUFFIX),
                ("src/Forward.svelte", forwarding),
                ("src/Page.svelte", &bare)
            ],
            &[]
        ),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
    let conditional = forwarding
        .replace(
            "export let id = 'forwarded';",
            "export let id = 'forwarded'; export let enabled = true;",
        )
        .replace(
            "<div><Input {id} /></div>",
            "{#if enabled}<Input {id} />{/if}",
        );
    assert!(
        findings(
            &[
                ("src/Input.svelte", DEFAULT_SUFFIX),
                ("src/Forward.svelte", &conditional),
                ("src/Page.svelte", named),
            ],
            &[]
        )
        .is_empty()
    );
    assert_eq!(
        findings(
            &[
                ("src/Input.svelte", DEFAULT_SUFFIX),
                ("src/Forward.svelte", &conditional),
                ("src/Page.svelte", &bare),
            ],
            &[]
        ),
        vec![("src/Input.svelte".to_owned(), 6)]
    );
}

#[test]
fn svelte_delegated_labels_do_not_borrow_unforwarded_accessibility_attributes() {
    let caller = "<script>import Input from './Input.svelte';</script>\n<Input id=\"name\" aria-label=\"Name\" />";
    assert_eq!(producer(caller, REQUIRED), required_advisory());
}

#[test]
fn svelte_delegated_labels_accept_literal_props_defaults_and_plain_exported_props() {
    let caller = "<script>import Input from './Input.svelte';</script>\n<label for=\"default-input\">Name</label><Input />";
    let default = "<script>let { id = 'default' }: { id?: string } = $props();</script>\n<input id={`${id}-input`} />";
    assert!(producer(caller, default).is_empty());
    let required = "<script>export let id: string;</script>\n<input {id} />";
    let named = "<script>import Input from './Input.svelte';</script>\n<label for=\"name\">Name</label><Input id=\"name\" />";
    assert!(producer(named, required).is_empty());
    assert_eq!(
        producer(
            "<script>import Input from './Input.svelte';</script>\n<Input />",
            required
        ),
        vec![("src/Input.svelte".to_owned(), 2)]
    );
}

#[test]
fn svelte_delegated_labels_keep_shared_consumer_providers_and_snapshots_independent() {
    for (first, second) in [("First", "Second"), ("Second", "First")] {
        for (named, unnamed) in [("first", second), ("second", first), ("first", second)] {
            let caller = format!(
                "<script>import First from './{first}.svelte'; import Second from './{second}.svelte';</script>\n<label for=\"{named}\">Name</label><First id=\"first\"/><Second id=\"second\"/>"
            );
            let first_path = format!("src/{first}.svelte");
            let second_path = format!("src/{second}.svelte");
            for newline in ["\n", "\r\n"] {
                let provider = REQUIRED.replace('\n', newline);
                let caller = caller.replace('\n', newline);
                assert_eq!(
                    findings(
                        &[
                            (&first_path, &provider),
                            (&second_path, &provider),
                            ("src/Page.svelte", &caller),
                        ],
                        &[],
                    ),
                    vec![(format!("src/{unnamed}.svelte"), 5)],
                    "named {named}; provider order {first}, {second}"
                );
            }
        }
    }
}

#[test]
fn svelte_delegated_labels_require_names_at_every_used_alias_not_every_import() {
    let imports = "<script>import Input from './Input.svelte'; import Other from './Input.svelte';</script>\n";
    for named in ["Input", "Other"] {
        for newline in ["\n", "\r\n"] {
            let provider = REQUIRED.replace('\n', newline);
            let caller = format!("{imports}<label for=\"name\">Name</label><{named} id=\"name\"/>")
                .replace('\n', newline);
            assert!(producer(&caller, &provider).is_empty(), "{named}");
            let unnamed = if named == "Input" { "Other" } else { "Input" };
            let mixed = format!("{caller}<{unnamed} id=\"unlabelled\"/>");
            assert_eq!(producer(&mixed, &provider), required_advisory(), "{named}");
        }
    }
}
