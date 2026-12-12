use std::collections::{BTreeMap, BTreeSet};

use crate::source_analysis_context::SourceAnalysisContext;

const FIELD: &str = r#"<script>
export let label = '';
export let forId = '';
</script>
<label for={forId}>{label}</label>
<slot />"#;
const CALLER: &str = r#"<script>import Field from '#lib/Field.svelte';</script>
<Field label="Name" forId="name"><input id="name" /></Field>
<input id="unlabelled" />"#;
const KIT_PACKAGE: &str = r#"{"devDependencies":{"@sveltejs/kit":"^2.0.0"}}"#;
const KIT_TSCONFIG: &str = r#"{"extends":"./.svelte-kit/tsconfig.json"}"#;

fn map(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect()
}

fn findings(sources: &[(&str, &str)], auxiliary: &[(&str, &str)]) -> Vec<(String, usize)> {
    let sources = map(sources);
    let auxiliary = map(auxiliary);
    let base = BTreeMap::new();
    let changed = BTreeSet::new();
    crate::html_rules::analyze(&SourceAnalysisContext::with_auxiliary(
        &sources, &base, &changed, false, &auxiliary,
    ))
    .into_iter()
    .filter(|finding| finding.code == "html-input-label")
    .map(|finding| {
        assert_eq!(finding.confidence, "medium");
        assert_eq!(finding.end_line, finding.line);
        assert_eq!(finding.message, "input lacks obvious label");
        (finding.path, finding.line)
    })
    .collect()
}

fn page_lines(caller: &str, auxiliary: &[(&str, &str)]) -> Vec<usize> {
    findings(
        &[
            ("web/src/pages/Page.svelte", caller),
            ("web/src/lib/Field.svelte", FIELD),
        ],
        auxiliary,
    )
    .into_iter()
    .map(|(path, line)| {
        assert_eq!(path, "web/src/pages/Page.svelte");
        line
    })
    .collect()
}

#[test]
fn svelte_alias_package_patterns_and_exact_targets_preserve_unlabelled_controls() {
    let package = r##"{"scripts":{"lint:check":"run"},"imports":{"#lib/*":"./src/lib/*","#field":"./src/lib/Field.svelte"}}"##;
    assert_eq!(
        page_lines(CALLER, &[("web/package.json", package)]),
        vec![3]
    );
    assert_eq!(
        page_lines(
            &CALLER.replace("#lib/Field.svelte", "#field"),
            &[("web/package.json", package)]
        ),
        vec![3]
    );
    assert_eq!(
        page_lines(
            &CALLER.replace("#lib/Field.svelte", "../lib/Field.svelte"),
            &[]
        ),
        vec![3]
    );
}

#[test]
fn svelte_alias_nearest_package_owns_imports_without_parent_fallback() {
    let package = r##"{"imports":{"#lib/*":"./src/lib/*"}}"##;
    let sources = [
        ("web/src/pages/Page.svelte", CALLER),
        ("web/src/lib/Field.svelte", FIELD),
        ("web/nested/src/Page.svelte", CALLER),
        ("web/nested/lib/Field.svelte", FIELD),
    ];
    assert_eq!(
        findings(
            &sources,
            &[
                ("web/package.json", package),
                (
                    "web/nested/package.json",
                    r##"{"imports":{"#lib/*":"./lib/*"}}"##
                ),
            ]
        ),
        vec![
            ("web/nested/src/Page.svelte".to_owned(), 3),
            ("web/src/pages/Page.svelte".to_owned(), 3)
        ]
    );
    for nested in ["{}", "{malformed", r##"{"imports":{"#lib/*":null}}"##] {
        assert_eq!(
            findings(
                &sources,
                &[
                    ("web/package.json", package),
                    ("web/nested/package.json", nested)
                ]
            ),
            vec![
                ("web/nested/src/Page.svelte".to_owned(), 2),
                ("web/nested/src/Page.svelte".to_owned(), 3),
                ("web/src/pages/Page.svelte".to_owned(), 3),
            ],
            "{nested}"
        );
    }
}

#[test]
fn svelte_alias_more_specific_mapping_blocks_general_provider_evidence() {
    for package in [
        r##"{"imports":{"#lib/*":"./src/lib/*","#lib/Field.svelte":"./wrong/Field.svelte"}}"##,
        r##"{"imports":{"#lib/*":"./src/lib/*","#lib/Field.svelte":{"default":"./src/lib/Field.svelte"}}}"##,
        r##"{"imports":{"#lib/*":"./src/lib/*","#lib/Field.svelte":null}}"##,
        r##"{"imports":{"#lib/*":"./src/lib/*","#lib/Field.svelte":"outside-package/Field.svelte"}}"##,
        r##"{"imports":{"#lib/*":"./src/lib/*","#lib/*":"./wrong/*"}}"##,
        r##"{"imports":{"#lib/*":["./src/lib/*"]}}"##,
        r##"{"imports":{"#lib/*":"../other/*"}}"##,
        r##"{"imports":{"#lib/*":"./src/lib/**"}}"##,
    ] {
        assert_eq!(
            page_lines(CALLER, &[("web/package.json", package)]),
            vec![2, 3],
            "{package}"
        );
    }
    let caller = CALLER.replace("#lib/Field.svelte", "#lib/../lib/Field.svelte");
    assert_eq!(
        page_lines(
            &caller,
            &[(
                "web/package.json",
                r##"{"imports":{"#lib/*":"./src/lib/*"}}"##
            )]
        ),
        vec![2, 3]
    );
}

#[test]
fn svelte_alias_tsconfig_paths_use_literal_base_url_and_single_targets() {
    let caller = CALLER.replace("#lib/Field.svelte", "@forms/Field.svelte");
    let config = r#"{
      // Explicit aliases are usable without evaluating extends or build tools.
      "compilerOptions": { "baseUrl": ".", "paths": { "@forms/*": ["src/lib/*"], }, },
    }"#;
    assert_eq!(
        page_lines(&caller, &[("web/tsconfig.json", config)]),
        vec![3]
    );
    let exact = caller.replace("@forms/Field.svelte", "@field");
    assert_eq!(
        page_lines(
            &exact,
            &[(
                "web/tsconfig.json",
                r#"{"compilerOptions":{"paths":{"@field":["./src/lib/Field.svelte"]}}}"#
            )]
        ),
        vec![3]
    );
    assert_eq!(
        page_lines(
            &caller,
            &[(
                "web/src/tsconfig.json",
                r#"{"compilerOptions":{"baseUrl":"..","paths":{"@forms/*":["src/lib/*"]}}}"#
            )]
        ),
        vec![3]
    );
    for config in [
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@forms/*":["missing/*","src/lib/*"]}}}"#,
        r#"{"compilerOptions":{"baseUrl":".","paths":{"@forms/*":"src/lib/*"}}}"#,
        r#"{"extends":"./unknown.json","compilerOptions":{"paths":{"@forms/*":["src/lib/*"]}}}"#,
        r#"{"compilerOptions":{"baseUrl":".","moduleSuffixes":[".native",""],"paths":{"@forms/*":["src/lib/*"]}}}"#,
        r#"{"compilerOptions":{"paths":{"@forms/*":["src/lib/*"],"@forms/*":["wrong/*"]}}}"#,
        "{ malformed",
    ] {
        assert_eq!(
            page_lines(&caller, &[("web/tsconfig.json", config)]),
            vec![2, 3],
            "{config}"
        );
    }
}

#[test]
fn svelte_alias_nearest_tsconfig_and_nested_package_stop_parent_paths() {
    let caller = CALLER.replace("#lib/Field.svelte", "@forms/Field.svelte");
    let config = r#"{"compilerOptions":{"paths":{"@forms/*":["src/lib/*"]}}}"#;
    for extra in [
        ("web/src/tsconfig.json", "{}"),
        ("web/src/tsconfig.json", "{ malformed"),
        ("web/src/package.json", "{}"),
    ] {
        assert_eq!(
            page_lines(&caller, &[("web/tsconfig.json", config), extra]),
            vec![2, 3]
        );
    }
}

#[test]
fn svelte_alias_kit_default_requires_package_and_static_configuration() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    let config = r#"import adapter from '@sveltejs/adapter-static';
/** @type {import('@sveltejs/kit').Config} */
const config = {
  // Irrelevant executable values do not determine the library directory.
  preprocess: vitePreprocess(),
  kit: { adapter: adapter({fallback: 'index.html'}), version: {
    name: (() => { const {hash} = buildInfo(); return hash || Date.now().toString(); })(),
  } },
  onwarn: (warning, handler) => { if (warning.code === 'unused') return; handler(warning); },
};
export default config;"#;
    assert_eq!(
        page_lines(
            &caller,
            &[
                ("web/package.json", KIT_PACKAGE),
                ("web/tsconfig.json", KIT_TSCONFIG),
                ("web/svelte.config.js", config),
            ]
        ),
        vec![3]
    );
    for auxiliary in [
        vec![("web/package.json", KIT_PACKAGE)],
        vec![("web/svelte.config.js", config)],
        vec![("web/package.json", "{}"), ("web/svelte.config.js", config)],
        vec![
            (
                "web/package.json",
                r#"{"description":"@sveltejs/kit","dependencies":{"svelte":"5"}}"#,
            ),
            ("web/svelte.config.js", config),
        ],
        vec![
            ("web/package.json", KIT_PACKAGE),
            ("web/svelte.config.js", config),
            ("web/src/package.json", "{}"),
        ],
    ] {
        assert_eq!(page_lines(&caller, &auxiliary), vec![2, 3]);
    }
}

#[test]
fn svelte_alias_kit_library_overrides_are_relative_to_own_config() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    let sources = [
        ("web/src/pages/Page.svelte", caller.as_str()),
        ("web/components/Field.svelte", FIELD),
        ("web/src/lib/Field.svelte", "<slot />"),
    ];
    for filename in [
        "web/svelte.config.js",
        "web/svelte.config.mjs",
        "web/svelte.config.ts",
    ] {
        assert_eq!(
            findings(
                &sources,
                &[
                    ("web/package.json", KIT_PACKAGE),
                    ("web/tsconfig.json", KIT_TSCONFIG),
                    (
                        filename,
                        "export default {kit: {files: {lib: 'components'}}};"
                    ),
                ]
            ),
            vec![("web/src/pages/Page.svelte".to_owned(), 3)]
        );
    }
    assert_eq!(
        findings(
            &sources,
            &[
                ("web/package.json", KIT_PACKAGE),
                (
                    "web/svelte.config.cjs",
                    "module.exports = {kit: {files: {lib: 'components'}}};"
                ),
            ]
        ),
        vec![("web/src/pages/Page.svelte".to_owned(), 3)]
    );
    assert_eq!(
        page_lines(
            &caller,
            &[
                ("web/package.json", KIT_PACKAGE),
                (
                    "web/svelte.config.js",
                    "export default {kit: {files: {lib: 'missing'}}};"
                ),
            ]
        ),
        vec![2, 3]
    );
}

#[test]
fn svelte_alias_kit_conflicting_malformed_and_dynamic_configs_stay_reportable() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    for config in [
        "export default makeConfig();",
        "export default {...defaults, kit: {}};",
        "export default {kit: {...defaults}};",
        "export default {kit: {[key]: value}};",
        "export default {kit: {files: {...files}}};",
        "export default {kit: {files: {lib: directory}}};",
        "export default {kit: {files: {lib: `src/lib`}}};",
        "export default {kit: {files: {lib: 'src/lib', lib: 'other'}}};",
        "export default {kit: {}, kit: other};",
        "export default {kit: {},, trailing: true};",
        "export default {kit: {alias: {'$lib': 'other'}}};",
        "const config = {kit:{}}; config.kit.files = unknown; export default config;",
        "let config = {kit:{}}; export default config;",
        "export default {kit: {files: };",
        "// export default {kit: {}};",
        "const description = 'export default {kit: {}}';",
        "export default {kit: {}}; export default {kit: {}};",
    ] {
        assert_eq!(
            page_lines(
                &caller,
                &[
                    ("web/package.json", KIT_PACKAGE),
                    ("web/svelte.config.js", config)
                ]
            ),
            vec![2, 3],
            "{config}"
        );
    }
    assert_eq!(
        page_lines(
            &caller,
            &[
                ("web/package.json", KIT_PACKAGE),
                ("web/svelte.config.js", "export default {kit:{}};"),
                (
                    "web/svelte.config.ts",
                    "export default {kit:{files:{lib:'other'}}};"
                ),
            ]
        ),
        vec![2, 3]
    );
    assert_eq!(
        page_lines(
            &caller,
            &[
                ("web/package.json", KIT_PACKAGE),
                ("web/svelte.config.js", "export default {kit:{}};"),
                (
                    "web/tsconfig.json",
                    r#"{"compilerOptions":{"paths":{"$lib/*":["other/*"]}}}"#
                ),
            ]
        ),
        vec![2, 3]
    );
}

#[test]
fn svelte_alias_import_comments_strings_missing_and_wrong_providers_do_not_label() {
    let caller = r##"<script>
import Field from '#lib/Field.svelte';
// import Commented from '#lib/Field.svelte';
const text = "import Fake from '#lib/Field.svelte'";
</script>
<Commented label="Name" forId="name"><input id="name" /></Commented>
<Fake label="Name" forId="name"><input id="name" /></Fake>
<Field label="Name" forId="name"><input id="name" /></Field>"##;
    let package = r##"{"imports":{"#lib/*":"./src/lib/*"}}"##;
    assert_eq!(
        page_lines(caller, &[("web/package.json", package)]),
        vec![6, 7]
    );
    for provider in [
        "<slot />",
        "<script>export let label='';export let forId='';</script><label for={different}>{label}</label><slot />",
    ] {
        assert_eq!(
            findings(
                &[
                    ("web/src/pages/Page.svelte", CALLER),
                    ("web/src/lib/Field.svelte", provider)
                ],
                &[("web/package.json", package)]
            ),
            vec![
                ("web/src/pages/Page.svelte".to_owned(), 2),
                ("web/src/pages/Page.svelte".to_owned(), 3),
            ]
        );
    }
    assert_eq!(
        findings(
            &[("web/src/pages/Page.svelte", CALLER)],
            &[("web/package.json", package)]
        ),
        vec![
            ("web/src/pages/Page.svelte".to_owned(), 2),
            ("web/src/pages/Page.svelte".to_owned(), 3),
        ]
    );
}

#[test]
fn svelte_alias_non_component_and_forbidden_package_targets_do_not_supply_names() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.js");
    let javascript = format!("export default `{FIELD}`;");
    let expected = vec![
        ("web/src/pages/Page.svelte".to_owned(), 2),
        ("web/src/pages/Page.svelte".to_owned(), 3),
    ];
    assert_eq!(
        findings(
            &[
                ("web/src/pages/Page.svelte", &caller),
                ("web/src/lib/Field.js", &javascript)
            ],
            &[
                ("web/package.json", KIT_PACKAGE),
                ("web/svelte.config.js", "export default {};")
            ],
        ),
        expected,
    );
    let caller = CALLER.replace("#lib/Field.svelte", "#lib/node_modules/Field.svelte");
    assert_eq!(
        findings(
            &[
                ("web/src/pages/Page.svelte", &caller),
                ("web/src/lib/node_modules/Field.svelte", FIELD)
            ],
            &[(
                "web/package.json",
                r##"{"imports":{"#lib/*":"./src/lib/*"}}"##
            )],
        ),
        expected,
    );
}

#[test]
fn svelte_alias_unchanged_caller_recomputes_config_and_provider_evidence() {
    let sources = map(&[
        ("web/src/pages/Page.svelte", CALLER),
        ("web/src/lib/Field.svelte", FIELD),
    ]);
    let mut auxiliary = map(&[(
        "web/package.json",
        r##"{"imports":{"#lib/*":"./src/lib/*"}}"##,
    )]);
    let base = sources.clone();
    let changed = BTreeSet::from(["web/package.json".to_owned()]);
    let analyze = |sources: &BTreeMap<String, String>,
                   auxiliary: &BTreeMap<String, String>,
                   changed: &BTreeSet<String>| {
        crate::html_rules::analyze(&SourceAnalysisContext::with_auxiliary(
            sources, &base, changed, true, auxiliary,
        ))
        .into_iter()
        .filter(|finding| finding.code == "html-input-label")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>()
    };
    assert_eq!(
        analyze(&sources, &auxiliary, &changed),
        vec![("web/src/pages/Page.svelte".to_owned(), 3)]
    );
    auxiliary.insert(
        "web/package.json".to_owned(),
        r##"{"imports":{"#lib/*":"./wrong/*"}}"##.to_owned(),
    );
    assert_eq!(
        analyze(&sources, &auxiliary, &changed),
        vec![
            ("web/src/pages/Page.svelte".to_owned(), 2),
            ("web/src/pages/Page.svelte".to_owned(), 3),
        ]
    );
    auxiliary.insert(
        "web/package.json".to_owned(),
        r##"{"imports":{"#lib/*":"./src/lib/*"}}"##.to_owned(),
    );
    let mut changed_sources = sources.clone();
    changed_sources.insert("web/src/lib/Field.svelte".to_owned(), "<slot />".to_owned());
    assert_eq!(
        analyze(
            &changed_sources,
            &auxiliary,
            &BTreeSet::from(["web/src/lib/Field.svelte".to_owned()])
        ),
        vec![
            ("web/src/pages/Page.svelte".to_owned(), 2),
            ("web/src/pages/Page.svelte".to_owned(), 3),
        ]
    );
}

#[test]
fn svelte_alias_import_identity_is_stable_across_all_scripts() {
    let package = r##"{"imports":{"#lib/*":"./src/lib/*"}}"##;
    for script in [
        "import Field from '#lib/Field.svelte'; Field = other;",
        "import Field from '#lib/Field.svelte'; Field ||= other;",
        "import Field from '#lib/Field.svelte'; [Field] = values;",
        "import Field from '#lib/Field.svelte'; ({Field} = values);",
        "import Field from '#lib/Field.svelte'; import Field from '#lib/Missing.svelte';",
        "import Field from '#lib/Field.svelte'; const Field = other;",
    ] {
        let caller = format!(
            "<script>{script}</script>\n<Field label=\"Name\" forId=\"name\"><input id=\"name\" /></Field>"
        );
        assert_eq!(
            page_lines(&caller, &[("web/package.json", package)]),
            vec![2],
            "{script}"
        );
    }
    let caller = r##"<script module>const Field = other;</script>
<script>import Field from '#lib/Field.svelte';</script>
<Field label="Name" forId="name"><input id="name" /></Field>"##;
    assert_eq!(
        page_lines(caller, &[("web/package.json", package)]),
        vec![3]
    );
}

#[test]
fn svelte_alias_nearest_config_overrides_parent_and_cannot_borrow_its_default() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    for nested in [
        "export default {kit:{files:{lib:'missing'}}};",
        "export default dynamic;",
    ] {
        assert_eq!(
            page_lines(
                &caller,
                &[
                    ("web/package.json", KIT_PACKAGE),
                    ("web/svelte.config.js", "export default {kit:{}};"),
                    ("web/src/svelte.config.js", nested),
                ]
            ),
            vec![2, 3],
            "{nested}"
        );
    }
    // Explicit paths do not rescue a $lib alias that runtime config can override.
    assert_eq!(
        page_lines(
            &caller,
            &[
                ("web/package.json", KIT_PACKAGE),
                (
                    "web/tsconfig.json",
                    r#"{"compilerOptions":{"paths":{"$lib/*":["src/lib/*"]}}}"#
                ),
                (
                    "web/svelte.config.js",
                    "export default {kit:{files:{lib:dynamic}}};"
                ),
            ]
        ),
        vec![2, 3]
    );
}

#[test]
fn svelte_alias_unchanged_caller_observes_changed_svelte_configuration() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    let sources = map(&[
        ("web/src/pages/Page.svelte", &caller),
        ("web/src/lib/Field.svelte", FIELD),
    ]);
    let base = sources.clone();
    let changed = BTreeSet::from(["web/svelte.config.js".to_owned()]);
    for (config, expected) in [
        ("export default {kit:{}};", vec![3]),
        ("export default {kit:{files:{lib:'other'}}};", vec![2, 3]),
        ("export default {kit:{files:{lib:'src/lib'}}};", vec![3]),
    ] {
        let auxiliary = map(&[
            ("web/package.json", KIT_PACKAGE),
            ("web/tsconfig.json", KIT_TSCONFIG),
            ("web/svelte.config.js", config),
        ]);
        let lines = crate::html_rules::analyze(&SourceAnalysisContext::with_auxiliary(
            &sources, &base, &changed, true, &auxiliary,
        ))
        .into_iter()
        .filter(|finding| finding.code == "html-input-label")
        .map(|finding| {
            assert_eq!(finding.path, "web/src/pages/Page.svelte");
            finding.line
        })
        .collect::<Vec<_>>();
        assert_eq!(lines, expected, "{config}");
    }
}

#[test]
fn svelte_alias_jsonc_keeps_commas_between_string_array_elements() {
    let caller = CALLER.replace("#lib/Field.svelte", "@forms/Field.svelte");
    let config = r#"{
      "compilerOptions": {
        "lib": ["ESNext", "DOM",],
        "types": ["node", "vite/client"],
        "paths": {"@forms/*": ["src/lib/*",],},
      },
    }"#;
    assert_eq!(
        page_lines(&caller, &[("web/tsconfig.json", config)]),
        vec![3]
    );
}

#[test]
fn svelte_alias_commonjs_config_requires_an_unconditional_static_export() {
    let caller = CALLER.replace("#lib/Field.svelte", "$lib/Field.svelte");
    for config in [
        "if (enabled) module.exports = {kit:{}};",
        "if (enabled) { module.exports = {kit:{}}; }",
        "function config() { module.exports = {kit:{}}; }",
        "enabled && (module.exports = {kit:{}});",
        "module.exports = createConfig();",
    ] {
        assert_eq!(
            page_lines(
                &caller,
                &[
                    ("web/package.json", KIT_PACKAGE),
                    ("web/svelte.config.cjs", config),
                ]
            ),
            vec![2, 3],
            "{config}"
        );
    }
}

#[test]
fn svelte_alias_unknown_tsconfig_inheritance_cannot_certify_local_paths() {
    let caller = CALLER.replace("#lib/Field.svelte", "@forms/Field.svelte");
    let unknown = r#"{"extends":"./shared.json","compilerOptions":{"baseUrl":".","paths":{"@forms/*":["src/lib/*"]}}}"#;
    assert_eq!(
        page_lines(&caller, &[("web/tsconfig.json", unknown)]),
        vec![2, 3]
    );
    let generated = unknown.replace("./shared.json", "./.svelte-kit/tsconfig.json");
    assert_eq!(
        page_lines(&caller, &[("web/tsconfig.json", &generated)]),
        vec![3]
    );
}
