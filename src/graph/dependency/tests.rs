use std::collections::{BTreeMap, BTreeSet};

use super::{
    CSHARP_TYPE, dart::dart_directive_uris, go_graph, javascript_graph, javascript_specifiers,
    lua_graph, masking::code_positions, nim::nim_modules, odin_graph, owner_graph, python_graph,
    rust_graph, wren_graph,
};

fn borrowed(sources: &BTreeMap<String, String>) -> super::LanguageSources<'_> {
    sources
        .iter()
        .map(|(path, source)| (path.clone(), source.as_str()))
        .collect()
}

#[test]
fn go_edges_require_import_declarations_and_respect_package_boundaries() {
    let sources = BTreeMap::from([
        ("go.mod".to_owned(), "module example.org/lib\n".to_owned()),
        ("main.go".to_owned(), "package lib".to_owned()),
        ("test_helpers.go".to_owned(), String::new()),
        ("lib_test.go".to_owned(), String::new()),
        ("tests/data.go".to_owned(), String::new()),
        ("helper/core.go".to_owned(), "package helper".to_owned()),
        (
            "doc.go".to_owned(),
            r#"/* Example:
import "example.org/lib"
*/
package lib // import "example.org/lib"
var path = "example.org/lib/helper"
var usage = `import "example.org/lib/tests"`
"#
            .to_owned(),
        ),
        (
            "cmd/main.go".to_owned(),
            r#"package main
import alias /* "example.org/lib/tests" */ "example.org/lib"
import (
    // "example.org/lib/tests"
    . `example.org/lib/helper`
    _ "example.org/library/tests"
)
"#
            .to_owned(),
        ),
        (
            "consumer.go".to_owned(),
            "package lib\nimport _ \"example.org/lib/tests\"".to_owned(),
        ),
    ]);
    let selected = sources
        .iter()
        .filter(|(_, s)| !s.is_empty())
        .map(|(p, _)| p.as_str())
        .collect();
    let graph = go_graph(
        Some(&borrowed(&sources)),
        &selected,
        &mut Default::default(),
    );
    assert!(graph["doc.go"].is_empty());
    assert_eq!(
        graph["cmd/main.go"],
        BTreeSet::from([
            "main.go".into(),
            "doc.go".into(),
            "consumer.go".into(),
            "helper/core.go".into()
        ])
    );
    assert_eq!(
        graph["consumer.go"],
        BTreeSet::from(["tests/data.go".into()])
    );
}

#[test]
fn dart_directives_ignore_documentation_and_commented_conditional_uris() {
    let source = r#"
/* /* nested */
import 'wrong.dart';
*/
import """actual.dart""";
export 'real.dart' /* if (dart.library.io) 'ignored.dart' */
    if (dart.library.html) 'web.dart';
const example = r"""é
part 'sample.dart';
""";
"#;
    assert_eq!(
        dart_directive_uris(source),
        ["actual.dart", "real.dart", "web.dart"]
    );
}

#[test]
fn extracts_all_conditional_dart_directive_uris() {
    assert_eq!(
        dart_directive_uris(
            "import 'stub.dart'\n  if (dart.library.io) 'io.dart'\n  if (dart.library.html) 'html.dart';"
        ),
        ["stub.dart", "io.dart", "html.dart"]
    );
}

#[test]
fn python_graph_ignores_imports_in_triple_quoted_documentation() {
    let sources = BTreeMap::from([
        (
            "package/__init__.py".to_owned(),
            "from .application import Application\n".to_owned(),
        ),
        (
            "package/application.py".to_owned(),
            "from package import routing\n\
                 class Application:\n\
                 \x20   def configure(\n\
                 \x20       self,\n\
                 \x20       docs: str = \"\"\"\n\
                 \x20       Example:\n\
                 \x20           from package import Application\n\
                 \x20       \"\"\",\n\
                 \x20   ) -> None:\n\
                 \x20       pass\n"
                .to_owned(),
        ),
        ("package/routing.py".to_owned(), String::new()),
    ]);

    assert_eq!(
        python_graph(Some(&borrowed(&sources)), &mut Default::default())["package/application.py"],
        ["package/routing.py".into()].into_iter().collect()
    );
}

fn rust_edges(sources: BTreeMap<String, String>) -> super::Edges {
    rust_graph(
        &sources
            .into_iter()
            .map(|(path, source)| (path, crate::rust_rules::RustProductionSource::new(&source)))
            .collect(),
        &mut Default::default(),
    )
}

#[test]
fn rust_graph_does_not_link_external_imports_to_nested_namesakes() {
    let sources = BTreeMap::from([
        (
            "src/lib.rs".to_owned(),
            "mod adapters;\nmod client;".to_owned(),
        ),
        (
            "src/adapters/mod.rs".to_owned(),
            "mod transport;\nuse transport::Client;".to_owned(),
        ),
        ("src/adapters/transport.rs".to_owned(), String::new()),
        (
            "src/client.rs".to_owned(),
            "use transport::Client;".to_owned(),
        ),
        (
            "src/internal.rs".to_owned(),
            "use crate::adapters::Client;".to_owned(),
        ),
    ]);
    let graph = rust_edges(sources);
    assert!(graph["src/client.rs"].is_empty());
    assert!(graph["src/adapters/mod.rs"].contains("src/adapters/transport.rs"));
    assert!(graph["src/internal.rs"].contains("src/adapters/mod.rs"));
}

#[test]
fn rust_graph_ignores_test_only_module_declarations() {
    let sources = BTreeMap::from([
        (
            "src/lib.rs".to_owned(),
            "#[cfg(test)]\nmod tests;\nmod runtime;\nuse console::Term;\n".to_owned(),
        ),
        ("src/runtime.rs".to_owned(), String::new()),
        ("src/tests.rs".to_owned(), String::new()),
        ("tests/console.rs".to_owned(), String::new()),
        (
            "workspace/app/src/lib.rs".to_owned(),
            "use crate::process::Command;\n".to_owned(),
        ),
        ("workspace/tools/src/process.rs".to_owned(), String::new()),
    ]);

    let graph = rust_edges(sources);
    assert_eq!(
        graph["src/lib.rs"],
        ["src/runtime.rs".into()].into_iter().collect()
    );
    assert!(
        graph["workspace/app/src/lib.rs"].is_empty(),
        "crate-relative imports must not resolve into another workspace crate"
    );
}

#[test]
fn rust_module_resolution_handles_parents_that_sort_after_children() {
    let graph = rust_edges(BTreeMap::from([
        (
            "src/alpha.rs".to_owned(),
            "pub(crate) mod\r\n    child;".to_owned(),
        ),
        ("src/alpha/child.rs".to_owned(), String::new()),
        ("src/child.rs".to_owned(), String::new()),
        ("src/lib.rs".to_owned(), "mod alpha;".to_owned()),
    ]));
    assert_eq!(graph["src/lib.rs"], BTreeSet::from(["src/alpha.rs".into()]));
    assert_eq!(
        graph["src/alpha.rs"],
        BTreeSet::from(["src/alpha/child.rs".into()])
    );
}

#[test]
fn rust_graph_resolves_named_module_children_without_sibling_edges() {
    let sources = BTreeMap::from([
        ("src/lib.rs".to_owned(), "mod ordinary;".to_owned()),
        (
            "src/ordinary.rs".to_owned(),
            "mod test;\nmod nested;".to_owned(),
        ),
        ("src/ordinary/test.rs".to_owned(), String::new()),
        ("src/test.rs".to_owned(), String::new()),
        (
            "src/ordinary/nested/mod.rs".to_owned(),
            "mod leaf;".to_owned(),
        ),
        ("src/ordinary/nested/leaf.rs".to_owned(), String::new()),
        (
            "crates/custom/src/custom.rs".to_owned(),
            "mod support;".to_owned(),
        ),
        ("crates/custom/src/support.rs".to_owned(), String::new()),
    ]);
    let graph = rust_edges(sources);

    assert_eq!(
        graph["src/ordinary.rs"],
        [
            "src/ordinary/nested/mod.rs".into(),
            "src/ordinary/test.rs".into(),
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        graph["src/ordinary/nested/mod.rs"],
        ["src/ordinary/nested/leaf.rs".into()].into_iter().collect()
    );
    assert_eq!(
        graph["crates/custom/src/custom.rs"],
        ["crates/custom/src/support.rs".into()]
            .into_iter()
            .collect()
    );
}

#[test]
fn malformed_dependency_directives_are_ignored() {
    let csharp = BTreeMap::from([("main.cs".to_owned(), "public class".to_owned())]);
    assert!(
        owner_graph(
            Some(&borrowed(&csharp)),
            &CSHARP_TYPE,
            crate::csharp_rules::code_mask,
            &mut Default::default()
        )["main.cs"]
            .is_empty()
    );

    assert!(dart_directive_uris("import 'unterminated;").is_empty());

    let odin = BTreeMap::from([
        (
            "src/main.odin".to_owned(),
            r#"import "unterminated"#.to_owned(),
        ),
        ("src/dependency.odin".to_owned(), String::new()),
    ]);
    assert!(
        odin_graph(Some(&borrowed(&odin)), &mut Default::default())["src/main.odin"].is_empty()
    );

    assert!(nim_modules("import ").is_empty());
    assert!(nim_modules("from dependency").is_empty());

    let python = BTreeMap::from([
        (
            "package/main.py".to_owned(),
            "from package import".to_owned(),
        ),
        ("package/dependency.py".to_owned(), String::new()),
    ]);
    assert!(
        python_graph(Some(&borrowed(&python)), &mut Default::default())["package/main.py"]
            .is_empty()
    );

    assert!(
        javascript_specifiers("import 'unterminated\nexport { value } from\nrequire(").is_empty()
    );

    let go = BTreeMap::from([
        ("go.mod".to_owned(), "module \n".to_owned()),
        ("main.go".to_owned(), "import (\n".to_owned()),
    ]);
    assert!(
        go_graph(
            Some(&borrowed(&go)),
            &BTreeSet::new(),
            &mut Default::default()
        )["main.go"]
            .is_empty()
    );

    let wren = BTreeMap::from([
        ("main.wren".to_owned(), "import \"unterminated".to_owned()),
        ("dependency.wren".to_owned(), String::new()),
    ]);
    assert!(wren_graph(Some(&borrowed(&wren)), &mut Default::default())["main.wren"].is_empty());
}

#[test]
fn javascript_resolution_preserves_target_priority_and_eager_edges() {
    let sources = BTreeMap::from([
        (
            "src/main.js".to_owned(),
            "import './main'; import './direct'; export * from './ordered'; import('./indexed');"
                .to_owned(),
        ),
        ("src/main.ts".to_owned(), String::new()),
        ("src/direct".to_owned(), String::new()),
        ("src/direct.js".to_owned(), String::new()),
        ("src/ordered.js".to_owned(), String::new()),
        ("src/ordered.jsx".to_owned(), String::new()),
        ("src/ordered/index.js".to_owned(), String::new()),
        ("src/indexed/index.ts".to_owned(), String::new()),
    ]);
    let mut sites = super::ImportSites::default();
    let all = javascript_graph(&borrowed(&sources), &mut sites);
    let (_, eager) = sites.into_lines(&sources);
    assert_eq!(
        all["src/main.js"],
        ["src/direct", "src/indexed/index.ts", "src/ordered.js"]
            .map(std::sync::Arc::from)
            .into_iter()
            .collect()
    );
    assert_eq!(
        eager["src/main.js"],
        BTreeMap::from([("src/direct".into(), 1), ("src/ordered.js".into(), 1)])
    );
}

#[test]
fn javascript_specifiers_preserve_runtime_imports_and_reexports() {
    let source = r#"
import {
    default as Control
} from './Control.svelte';
export {
    default as Exported
} from './Exported.svelte';
const lazy = import('./Lazy.svelte');
const literal = import(`./Literal.svelte`);
const computed = import(`./${name}.svelte`);
const required = require('./Required.svelte');
import
    type Only from './Only.svelte';
export type { Only } from './OnlyExport.svelte';
const example = "import('./Example.svelte')";
// import './Comment.svelte';
"#;
    assert_eq!(
        javascript_specifiers(source),
        [
            "./Control.svelte",
            "./Exported.svelte",
            "./Lazy.svelte",
            "./Literal.svelte",
            "./Required.svelte",
        ]
    );
}

#[test]
fn javascript_specifiers_preserve_directives_after_semicolonless_type_aliases() {
    let source = r#"
export type Options = string
export { default } from './Input.svelte'
export type Other = {
    value: string
}
export *
    as controls
    from './Controls.svelte'
type State = string
import Default,
    { named as local }
    from './Runtime.svelte'
import type Only from './Only.svelte'
export type { Hidden } from './Hidden.svelte'
"#;
    assert_eq!(
        javascript_specifiers(source),
        ["./Input.svelte", "./Controls.svelte", "./Runtime.svelte"]
    );
}

#[test]
fn javascript_specifiers_ignore_template_prose_but_keep_evaluated_imports() {
    let source = r#"
const example = `import('./Example.svelte')`;
const prose = `export { default } from './Prose.svelte'`;
const expression = `render ${import('./Evaluated.svelte')}`;
const nested = `outer ${`inner ${import('./Nested.svelte')}`}`;
const escaped = `\${import('./Escaped.svelte')}`;
const computed = import(`./${await import('./ComputedDependency.svelte')}`);
const literal = import(`./Literal.svelte`);
const regex = /import('.\/Regex.svelte')/;
const block = `prose ${(() => {
    const brace = "}";
    const pattern = /}/;
    return `nested ${import('./Block.svelte')}`;
})()} tail`;
"#;
    assert_eq!(
        javascript_specifiers(source),
        [
            "./Evaluated.svelte",
            "./Nested.svelte",
            "./ComputedDependency.svelte",
            "./Literal.svelte",
            "./Block.svelte",
        ]
    );
}

#[test]
fn javascript_specifiers_handle_deep_template_nesting_iteratively() {
    let mut source = "const value = ".to_owned();
    for _ in 0..512 {
        source.push_str("`x${");
    }
    source.push_str("import('./Leaf.svelte')");
    for _ in 0..512 {
        source.push_str("}`");
    }
    source.push_str("; export { default } from './After.svelte';");
    assert_eq!(
        javascript_specifiers(&source),
        ["./Leaf.svelte", "./After.svelte"]
    );
}

#[test]
fn javascript_specifiers_preserve_imports_after_comment_separated_regex_and_division() {
    let source = r#"
const regex = `${/* note */ /[}]/.test(s) ? import('./Regex.svelte') : 0}`;
const line = `${// note
    /[}]/.test(s) ? import('./Line.svelte') : 0}`;
const division = `${total /* note */ / count + import('./Division.svelte')}`;
const divisor = `${total / /[}]/.test(s) + import('./Divisor.svelte')}`;
const quoted = `${"value" /* note */ / count + import('./Quoted.svelte')}`;
const postfix = `${total++ /* note */ / count + import('./Postfix.svelte')}`;
const example = `${/* note */ /import('.\/Example.svelte')/.test(s)}`;
"#;
    assert_eq!(
        javascript_specifiers(source),
        [
            "./Regex.svelte",
            "./Line.svelte",
            "./Division.svelte",
            "./Divisor.svelte",
            "./Quoted.svelte",
            "./Postfix.svelte",
        ]
    );
}

#[test]
fn javascript_specifiers_preserve_directives_before_unterminated_unicode_comments() {
    assert_eq!(
        javascript_specifiers("import './Before.svelte'; const value = `x${/*é"),
        ["./Before.svelte"]
    );
}

#[test]
fn lua_unicode_in_masked_text_preserves_load_time_edges() {
    let sources = BTreeMap::from([
        (
            "main.lua".to_owned(),
            r#"-- 🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀🦀 require("ignored")
local label = "雪 function"
local function later()
    require("lazy")
end
require("eager")"#
                .to_owned(),
        ),
        ("lazy.lua".to_owned(), String::new()),
        ("eager.lua".to_owned(), String::new()),
        ("ignored.lua".to_owned(), String::new()),
    ]);
    let mut sites = super::ImportSites::default();
    let all = lua_graph(Some(&borrowed(&sources)), &mut sites);
    let (_, load_time) = sites.into_lines(&sources);
    assert_eq!(
        all["main.lua"],
        ["eager.lua".into(), "lazy.lua".into()].into()
    );
    assert_eq!(
        load_time["main.lua"],
        BTreeMap::from([("eager.lua".into(), 6)])
    );
}

#[test]
fn code_positions_exclude_supported_comments_and_quoted_strings() {
    let source = "live // slash\n\"quoted\" /* block */\n# hash\n-- dash\nstill_live";
    let positions = code_positions(source);

    for code in ["live", "still_live"] {
        assert!(positions[source.find(code).expect("code marker")]);
    }
    for masked in ["slash", "quoted", "block", "hash", "dash"] {
        assert!(!positions[source.find(masked).expect("masked marker")]);
    }
}

#[test]
fn python_resolves_each_binding_without_linking_aliases_or_masked_examples() {
    let source = r#"import first as alias, second
from pkg import (
    item as renamed, # ignored
    other,
)
from pkg import value, extra as local
from .. import sibling, shared as helper
from . import nearby
from lib import *
import third, \
    fourth
if TYPE_CHECKING:
    from pkg import (hint,)
def work():
    import deferred
"""
from pkg import (example,)
"""
"#;
    let mut sources =
        BTreeMap::from([("app/sub/main.py".to_owned(), source.replace('\n', "\r\n"))]);
    let expected = [
        "first.py",
        "second.py",
        "pkg/item.py",
        "pkg/other.py",
        "pkg/__init__.py",
        "pkg/extra.py",
        "app/sibling.py",
        "app/shared.py",
        "app/sub/nearby.py",
        "lib.py",
        "third.py",
        "fourth.py",
    ];
    for path in expected.into_iter().chain([
        "alias.py",
        "pkg/renamed.py",
        "pkg/ignored.py",
        "pkg/local.py",
        "app/helper.py",
        "pkg/hint.py",
        "deferred.py",
        "pkg/example.py",
    ]) {
        sources.insert(path.to_owned(), String::new());
    }
    let edges = python_graph(Some(&borrowed(&sources)), &mut Default::default());
    assert_eq!(
        edges["app/sub/main.py"],
        expected.map(std::sync::Arc::from).into_iter().collect()
    );
}

#[test]
fn python_rejects_unclosed_import_groups_without_swallowing_later_imports() {
    let sources = BTreeMap::from([
        (
            "main.py".to_owned(),
            "from pkg import (bad,\nimport valid\n".to_owned(),
        ),
        ("pkg/bad.py".to_owned(), String::new()),
        ("valid.py".to_owned(), String::new()),
    ]);
    assert_eq!(
        python_graph(Some(&borrowed(&sources)), &mut Default::default())["main.py"],
        BTreeSet::from(["valid.py".into()])
    );
}

#[test]
fn import_sites_share_paths_across_sources_and_line_indexes() {
    let mut sites = super::ImportSites {
        mvvm: true,
        ..Default::default()
    };
    let first = sites.record("a.dart", "shared.dart", 4);
    let second = sites.record("b.dart", "shared.dart", 6);
    let (boundary, eager) = sites.into_lines(&BTreeMap::new());
    for path in [
        &second,
        boundary["a.dart"].first_key_value().unwrap().0,
        eager["b.dart"].first_key_value().unwrap().0,
    ] {
        assert!(std::sync::Arc::ptr_eq(&first, path));
    }
}

#[test]
fn restored_graph_shares_node_paths_with_edges_and_evidence() {
    let input = super::DependencyGraph::from_edges(
        BTreeMap::from([
            ("a".into(), BTreeSet::from(["b".into()])),
            ("b".into(), BTreeSet::new()),
        ]),
        BTreeMap::from([("a".into(), BTreeMap::from([("b".into(), 3)]))]),
        BTreeMap::from([(
            "a".into(),
            BTreeMap::from([("b".into(), 1), ("test\"file".into(), 7)]),
        )]),
    );
    let bytes = serde_json::to_vec(&input.cache_entry(1)).unwrap();
    let cached: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(cached["paths"], serde_json::json!(["a", "b", "test\"file"]));
    assert_eq!(cached["edges"], serde_json::json!([[0, [1]], [1, []]]));
    assert_eq!(cached["cycleEdges"], serde_json::json!([[0, [[1, 3]]]]));
    assert_eq!(
        cached["dependencyLines"],
        serde_json::json!([[0, [[1, 1], [2, 7]]]])
    );
    let graph = super::DependencyGraph::decode_cache(&bytes, 1).unwrap();
    assert_eq!(serde_json::to_vec(&graph.cache_entry(1)).unwrap(), bytes);
    assert_eq!(graph.nodes().collect::<Vec<_>>(), ["a", "b"]);
    assert_eq!(graph.dependencies("a").collect::<Vec<_>>(), ["b"]);
    assert_eq!(graph.dependency_line("a", "test\"file"), 7);
    assert_eq!(graph.dependency_line("a", "b"), 1);
    assert_eq!(graph.cycle_edges["a"]["b"], 3);
    let node = graph.edges.get_key_value("b").unwrap().0;
    for path in [
        graph.edges["a"].first().unwrap(),
        graph.dependency_lines["a"].first_key_value().unwrap().0,
        graph.cycle_edges["a"].first_key_value().unwrap().0,
    ] {
        assert!(std::sync::Arc::ptr_eq(node, path));
    }
}

#[test]
fn invalid_graph_cache_is_a_miss() {
    let valid = r#"{"schemaVersion":1,"kind":"graph","paths":["a","b"],"edges":[[0,[1]]],"cycleEdges":[[0,[[1,2]]]],"dependencyLines":[]}"#;
    assert!(super::DependencyGraph::decode_cache(valid.as_bytes(), 1).is_some());
    for invalid in [
        valid.replace("graph", "findings"),
        valid.replace("Version\":1", "Version\":2"),
        valid.replace("\"b\"", "\"a\""),
        valid.replace("[1,2]", "[1,0]"),
        valid.replace("[1,2]", "[2,2]"),
        valid.replace("[1,2]", "[1,2],[1,3]"),
        valid.replace("[0,[[", "[2,[["),
        valid.replace("[0,[1]]", "[2,[1]]"),
        valid.replace("[0,[1]]", "[0,[2]]"),
        valid.replace("[0,[1]]", "[0,[1,1]]"),
        valid.replace("[0,[1]]", "[0,[1]],[0,[]]"),
        valid.replace("\"edges\":", "\"edges\":[],\"edges\":"),
        valid.replace("\"paths\"", "\"missing\""),
        format!("{valid}null"),
    ] {
        assert!(
            super::DependencyGraph::decode_cache(invalid.as_bytes(), 1).is_none(),
            "{invalid}"
        );
    }
}

#[test]
fn csharp_enum_declarations_do_not_import_namesake_types() {
    let sources = BTreeMap::from([
        ("kind.cs".to_owned(), "public enum Kind : byte {\r\n First, /* End } */ [Tag(1, 2)] Second = Values.Two, Last\r\n}".to_owned()),
        ("first.cs".to_owned(), "class First {}".to_owned()),
        ("second.cs".to_owned(), "class Second {}".to_owned()),
        ("last.cs".to_owned(), "class Last {}".to_owned()),
        ("values.cs".to_owned(), "class Values {}".to_owned()),
        ("tag.cs".to_owned(), "class TagAttribute : Attribute {}".to_owned()),
        ("other.cs".to_owned(), "class Tag {}".to_owned()),
        ("use.cs".to_owned(), "class Example { First item; Tag tag; }".to_owned()),
    ]);
    let edges = owner_graph(
        Some(&borrowed(&sources)),
        &CSHARP_TYPE,
        crate::csharp_rules::code_mask,
        &mut Default::default(),
    );
    assert_eq!(
        edges["kind.cs"],
        ["values.cs".into(), "tag.cs".into()].into_iter().collect()
    );
    assert_eq!(
        edges["use.cs"],
        ["first.cs".into(), "other.cs".into()].into_iter().collect()
    );
}

#[test]
fn python_src_roots_keep_relative_reexports_and_decorators_connected() {
    let sources = BTreeMap::from([
        (
            "tools/main.py".into(),
            "from api import register as route\r\n@route('/')\r\ndef view(): pass\r\n".into(),
        ),
        (
            "src/api/__init__.py".into(),
            "from .registry import register\n".into(),
        ),
        (
            "src/api/registry.py".into(),
            "import helpers\nif TYPE_CHECKING:\n    import hints\n".into(),
        ),
        ("src/helpers.py".into(), String::new()),
        ("src/hints.py".into(), String::new()),
    ]);
    let edges = python_graph(Some(&borrowed(&sources)), &mut Default::default());
    for (from, to) in [
        ("tools/main.py", "src/api/__init__.py"),
        ("src/api/__init__.py", "src/api/registry.py"),
        ("src/api/registry.py", "src/helpers.py"),
    ] {
        assert_eq!(
            edges[from],
            [std::sync::Arc::from(to)].into_iter().collect()
        );
    }
}

#[test]
fn python_duplicate_packages_require_a_local_owner() {
    let sources = BTreeMap::from([
        ("apps/a/src/pkg/__init__.py".into(), String::new()),
        ("apps/b/src/pkg/__init__.py".into(), String::new()),
        ("apps/b/src/pkg/jobs.py".into(), String::new()),
        (
            "apps/a/src/main.py".into(),
            "import pkg.jobs\nfrom pkg import run".into(),
        ),
        ("apps/b/src/main.py".into(), "import pkg.jobs".into()),
        ("cli.py".into(), "from pkg import jobs".into()),
    ]);
    let edges = python_graph(Some(&borrowed(&sources)), &mut Default::default());
    assert!(edges["cli.py"].is_empty());
    assert_eq!(
        edges["apps/a/src/main.py"],
        [std::sync::Arc::from("apps/a/src/pkg/__init__.py")]
            .into_iter()
            .collect()
    );
    assert!(edges["apps/b/src/main.py"].contains("apps/b/src/pkg/jobs.py"));
}

#[test]
fn python_src_namespace_and_excluded_fixture_have_distinct_ownership() {
    let sources = BTreeMap::from([
        ("main.py".into(), "import jobs.worker\nimport vendor".into()),
        ("src/jobs/worker.py".into(), "from . import helper".into()),
        ("src/jobs/helper.py".into(), String::new()),
        ("fixtures/demo/src/vendor/__init__.py".into(), String::new()),
    ]);
    let mut sites = super::ImportSites::default();
    sites
        .excluded
        .insert("fixtures/demo/src/vendor/__init__.py");
    let edges = python_graph(Some(&borrowed(&sources)), &mut sites);
    assert_eq!(
        edges["main.py"],
        [std::sync::Arc::from("src/jobs/worker.py")]
            .into_iter()
            .collect()
    );
    assert!(edges["src/jobs/worker.py"].contains("src/jobs/helper.py"));
}
