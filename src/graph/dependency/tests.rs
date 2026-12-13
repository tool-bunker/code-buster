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
            "main.go".to_owned(),
            "doc.go".to_owned(),
            "consumer.go".to_owned(),
            "helper/core.go".to_owned()
        ])
    );
    assert_eq!(
        graph["consumer.go"],
        BTreeSet::from(["tests/data.go".to_owned()])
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
        ["package/routing.py".to_owned()].into_iter().collect()
    );
}

fn rust_edges(sources: BTreeMap<String, String>) -> BTreeMap<String, BTreeSet<String>> {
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
        ["src/runtime.rs".to_owned()].into_iter().collect()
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
    assert_eq!(
        graph["src/lib.rs"],
        BTreeSet::from(["src/alpha.rs".to_owned()])
    );
    assert_eq!(
        graph["src/alpha.rs"],
        BTreeSet::from(["src/alpha/child.rs".to_owned()])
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
            "src/ordinary/nested/mod.rs".to_owned(),
            "src/ordinary/test.rs".to_owned(),
        ]
        .into_iter()
        .collect()
    );
    assert_eq!(
        graph["src/ordinary/nested/mod.rs"],
        ["src/ordinary/nested/leaf.rs".to_owned()]
            .into_iter()
            .collect()
    );
    assert_eq!(
        graph["crates/custom/src/custom.rs"],
        ["crates/custom/src/support.rs".to_owned()]
            .into_iter()
            .collect()
    );
}

#[test]
fn malformed_dependency_directives_are_ignored() {
    let csharp = BTreeMap::from([("main.cs".to_owned(), "public class".to_owned())]);
    assert!(owner_graph(Some(&borrowed(&csharp)), &CSHARP_TYPE)["main.cs"].is_empty());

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
    let (all, eager) = javascript_graph(&borrowed(&sources), &mut Default::default());
    assert_eq!(
        all["src/main.js"],
        ["src/direct", "src/indexed/index.ts", "src/ordered.js"]
            .map(str::to_owned)
            .into_iter()
            .collect()
    );
    assert_eq!(
        eager["src/main.js"],
        ["src/direct", "src/ordered.js"]
            .map(str::to_owned)
            .into_iter()
            .collect()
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
    let (all, load_time) = lua_graph(Some(&borrowed(&sources)), &mut Default::default());
    assert_eq!(
        all["main.lua"],
        ["eager.lua".to_owned(), "lazy.lua".to_owned()].into()
    );
    assert_eq!(load_time["main.lua"], ["eager.lua".to_owned()].into());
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
        expected.map(str::to_owned).into_iter().collect()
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
        BTreeSet::from(["valid.py".to_owned()])
    );
}
