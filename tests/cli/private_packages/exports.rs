use super::*;

#[test]
fn private_exports_use_code_references_and_ignore_prose() {
    let root = TempDirectory::new("private-exports");
    root.write("package.json", br#"{"private":true}"#);
    root.write("Cargo.toml", b"[package]\npublish = false\n");
    root.write(
        "src/api.ts",
        br#"// retired
export function retired() {}
export const label = "retired";
export default function ExternalName() {}
export function typeSource() {}
/** @param {ReturnType<typeof typeSource>} options */
/*
export function fake() {}
*/
console.log(`result: ${label}`);
"#,
    );
    root.write(
        "src/lib.rs",
        br##"pub const fn abandoned() -> u8 { 1 }
// abandoned
pub fn called() {}
fn use_it() { called(); }
const TEXT: &str = r#"
pub fn pretend() {}
"#;
"##,
    );
    let report = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/api.ts");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[0]["confidence"], "low");
    assert!(rows[0]["message"].as_str().unwrap().contains("retired"));
    assert!(rows[1]["message"].as_str().unwrap().contains("abandoned"));
    assert!(
        rows[0]["why"]
            .as_str()
            .unwrap()
            .contains("framework use of `retired`")
    );
    assert!(rows[1]["why"].as_str().unwrap().contains("publish = false"));
    let verbose = run_dead(&root.path, &["--only", "dead-export", "--verbose"]);
    let text = String::from_utf8(verbose.stdout).unwrap();
    assert!(text.contains("framework use of `retired`"));
    assert!(text.contains("publish = false"));
}

#[test]
fn re_exports_only_report_code_and_preserve_original_lines() {
    let root = TempDirectory::new("re-export-syntax");
    root.write(
        "src/lib.rs",
        br##"const EXAMPLE: &str = r#"
pub use pretend::Foo;
"#;
/* nested /* comment */
pub use hidden::Foo;
*/
pub /* facade */ use actual::Foo;
"##,
    );
    root.write(
        "src/index.ts",
        br#"const doc = `
export * from 'pretend';
`;
/*
export { X } from 'fake';
*/
export {
  Real
} from './actual';
export type { RealType } from './types';
export { local };
"#,
    );
    root.write(
        "lib/client.dart",
        br#"const doc = """
export 'pretend.dart';
""";
/*
export 'fake.dart';
*/
export 'actual.dart';
"#,
    );
    let result = dead(&root, &["--only", "re-export", "--no-cache"]);
    assert_eq!(
        result["findings"][1]["related_files"],
        json!(["src/index.ts:10"])
    );
    let locations = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            assert_eq!(f["code"], "re-export");
            assert_eq!(f["confidence"], "medium");
            (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap())
        })
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        vec![
            ("lib/client.dart", 7),
            ("src/index.ts", 7),
            ("src/lib.rs", 7)
        ]
    );
}

#[test]
fn component_imports_count_as_references_without_scanning_markup_as_code() {
    let root = TempDirectory::new("component-imports");
    root.write("package.json", br#"{"private":true}"#);
    root.write("api.ts", b"export function loadItems() {}\nexport const Item = 1;\nexport function unused() {}\nexport function renderPage() {}\n");
    root.write(
        "Page.svelte",
        br#"<!-- <script>import { unused } from './api'</script> -->
<script module lang="ts">
import type { Item } from './api'
</script>
<script>
import {
  loadItems as load
} from './api'
const doc = "import { unused } from './api'"
// import { unused } from './api'
load()
</script>
<div>unused</div>"#,
    );
    let args = ["--only", "dead-export"];
    let before = dead(&root, &args);
    assert_eq!(before["findings"].as_array().unwrap().len(), 2);
    root.write(
        "Page.vue",
        br#"<template><p>unused</p></template>
<script setup lang="ts">
import { renderPage } from './api'
renderPage()
</script>"#,
    );
    root.write(
        "tests/Unused.vue",
        b"<script>import { unused } from './api'</script>",
    );
    let report = dead(&root, &args);
    assert_eq!(report["files"], 2);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    let row = &report["findings"][0];
    assert_eq!(row["code"], "dead-export");
    assert_eq!(row["path"], "api.ts");
    assert_eq!(row["line"], 3);
    assert_eq!(row["confidence"], "low");
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    assert_eq!(
        dead(&root, &["--only", "dead-export", "--include-tests"])["findings"],
        json!([])
    );
}

#[test]
fn route_options_require_a_kit_package_and_dynamic_imports_need_code() {
    let root = TempDirectory::new("route-options");
    root.write(
        "package.json",
        br#"{"private":true,"devDependencies":{"@sveltejs/kit":"^2"}}"#,
    );
    root.write("src/routes/+layout.js", b"export const ssr = false;\nexport const trailingSlash = 'ignore';\nexport const extra = false;\n");
    root.write(
        "src/routes/+page.server.ts",
        b"export const actions = {};\n",
    );
    root.write(
        "src/api.ts",
        b"export function mountView() {}\nexport const other = 1;\n",
    );
    root.write(
        "src/Picker.vue",
        br#"<script setup>
const { mountView: show } = await import('./api');
// const { other } = await import('./api');
</script>"#,
    );
    let args = ["--only", "dead-export", "--no-cache"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/api.ts");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[1]["line"], 3);
    root.write("package.json", br#"{"private":true}"#);
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 5);
}

#[test]
fn ambient_types_and_literal_provider_lookups_are_not_dead_exports() {
    let root = TempDirectory::new("provider-references");
    root.write("package.json", br#"{"private":true}"#);
    for extension in ["ts", "mts", "cts"] {
        root.write(
            &format!("src/types.d.{extension}"),
            format!(
                "declare module 'ui-{extension}' {{\n  export interface Theme{extension} {{}}\n}}"
            )
            .as_bytes(),
        );
    }
    root.write(
        "src/hooks.ts",
        br#"export function makeService() {}
export const onStart = () => {};
export class LiveProvider {}
export function obsolete() {}
export class ForgottenProvider {}
export function unrelated() {}
"#,
    );
    root.write("src/other.ts", b"export function onlyInOther() {}\n");
    root.write(
        "src/register.ts",
        br#"import * as hooks from './hooks';
import { LiveProvider } from './hooks';
const providers = [{ provide: LiveProvider, useFactory: hooks["makeService"] }];
async function boot() {
  const handlers = await import(
    "./hooks"
  );
  register(handlers['onStart']);
}
// register(hooks['obsolete']);
const example = "hooks['ForgottenProvider']";
register(hooks['onlyInOther']);
register(plugin.hooks['unrelated']);
"#,
    );
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    let locations = rows
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [
            ("src/hooks.ts", 4),
            ("src/hooks.ts", 5),
            ("src/hooks.ts", 6),
            ("src/other.ts", 1)
        ],
        "{rows:?}"
    );
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    root.write(
        "src/register.ts",
        b"import * as hooks from './hooks';\nregister(hooks['obsolete']);",
    );
    let changed = dead(&root, &args);
    assert_eq!(changed["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(changed["findings"][0]["line"], 1);
    assert!(
        !changed["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["line"] == 4)
    );
}

#[test]
fn literal_module_reads_require_a_resolved_binding_and_a_complete_key() {
    let root = TempDirectory::new("literal-registrations");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "src/plugins/index.js",
        b"export function boot() {}\nexport function retired() {}\nexport function other() {}\n",
    );
    root.write(
        "src/main.js",
        br#"const plugins = require('./plugins');
register(plugins?.['boot']);
register(plugins['retired' + suffix]);
const nested = require('./plugins').nested;
register(nested['other']);
const pending = import('./plugins');
register(pending['other']);
const external = require('external');
register(external['other']);
function first() {
  const local = require('./different');
  register(local['other']);
}
function second() {
  const local = require('./plugins');
  return local;
}
"#,
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[1]["line"], 3);
}

#[test]
fn literal_namespace_reads_follow_const_aliases_and_star_facades() {
    let root = TempDirectory::new("namespace-forwarding");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "cards.ts",
        b"export const renderCard = 1;\nexport const direct = 2;\nexport const unused = 3;\n",
    );
    root.write(
        "other.ts",
        b"export const renderCard = 4;\nexport const unused = 5;\n",
    );
    root.write("index.ts", b"export * from './cards';\n");
    root.write("api.ts", b"export * from './index';\n");
    root.write(
        "app.ts",
        br#"
import * as original from './cards';
import * as api from './api';
const cards = original;
show(cards["direct"], api['renderCard']);
let mutable = original;
const factory = original.make();
const continued = original
  .factory();
show(continued['unused']);
show(mutable['unused'], factory["unused"]);
// const fake = original;
show(fake["unused"]);
"#,
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let locations = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [("cards.ts", 3), ("other.ts", 1), ("other.ts", 2)]
    );
}

#[test]
fn namespace_forwarding_stops_at_cycles_and_named_namespaces() {
    let root = TempDirectory::new("namespace-cycle");
    root.write("package.json", br#"{"private":true}"#);
    root.write("a.js", b"export * from './b';");
    root.write("b.js", b"export * from './a';");
    root.write("unused.js", b"export const unused = 1;");
    root.write("api.js", b"export * as tools from './unused';");
    root.write(
        "main.js",
        br#"import * as cycle from './a';
import * as api from './api';
show(cycle['unused'], api['unused']);"#,
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["path"], "unused.js");
}

#[test]
fn mdx_preamble_imports_are_scoped_and_invalidate_dead_results() {
    let root = TempDirectory::new("mdx-imports");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "ui.tsx",
        b"export function Badge() {}\nexport function Sample() {}",
    );
    root.write("other.tsx", b"export function Badge() {}");
    let args = ["--only", "dead-export"];
    let before = dead(&root, &args);
    assert_eq!(before["findings"].as_array().unwrap().len(), 3);
    root.write("pages/guide.mdx", b"---\r\ntitle: Guide\r\n---\r\n\r\nimport {\n Badge as Icon,\n} from '../ui';\n\n<Icon />\n\n```js\nimport { Sample } from '../ui';\n```");
    let after = dead(&root, &args);
    assert_eq!(before["sourceMetrics"], after["sourceMetrics"]);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(after["findings"].as_array().unwrap().len(), 2, "{after}");
    assert_eq!(after["findings"][0]["path"], "other.tsx");
    assert_eq!(after["findings"][1]["line"], 2);
}

#[test]
fn mdx_aliases_resolve_only_the_imported_component() {
    let root = TempDirectory::new("mdx-alias");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "docs/tsconfig.json",
        br#"{"compilerOptions":{"paths":{"@/*":["./src/*"]}}}"#,
    );
    root.write("docs/src/icon.tsx", b"export function Icon() {}");
    root.write("docs/src/legacy.tsx", b"export function Icon() {}");
    root.write(
        "docs/pages/start.mdx",
        b"import { Icon } from '@/icon';\n\n<Icon />",
    );
    let report = dead(&root, &["--only", "dead-export"]);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["path"], "docs/src/legacy.tsx");
}

#[test]
fn next_route_exports_are_scoped_to_the_owner_and_entry_module() {
    let root = TempDirectory::new("next-entries");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"next":"15"}}"#,
    );
    root.write(
        "src/app/blog/page.tsx",
        b"export function generateMetadata() {}\nexport const dynamic = 'auto';",
    );
    root.write("src/app/layout.tsx", b"export const dynamic = 'auto';");
    root.write(
        "src/app/api/route.ts",
        b"export function GET() {}\nexport const unrelated = 1;",
    );
    root.write("src/app/helpers.ts", b"export const dynamic = 1;");
    root.write("nested/package.json", br#"{"private":true}"#);
    root.write(
        "nested/app/page.tsx",
        b"export function generateMetadata() {}",
    );
    let report = dead(&root, &["--only", "dead-export"]);
    let paths = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "nested/app/page.tsx",
            "src/app/api/route.ts",
            "src/app/helpers.ts"
        ]
    );
    assert_eq!(report["findings"][1]["line"], 2);
}

#[test]
fn next_special_files_keep_unrelated_private_exports_visible() {
    let root = TempDirectory::new("special-next-entries");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"next":"15","@next/mdx":"15"}}"#,
    );
    root.write(
        "middleware.ts",
        b"export function middleware() {}\nexport const config = {};",
    );
    root.write(
        "src/instrumentation.ts",
        b"export const onRequestError = report;",
    );
    root.write(
        "mdx-components.tsx",
        b"export function useMDXComponents() {}",
    );
    root.write(
        "src/app/sitemap.ts",
        b"export const dynamic = 'force-static';",
    );
    root.write(
        "src/app/robots.ts",
        b"export const dynamic = 'force-static';",
    );
    root.write(
        "src/app/profile/page-client.tsx",
        b"export const dynamic = 'force-dynamic';",
    );
    root.write(
        "src/pages/[slug].tsx",
        b"export function getStaticPaths() {}\nexport function getStaticProps() {}",
    );
    root.write(
        "src/pages/api/info.ts",
        b"export function getStaticProps() {}",
    );
    root.write("src/utils/middleware.ts", b"export const config = {};");
    root.write(
        "src/utils/mdx-components.tsx",
        b"export function useMDXComponents() {}",
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let paths = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "src/app/profile/page-client.tsx",
            "src/pages/api/info.ts",
            "src/utils/mdx-components.tsx",
            "src/utils/middleware.ts"
        ]
    );
}

#[test]
fn generated_routes_require_owner_path_and_route_factory() {
    let root = TempDirectory::new("generated-route-imports");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"@tanstack/react-router":"1"}}"#,
    );
    root.write(
        "src/routes/__root.tsx",
        b"export const Route = createRootRouteWithContext<Context>()({});",
    );
    root.write(
        "src/routes/blog/index.tsx",
        b"export const Route = createFileRoute('/blog')({});",
    );
    root.write(
        "src/routes/ordinary.ts",
        b"export const Route = createFileRouteMock();",
    );
    root.write(
        "src/routes/-draft.ts",
        b"export const Route = createFileRoute('/')({});",
    );
    root.write(
        "src/outside.tsx",
        b"export const Route = createFileRoute('/')({});",
    );
    root.write("nested/package.json", br#"{"private":true}"#);
    root.write(
        "nested/src/routes/index.tsx",
        b"export const Route = createFileRoute('/')({});",
    );
    let result = dead(&root, &["--only", "dead-export", "--no-cache"]);
    let paths = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(
        paths,
        [
            "nested/src/routes/index.tsx",
            "src/outside.tsx",
            "src/routes/-draft.ts",
            "src/routes/ordinary.ts"
        ]
    );
}

#[test]
fn react_router_entry_hooks_stay_in_their_framework_modules() {
    let root = TempDirectory::new("router-hooks");
    root.write(
        "package.json",
        br#"{"private":true,"devDependencies":{"@react-router/dev":"7"}}"#,
    );
    root.write("app/root.tsx", b"export function Layout() {}\nexport const links = () => [];\nexport function handleError() {}");
    root.write("app/entry.server.tsx", b"export function handleDataRequest() {}\nexport function handleError() {}\nexport function Layout() {}");
    let result = dead(&root, &["--only", "dead-export"]);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["line"], 3);
    assert_eq!(rows[1]["line"], 3);
}

#[test]
fn drizzle_schema_registration_follows_only_runtime_schema_exports() {
    let root = TempDirectory::new("schema-registration");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "client.ts",
        br#"import { drizzle } from 'drizzle-orm/postgres-js';
import * as schema from './schema';
import * as unused from './other';
export default drizzle(client, { schema });
// drizzle({ schema: unused });
"#,
    );
    root.write(
        "schema.ts",
        br#"import { relations } from 'drizzle-orm';
export * from './tables';
export const userLinks = relations(users, options);
export function helper() {}
export type User = string;
"#,
    );
    root.write(
        "tables.ts",
        br#"import { pgTable } from "drizzle-orm/pg-core";
export const accounts = pgTable("accounts", fields);
export const misc = makeOtherValue();
"#,
    );
    root.write(
        "other.ts",
        br#"import { pgTable } from "drizzle-orm/pg-core";
export const logs = pgTable("logs", fields);
"#,
    );
    let args = ["--only", "dead-export", "--no-cache"];
    let result = dead(&root, &args);
    let locations = result["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| (f["path"].as_str().unwrap(), f["line"].as_u64().unwrap()))
        .collect::<Vec<_>>();
    assert_eq!(
        locations,
        [
            ("other.ts", 2),
            ("schema.ts", 4),
            ("schema.ts", 5),
            ("tables.ts", 3)
        ]
    );
    root.write("client.ts", b"import { drizzle } from 'local';\nimport * as model from './schema';\ndrizzle({schema: model});");
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 6);
}

#[test]
fn named_test_imports_resolve_the_owner_without_expanding_production_scope() {
    let root = TempDirectory::new("test-import-evidence");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "tsconfig.json",
        br#"{"compilerOptions":{"paths":{"lib":["./src/index.ts"],"@/*":["src/*"]}}}"#,
    );
    root.write("src/index.ts", b"export * from './tools';");
    root.write(
        "src/tools.ts",
        b"export function runTask() {}\nexport type Result = number;\nexport const example = 1;",
    );
    root.write("src/other.ts", b"export function runTask() {}");
    let args = ["--only", "dead-export"];
    let before = dead(&root, &args);
    assert_eq!(before["findings"].as_array().unwrap().len(), 4);
    root.write(
        "tests/tools.spec.ts",
        br#"import { runTask as run } from 'lib';
import type { Result } from '@/tools';
// import { example } from '../src/tools';
const documentation = "import { example } from '../src/tools'";
const result: Result = run();
"#,
    );
    let after = dead(&root, &args);
    assert_eq!(after["sourceMetrics"], before["sourceMetrics"]);
    assert_eq!(after["manifest"]["cache"]["findingsHit"], false);
    let rows = after["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/other.ts");
    assert_eq!(rows[1]["line"], 3);
    root.write("tests/tools.spec.ts", b"// removed");
    assert_eq!(dead(&root, &args)["findings"], before["findings"]);
}

#[test]
fn astro_frontmatter_and_scripts_use_only_the_resolved_exports() {
    let root = TempDirectory::new("astro-named");
    root.write("package.json", br#"{"private":true}"#);
    root.write(
        "src/ui.ts",
        b"export const server = 1;\nexport const browser = 1;\nexport const unused = 1;",
    );
    root.write("src/other.ts", b"export const server = 2;");
    root.write("src/view.astro", b"---\r\nimport {/* comment, unused, */ server} from './ui';\r\n---\r\n<p>{server}</p>\n<!-- <script>import {unused} from './ui';</script> -->\n<script>import { browser as local } from './ui'; use(local);</script>");
    let report = dead(&root, &["--only", "dead-export", "--no-cache"]);
    assert_eq!(report["files"], 2);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["path"], "src/other.ts");
    assert_eq!(rows[1]["line"], 3);
}

#[test]
fn tanstack_start_router_factory_is_scoped_to_the_application_entry() {
    let root = TempDirectory::new("start-router");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"@tanstack/react-start":"1"}}"#,
    );
    root.write(
        "src/router.tsx",
        b"export function getRouter() { return createRouter({}); }",
    );
    root.write("src/lib/router.tsx", b"export function getRouter() {}");
    let args = ["--only", "dead-export"];
    let report = dead(&root, &args);
    assert_eq!(report["findings"].as_array().unwrap().len(), 1);
    assert_eq!(report["findings"][0]["path"], "src/lib/router.tsx");
    root.write(
        "package.json",
        br#"{"private":true,"dependencies":{"@tanstack/react-router":"1"}}"#,
    );
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 2);
}

#[test]
fn generated_types_follow_the_owning_packages_literal_output() {
    let root = TempDirectory::new("generated-database-types");
    root.write("package.json", br#"{"private":true,"scripts":{"gen":"supabase gen types typescript --local > packages/ui/types.ts"}}"#);
    root.write(
        "packages/ui/package.json",
        br#"{"private":true,"exports":"./types.ts"}"#,
    );
    root.write("packages/ui/types.ts", b"export type UnusedUi = string;");
    root.write(
        "apps/web/package.json",
        br#"{"private":true,"scripts":{
      "db":"npx supabase gen types typescript --local --schema public > ./types.ts",
      "docs":"echo supabase gen types typescript > docs.ts",
      "append":"supabase gen types typescript >> more.ts"
    }}"#,
    );
    root.write(
        "apps/web/types.ts",
        b"export type Row<T> = T;\nexport interface Table {}\nexport function helper() {}",
    );
    root.write("apps/web/docs.ts", b"export type Docs = string;");
    root.write("apps/web/more.ts", b"export type More = string;");
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert_eq!(rows[2]["path"], "apps/web/types.ts");
    assert_eq!(rows[2]["line"], 3);
    assert_eq!(rows[3]["path"], "packages/ui/types.ts");
    root.write("apps/web/package.json", br#"{"private":true}"#);
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 6);
}

#[test]
fn workspace_entry_points_keep_unused_members_visible() {
    let root = TempDirectory::new("workspace-api");
    root.write(
        "packages/ui/package.json",
        br#"{
        "private":true,"name":"@local/ui",
        "exports":{".":"./index.ts","./icons":"./icons.ts"}
    }"#,
    );
    root.write("packages/ui/index.ts", b"export * from './buttons';");
    root.write("packages/ui/buttons.ts", b"export const button = 1;");
    root.write(
        "packages/ui/icons.ts",
        b"export const light = 1;\nexport const dark = 2;",
    );
    root.write(
        "apps/web/package.json",
        br#"{"private":true,"dependencies":{"@local/ui":"workspace:*"}}"#,
    );
    root.write(
        "apps/web/main.ts",
        b"import * as icons from '@local/ui/icons';\nuse(icons['light']);",
    );
    root.write(
        "apps/web/tests/demo.test.ts",
        b"import { button as submit } from '@local/ui'; submit();",
    );
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["path"], "packages/ui/icons.ts");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[0]["confidence"], "low");
    assert_eq!(
        rows[0]["related_files"],
        json!(["packages/ui/package.json"])
    );
    assert!(
        rows[0]["suggestion"]
            .as_str()
            .unwrap()
            .contains("@local/ui/icons")
    );
    root.write(
        "apps/web/package.json",
        br#"{"private":true,"dependencies":{"@local/ui":"1.0.0"}}"#,
    );
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 3);
}

#[test]
fn ambiguous_workspace_packages_and_overridden_paths_do_not_prove_use() {
    let root = TempDirectory::new("workspace-shadow");
    let package = br#"{"private":true,"name":"tools","exports":"./index.ts"}"#;
    root.write("a/package.json", package);
    root.write("a/index.ts", b"export const work = 1;");
    root.write(
        "b/package.json",
        br#"{"devDependencies":{"tools":"workspace:^"}}"#,
    );
    root.write(
        "b/main.ts",
        b"import * as tools from 'tools'; use(tools['work']);",
    );
    let args = ["--only", "dead-export"];
    assert_eq!(dead(&root, &args)["findings"], json!([]));
    root.write(
        "b/tsconfig.json",
        br#"{"compilerOptions":{"paths":{"tools":["./first","./second"]}}}"#,
    );
    assert_eq!(dead(&root, &args)["findings"].as_array().unwrap().len(), 1);
    root.write("b/tsconfig.json", b"{}");
    root.write("c/package.json", package);
    root.write("c/index.ts", b"export const work = 2;");
    let report = dead(&root, &args);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|row| row["related_files"] == json!([])));
}

#[test]
fn conditional_workspace_exports_require_one_runtime_target() {
    let root = TempDirectory::new("conditional-entry");
    root.write(
        "app/package.json",
        br#"{"dependencies":{"tools":"workspace:*"}}"#,
    );
    root.write(
        "app/index.ts",
        b"import * as tools from 'tools'; use(tools['work']);",
    );
    root.write(
        "lib/package.json",
        br#"{
        "private":true,"name":"tools",
        "exports":{"types":"./dist/index.d.ts","import":{"default":"./src.ts"},"require":"./src.ts"}
    }"#,
    );
    root.write(
        "lib/src.ts",
        b"export const work = 1;\nexport const spare = 2;",
    );
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(rows[0]["related_files"], json!(["lib/package.json"]));
    root.write(
        "lib/package.json",
        br#"{"private":true,"name":"tools",
        "exports":{".":{"import":"./src.ts","require":"./other.ts"}}}"#,
    );
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row["related_files"] == json!([])));
}

#[test]
fn workspace_patterns_respect_exact_and_more_specific_overrides() {
    let root = TempDirectory::new("pattern-entry");
    root.write(
        "app/package.json",
        br#"{"dependencies":{"@lib/ui":"workspace:~"}}"#,
    );
    root.write(
        "app/tests/icons.test.ts",
        br#"
        import { hit } from '@lib/ui/icons/nav/home.js';
        import { blocked } from '@lib/ui/icons/hidden.js';
        import { exact } from '@lib/ui/icons/menu.js';
        import { shield } from '@lib/ui/icons/private/badge.js';
        import { specific } from '@lib/ui/icons/alt/show.js';
    "#,
    );
    root.write(
        "lib/package.json",
        br#"{"private":true,"name":"@lib/ui","exports":{
        "./icons/*.js":{"import":"./src/*.ts","default":"./src/*.ts"},
        "./icons/hidden.js":null,
        "./icons/menu.js":"./replacement.ts",
        "./icons/private/*":null,
        "./icons/alt/*.js":"./alt/*.ts"
    }}"#,
    );
    root.write(
        "lib/src/nav/home.ts",
        b"export const hit = 1;\nexport const spare = 2;",
    );
    root.write("lib/src/hidden.ts", b"export const blocked = 1;");
    root.write("lib/src/menu.ts", b"export const exact = 1;");
    root.write("lib/replacement.ts", b"export const exact = 2;");
    root.write("lib/src/private/badge.ts", b"export const shield = 1;");
    root.write("lib/src/alt/show.ts", b"export const specific = 1;");
    root.write("lib/alt/show.ts", b"export const specific = 2;");
    let report = dead(&root, &["--only", "dead-export"]);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 5, "{rows:?}");
    for row in rows {
        assert!(row["path"].as_str().unwrap().starts_with("lib/src/"));
        if row["path"] == "lib/src/nav/home.ts" {
            assert_eq!(row["line"], 2);
            assert!(
                row["suggestion"]
                    .as_str()
                    .unwrap()
                    .contains("@lib/ui/icons/nav/home.js")
            );
        } else {
            assert_eq!(row["related_files"], json!([]));
        }
    }
}

#[test]
fn compiled_workspace_exports_follow_package_typescript_layout() {
    let root = TempDirectory::new("workspace-emit");
    root.write(
        "app/package.json",
        br#"{"dependencies":{"tools":"workspace:*"}}"#,
    );
    root.write(
        "app/main.ts",
        b"import * as tools from 'tools'; use(tools['start']);",
    );
    root.write("app/tests/use.test.ts", b"import { icon } from 'tools/ui/nav'; import { load } from 'tools/esm'; import { save } from 'tools/cjs';");
    root.write(
        "lib/package.json",
        br#"{"name":"tools","private":true,"exports":{
        ".":{"types":"./build/main.d.ts","default":"./build/main.js"},
        "./ui/*":"./build/widgets/*.js","./esm":"./build/index.mjs","./cjs":"./build/index.cjs"
    }}"#,
    );
    root.write(
        "lib/tsconfig.json",
        br#"{
        // This package emits a mirrored directory tree.
        "compilerOptions":{"rootDir":"./code/","outDir":"build","jsx":"react-jsx"},
        "include":["code/**/*"]
    }"#,
    );
    root.write("lib/code/main.ts", b"export * from './helper.js';");
    root.write("lib/code/helper.ts", b"export const start = 1;");
    root.write("lib/code/index.mts", b"export const load = 2;");
    root.write("lib/code/index.cts", b"export const save = 3;");
    root.write(
        "lib/code/widgets/nav.tsx",
        b"export const icon = 1;\nexport const spare = 2;",
    );
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["path"], "lib/code/widgets/nav.tsx");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(
        rows[0]["related_files"],
        json!(["lib/package.json", "lib/tsconfig.json"])
    );
    assert!(
        rows[0]["suggestion"]
            .as_str()
            .unwrap()
            .contains("tools/ui/nav")
    );
    root.write(
        "lib/tsconfig.json",
        br#"{"compilerOptions":{"rootDir":"code","outDir":"build","noEmit":true}}"#,
    );
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|row| row["related_files"] == json!([])));
}

#[test]
fn compiled_workspace_exports_skip_conflicting_and_excluded_inputs() {
    let root = TempDirectory::new("workspace-emit-collision");
    root.write(
        "app/package.json",
        br#"{"dependencies":{"ui":"workspace:^"}}"#,
    );
    root.write(
        "app/main.ts",
        b"import * as nav from 'ui/nav'; use(nav['paint']);",
    );
    root.write(
        "lib/package.json",
        br#"{"name":"ui","private":true,"exports":{"./*":"./dist/*.js"}}"#,
    );
    root.write("lib/src/nav.ts", b"export const paint = 1;");
    root.write("lib/src/nav.tsx", b"export const paint = 2;");
    root.write("lib/src/skip.ts", b"export const skip = 3;");
    root.write("lib/tsconfig.json", br#"{"compilerOptions":{"rootDir":"src","outDir":"dist","jsx":"react-jsx"},"exclude":["src/skip.ts"]}"#);
    let report = dead(&root, &["--only", "dead-export"]);
    let rows = report["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 3, "{rows:?}");
    assert!(rows.iter().all(|row| row["related_files"] == json!([])));
}

#[test]
fn inherited_emit_settings_track_parent_changes_and_stop_at_cycles() {
    let root = TempDirectory::new("workspace-extends");
    root.write(
        "app/package.json",
        br#"{"dependencies":{"tools":"workspace:*"}}"#,
    );
    root.write(
        "app/main.ts",
        b"import * as tools from 'tools'; use(tools['work']);",
    );
    root.write(
        "tools/package.json",
        br#"{"private":true,"name":"tools","exports":"./build/main.js"}"#,
    );
    root.write(
        "tools/code/main.ts",
        b"export const work = 1;\nexport const spare = 2;",
    );
    root.write("tools/tsconfig.json",br#"{"extends":["../shared/strict.json","../shared/build"],"compilerOptions":{"noEmit":false,}}"#);
    root.write(
        "shared/strict.json",
        br#"{"compilerOptions":{"noEmit":true,"outDir":"old"}}"#,
    );
    root.write(
        "shared/build.json",
        br#"{"extends":"./paths.json","compilerOptions":{"outDir":"${configDir}/build"}}"#,
    );
    let base = br#"{"compilerOptions":{"rootDir":"../tools/code",},}"#;
    root.write("shared/paths.json", base);
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    let rows = result["findings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["line"], 2);
    assert_eq!(
        rows[0]["related_files"],
        json!(["tools/package.json", "tools/tsconfig.json"])
    );
    assert_eq!(dead(&root, &args)["manifest"]["cache"]["findingsHit"], true);
    root.write("shared/paths.json", br#"{"extends":"./build.json"}"#);
    let cyclic = dead(&root, &args);
    assert_eq!(cyclic["manifest"]["cache"]["findingsHit"], false);
    assert_eq!(cyclic["findings"].as_array().unwrap().len(), 2);
    root.write("shared/paths.json", base);
    assert_eq!(dead(&root, &args)["findings"], result["findings"]);
}

#[test]
fn inherited_paths_are_relative_to_the_defining_file_and_replaced_as_a_map() {
    let root = TempDirectory::new("workspace-alias-parent");
    root.write("package.json", br#"{"private":true}"#);
    root.write("shared/main.ts", b"export const task = 1;");
    root.write("app/local.ts", b"export const task = 2;");
    root.write(
        "app/main.ts",
        b"import * as tools from '@tools/main'; use(tools['task']);",
    );
    root.write(
        "base.json",
        br#"{"compilerOptions":{"paths":{"@tools/*":["./shared/*"]}}}"#,
    );
    root.write("app/tsconfig.json", br#"{"extends":"../base.json"}"#);
    let args = ["--only", "dead-export"];
    let result = dead(&root, &args);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["path"], "app/local.ts");
    root.write(
        "app/tsconfig.json",
        br#"{"extends":"../base.json","compilerOptions":{"paths":{"@tools/main":["./local.ts"]}}}"#,
    );
    let result = dead(&root, &args);
    assert_eq!(result["findings"].as_array().unwrap().len(), 1);
    assert_eq!(result["findings"][0]["path"], "shared/main.ts");
}
