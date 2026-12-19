use super::*;
use serde_json::{Value, json};

fn review(root: &TempDirectory, only: &str) -> Vec<(String, usize)> {
    let result = run_root_command(
        "review",
        &root.path,
        &[
            "--only",
            only,
            "--no-cache",
            "--format=json",
            "--advisory",
            "--all-findings",
        ],
    );
    assert!(result.status.success(), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            (
                f["code"].as_str().unwrap().to_string(),
                f["line"].as_u64().unwrap() as usize,
            )
        })
        .collect()
}

#[test]
fn template_identifiers_and_dummy_payloads_are_not_credentials() {
    let root = TempDirectory::new("credential-context");
    root.write(
        "mail.go",
        br#"package mail
const TemplatePasswordReset = "password-reset"
const accessToken = "ordinary-pass-1234"
const dummyPassword = "password-reset"
"#,
    );
    root.write(
        "payload.ts",
        br#"export function buildDummyPayload() {
  const payload = {};
  if (auth) {
    payload.oldPassword = "987654321";
    payload.password = "123456789";
    payload.apiKey = "actual-key-123456";
  }
  return payload;
}
function login() {
  payload.password = "123456789";
}"#,
    );
    assert_eq!(
        review(&root, "go-hardcoded-secret"),
        vec![
            ("go-hardcoded-secret".into(), 3),
            ("go-hardcoded-secret".into(), 4)
        ]
    );
    assert_eq!(
        review(&root, "ts-hardcoded-secret"),
        vec![
            ("ts-hardcoded-secret".into(), 6),
            ("ts-hardcoded-secret".into(), 11)
        ]
    );
}

#[test]
fn svelte_forms_need_evidence_that_submission_is_cancelled() {
    let root = TempDirectory::new("handled-form");
    root.write(
        "Page.svelte",
        br#"<script lang="ts">
const onsubmit = async (event: Event) => {
  event.preventDefault();
  await send();
};
function track(e) { /* e.preventDefault(); */ log(e); }
function maybe(e) { if (invalid) e.preventDefault(); }
</script>
<form {onsubmit}></form>
<form on:submit={onsubmit}></form>
<form onsubmit={track}></form>
<form onsubmit={maybe}></form>
<form></form>
<form onsubmit={(e) => e.preventDefault()}></form>
<form on:submit|preventDefault={() => save()}></form>
<form on:submit={async (event) => {
  event.preventDefault();
  await save();
}}></form>
<form onsubmit={e => { if (invalid) e.preventDefault(); }}></form>
<form onsubmit={e => { other.preventDefault(); }}></form>
<form onsubmit={() => log("preventDefault()")}></form>"#,
    );
    assert_eq!(
        review(&root, "html-form-method"),
        [11, 12, 13, 20, 21, 22].map(|n| ("html-form-method".into(), n))
    );
}

#[test]
fn dart_public_test_libraries_keep_their_helpers_reachable() {
    let root = TempDirectory::new("conformance-library");
    root.write("pubspec.yaml", b"name: suite\n");
    root.write(
        "lib/suite.dart",
        b"export 'src/adapter_tests.dart' show testAdapter;\n",
    );
    root.write("lib/src/adapter_tests.dart", b"import 'package:test/test.dart';\nimport 'helper.dart';\nvoid testAdapter() { group('adapter', check); }\n");
    root.write("lib/src/helper.dart", b"void check() {}\n");
    root.write("lib/src/unused.dart", b"void abandoned() {}\n");
    root.write(
        "lib/src/local_test.dart",
        b"import 'package:test/test.dart';\nvoid main() { test('x', () {}); }\n",
    );
    root.write("lib/app.dart", b"import 'src/local_test.dart';\n");
    let result = run_summary(&root.path, &["--advisory", "--format=json", "--no-cache"]);
    assert!(result.status.success(), "{result:?}");
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    let rows = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|f| {
            matches!(
                f["code"].as_str(),
                Some("dead-file" | "production-imports-test-code")
            )
        })
        .map(|f| json!([f["code"], f["path"]]))
        .collect::<Vec<_>>();
    assert_eq!(
        rows,
        vec![
            json!(["dead-file", "lib/src/unused.dart"]),
            json!(["production-imports-test-code", "lib/app.dart"])
        ]
    );
}

#[test]
fn replaced_template_forms_do_not_submit_themselves() {
    let root = TempDirectory::new("replaced-form");
    root.write(
        "login.html",
        br#"<form th:replace="~{login::form}"></form>
<form th:fragment="form"></form>
<form th:replace=""></form>"#,
    );
    assert_eq!(
        review(&root, "html-form-method"),
        [2, 3].map(|n| ("html-form-method".into(), n))
    );
}

#[test]
fn legacy_submit_wrappers_need_a_real_import() {
    let root = TempDirectory::new("legacy-submit");
    root.write(
        "Form.svelte",
        br#"<script>
import { createBubbler, preventDefault as cancel } from 'svelte/legacy';
// import { preventDefault } from 'svelte/legacy';
</script>
<form onsubmit={cancel(bubble('submit'))}></form>
<form onsubmit={preventDefault(bubble('submit'))}></form>"#,
    );
    assert_eq!(
        review(&root, "html-form-method"),
        [("html-form-method".into(), 6)]
    );
}

#[test]
fn submit_listeners_apply_to_the_first_matching_form_only() {
    let root = TempDirectory::new("submit-listeners");
    root.write("settings.html", br#"<form class="settings"></form>
<form class="settings"></form>
<form id="normal"></form>
<form id="conditional"></form>
<form id="delayed"></form>
<form id="commented"></form>
<form id="early"></form>
<script>
document.querySelector('.settings')
  .addEventListener('submit', function (e) {
    save().then(function (items) { items.map(function (item) { return item.id; }); });
    e.preventDefault();
  });
document.querySelector('#conditional').addEventListener('submit', function (e) {
  if (invalid) e.preventDefault();
});
document.querySelector('#delayed').addEventListener('submit', function (e) {
  later(function () { e.preventDefault(); });
});
document.querySelector('#early').addEventListener('submit', function (e) {
  if (invalid) { return; }
  e.preventDefault();
});
// document.querySelector('#commented').addEventListener('submit', function(e) { e.preventDefault(); });
</script>"#);
    assert_eq!(
        review(&root, "html-form-method"),
        [2, 3, 4, 5, 6, 7].map(|n| ("html-form-method".into(), n))
    );
}
