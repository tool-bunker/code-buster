mod async_usage;
mod panic_invariants;
mod performance;
mod unsafe_code;

use super::*;

fn findings(source: &str) -> Vec<Finding> {
    analyze(&BTreeMap::from([(
        "src/lib.rs".to_owned(),
        source.to_owned(),
    )]))
}

#[test]
fn reports_complete_rust_rule_family() {
    let source = r#"use std::process::Command;
fn run() {
    value.unwrap();
    value.expect("required");
    panic!("failed");
    unsafe { touch_raw(); }
    static mut CACHE: usize = 0;
    let owner = Box::from_raw(pointer);
    unsafe impl Send for Handle {}
    std::mem::forget(resource);
    dbg!(value);
    todo!("finish this");
    Command::new("sh").arg("-c").arg(input);
    let (_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    client_builder.danger_accept_invalid_certs(true);
    std::env::set_var("APP_MODE", "unsafe");
    let raw_bits: u32 = unsafe { std::mem::transmute(1.0_f32) };
}
impl Into<Target> for Source {
    fn into(self) -> Target { Target }
}
#[no_mangle]
pub extern "C" fn decode(pointer: *const u8) -> i32 {
    parse(pointer).unwrap()
}
async fn refresh() {
    std::thread::sleep(delay);
}
"#;
    let reported = findings(source);
    let codes = reported
        .iter()
        .map(|finding| finding.code.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(
        codes,
        BTreeSet::from([
            "rust-blocking-call-in-async",
            "rust-command-shell",
            "rust-dbg-macro",
            "rust-env-mutation",
            "rust-expect",
            "rust-impl-into-instead-of-from",
            "rust-insecure-tls",
            "rust-manual-send-sync-impl",
            "rust-mem-forget",
            "rust-panic-across-ffi-boundary",
            "rust-panic-macro",
            "rust-raw-ownership-reconstruction",
            "rust-static-mut",
            "rust-todo-macro",
            "rust-transmute",
            "rust-unbounded-channel",
            "rust-undocumented-unsafe-block",
            "rust-unwrap",
        ])
    );
}

#[test]
fn preserves_source_positions_while_masking_multiline_literals_and_nested_comments() {
    let source = r##"fn real<'a>(text: &'a str) {
    let message = "header
PRAGMA mmap_size=6000000; é
tail";
    let raw = r#"/* literal */ 7000000"#;
    let byte = b'\n'; /* outer /* inner */ 8000000 */
    let character = '字';
    let byte_escape = b'\x7f';
    let scalar_escape = '\u{1f642}';
    let actual = 9000000;
}
"##;
    let masked = super::source_lexical_mask(source);
    assert_eq!(masked.len(), source.len());
    assert_eq!(
        masked
            .match_indices('\n')
            .map(|(index, _)| index)
            .collect::<Vec<_>>(),
        source
            .match_indices('\n')
            .map(|(index, _)| index)
            .collect::<Vec<_>>(),
    );
    assert!(masked.starts_with("fn real<'a>(text: &'a str) {"));
    assert!(masked.contains("let actual = 9000000;"));
    for literal in [
        "PRAGMA",
        "6000000",
        "7000000",
        "8000000",
        "é",
        "'\\n'",
        "'字'",
        "'\\x7f'",
        "'\\u{1f642}'",
    ] {
        assert!(!masked.contains(literal), "{masked}");
    }
}

#[test]
fn ignores_panic_calls_in_prefixed_literals_and_keeps_real_calls() {
    let source = r##"fn parse() {
    let bytes = br#"text " value.unwrap() "#;
    let message = c"value.unwrap()";
    let quoted = b"value.unwrap()";
    let quote = b'"';
    value.unwrap();
}"##;
    let lines = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [6]);
}

#[test]
fn excludes_tests_allowed_lints_comments_and_literals() {
    let source = r##"#![allow(clippy::unwrap_used)]
fn production() {
    value.expect("required");
    value.expect("value is always present by construction");
    let borrowed: &'static mut Value = source;
    use_value(borrowed);
    // panic!("comment");
    let sample = r#"static mut FAKE: usize = 0; value.expect("fake")"#;
}
#[test]
fn fixture() {
    value.expect("fixture");
    panic!("fixture");
}
#[cfg(all(test, not(target_os = "macos")))]
mod tests {
    fn nested() { value.expect("fixture"); }
}
#[allow(clippy::expect_used)]
fn allowed() { value.expect("allowed"); }
"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro" | "rust-static-mut"
            )
        })
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec!["rust-expect:3", "rust-expect:4"]);
}

#[test]
fn raw_strings_without_hashes_do_not_break_test_exclusion() {
    let source = r####"fn production() {
    let separator = r"\";
    dynamic.unwrap();
}
#[cfg(test)]
#[test]
fn fixture() {
    first.unwrap();
    let separator = r"\";
    second.unwrap();
}
"####;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![3]);
}

#[test]
fn distinguishes_mutable_static_items_from_static_lifetimes() {
    let selected = findings(
            "static mut GLOBAL: usize = 0;\nfn borrow(value: &'static mut usize) -> &'static mut usize { value }\n",
        )
        .into_iter()
        .filter(|finding| finding.code == "rust-static-mut")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();

    assert_eq!(selected, vec![1]);
}

#[test]
fn reports_production_hardcoded_rust_secrets() {
    let source = r####"const API_KEY: &str = "sk-live-0123456789abcdef";
static CLIENT_SECRET: &str = r#"correct horse battery staple"#;
fn connect() {
    let password = "hunter2";
}
"####;

    assert_eq!(
        findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-hardcoded-secret")
            .map(|finding| (finding.line, finding.message))
            .collect::<Vec<_>>(),
        vec![
            (
                1,
                "hardcoded string assigned to credential-like `API_KEY`".to_owned(),
            ),
            (
                2,
                "hardcoded string assigned to credential-like `CLIENT_SECRET`".to_owned(),
            ),
            (
                4,
                "hardcoded string assigned to credential-like `password`".to_owned(),
            ),
        ]
    );
}

#[test]
fn quote_characters_do_not_hide_later_hardcoded_secrets() {
    let source = r#"const PASSWORD: char = '"';
const API_KEY: u8 = b'"';
const CLIENT_SECRET: char = '\"';
fn connect() {
    let password = "actual-production-password";
}
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-hardcoded-secret")
        .map(|finding| (finding.line, finding.message))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![(
            5,
            "hardcoded string assigned to credential-like `password`".to_owned(),
        )],
    );
}

#[test]
fn ignores_non_credentials_placeholders_literals_and_test_secrets() {
    let source = r####"const TOKEN_GROUP: &str = "md.comp.assist-chip";
const CALLBACK_URL: &str = "https://example.test/token";
const API_KEY: &str = "your_api_key";
const SERDE_TOKEN: &str = "$serde_json::private::Number";
const DUNDER_MODEL_PRIVATE_KEY: &str = "__pydantic_private__";
const SAMPLE: &str = r#"const PASSWORD: &str = "actual-secret";"#;
fn cancel() {
    let cancellation_token = "cancel-operation-token";
}
#[test]
fn fixture() {
    let password = "fixture-password";
}
"####;

    assert!(
        findings(source)
            .into_iter()
            .all(|finding| finding.code != "rust-hardcoded-secret")
    );
}

#[test]
fn accepts_documented_and_contained_boundaries() {
    let source = r#"fn boundaries() {
    // SAFETY: pointer is non-null and uniquely owned.
    unsafe { touch_raw(); }
    // SAFETY pointer remains valid for this call.
    unsafe { touch_raw_without_colon(); }
    // Safety: setup derives both values from the same allocation.
    let data = pointer.data();
    let metadata = pointer.metadata();
    unsafe { rebuild(data, metadata); }
    // SAFETY: the transmuted field has an equivalent representation.
    #[expect(clippy::missing_transmute_annotations)]
    let callback = unsafe { std::mem::transmute(callback) };
    Command::new("sh").arg("script.sh");
}
// Safety: Handle contains a thread-safe operating-system token.
unsafe impl Sync for Handle {}
unsafe impl Send for Handle {}
#[no_mangle]
pub extern "C" fn guarded() -> i32 {
    std::panic::catch_unwind(|| parse().unwrap()).unwrap_or(-1)
}
async fn refresh() {
    tokio::task::spawn_blocking(|| {
        std::fs::read_to_string(path)
    }).await.unwrap();
    asyncify(|| std::fs::copy(from, to)).await;
}
"#;
    let codes = findings(source)
        .into_iter()
        .map(|finding| finding.code)
        .filter(|code| {
            matches!(
                code.as_str(),
                "rust-undocumented-unsafe-block"
                    | "rust-manual-send-sync-impl"
                    | "rust-command-shell"
                    | "rust-panic-across-ffi-boundary"
                    | "rust-blocking-call-in-async"
            )
        })
        .collect::<Vec<_>>();
    assert!(codes.is_empty(), "unexpected findings: {codes:?}");
}

#[test]
fn retains_unconditional_modules_even_with_test_support_documentation() {
    let source = r#"/// Terminal test helpers.
pub mod test {
    pub fn mock_term(content: &str) { dynamic.unwrap(); }
}
mod test_helpers {
    pub fn production() { dynamic.unwrap(); }
}
#[cfg(test)]
mod tests {
    fn test_only() { dynamic.unwrap(); }
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![3, 6]);
}

#[test]
fn reports_into_implementations_in_source_order() {
    let source = r#"struct Wrapper<T>(T);
impl Into<u8> for Wrapper<u8> {
    fn into(self) -> u8 { self.0 }
}
impl<T>
    std::convert::Into<Vec<T>>
    for Wrapper<T>
{
    fn into(self) -> Vec<T> { vec![self.0] }
}"#;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-impl-into-instead-of-from")
        .map(|finding| (finding.path, finding.line, finding.message))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            (
                "src/lib.rs".to_owned(),
                2,
                "implement From instead; Rust supplies Into automatically".to_owned(),
            ),
            (
                "src/lib.rs".to_owned(),
                5,
                "implement From instead; Rust supplies Into automatically".to_owned(),
            ),
        ]
    );
}

#[test]
fn ignores_nearby_traits_bounds_masked_text_tests_and_item_allows() {
    let source = r##"impl From<Input> for Output {}
impl TryFrom<Input> for Output {}
impl TryInto<Output> for Input {}
impl IntoIterator for Input {}
impl<T: Into<Output>> Marker for T {}
impl crate::Into<Output> for Input {}
// impl Into<Output> for Commented {}
const EXAMPLE: &str = "impl Into<Output> for Literal {}";
#[allow(clippy::from_over_into)]
impl Into<Output> for Allowed {}
#[allow(from_over_into)]
impl
    Into<Output>
    for AlsoAllowed {}
#[cfg(test)]
mod tests {
    impl Into<Output> for Fixture {}
}
#[test]
fn conversion_works() {
    impl Into<Output> for LocalFixture {}
}"##;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-impl-into-instead-of-from")
        .collect::<Vec<_>>();

    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}

#[test]
fn honors_crate_level_from_over_into_allow() {
    let source = r#"#![allow(from_over_into)]
impl Into<Output> for Input {}"#;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-impl-into-instead-of-from")
        .collect::<Vec<_>>();

    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
#[test]
fn distinguishes_trait_implementations_from_repeated_loop_bodies() {
    let source = r##"impl Render for Window {
    fn once(mut queue: Vec<u8>, text: &str, index: usize) {
        queue.contains(&1);
        queue.remove(0);
        queue.insert(0, 1);
        Regex::new("once");
        text.chars().nth(index);
        let example = "for value in values { queue.contains(&value); }";
        // for value in values { queue.insert(0, value); }
    }
    fn repeated(mut queue: Vec<u8>) {
        for value in 0..10 {
            while ready() {
                queue.contains(&value);
                queue.insert(0, value);
            }
        }
    }
}"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-linear-membership-in-loop"
                    | "rust-vec-front-removal-in-loop"
                    | "rust-vec-front-insertion-in-loop"
                    | "rust-regex-created-in-loop"
                    | "rust-chars-nth-in-loop"
            )
        })
        .map(|finding| (finding.code, finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            (
                "rust-linear-membership-in-loop".to_owned(),
                "src/lib.rs".to_owned(),
                14,
                "high".to_owned(),
            ),
            (
                "rust-vec-front-insertion-in-loop".to_owned(),
                "src/lib.rs".to_owned(),
                15,
                "high".to_owned(),
            ),
        ]
    );
}

#[test]
fn honors_multiline_lint_allowances_on_the_attributed_item_only() {
    let source = r##"fn ffi() {
    #[allow(
        clippy::undocumented_unsafe_blocks,
        reason = "safety comment on the containing block (see docs)"
    )]
    unsafe { invoke(); }
    unsafe { undocumented(); }
}
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "caller contract"
)]
#[inline]
fn unchecked(
    value: Option<u8>,
) -> u8 {
    other.expect("required");
    value.unwrap()
}
fn checked(value: Option<u8>) { value.unwrap(); }
// #![allow(clippy::undocumented_unsafe_blocks)]
const EXAMPLE: &str = "#![allow(clippy::expect_used)]";
fn runtime() { value.expect("required"); }
"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-undocumented-unsafe-block" | "rust-unwrap" | "rust-expect"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 21),
            ("rust-expect".to_owned(), 24),
            ("rust-undocumented-unsafe-block".to_owned(), 7),
        ]
    );
}

#[test]
fn scopes_inner_lint_allowances_and_multiline_conversion_attributes() {
    let source = r#"mod internal {
    #![allow(
        clippy::unwrap_used,
        clippy::undocumented_unsafe_blocks,
        reason = "internal caller contract"
    )]
    fn run() {
        value.unwrap();
        unsafe { invoke(); }
    }
}
fn outside() {
    value.unwrap();
    unsafe { undocumented(); }
}
#[allow(
    clippy::from_over_into,
    reason = "conversion ownership"
)]
impl
    Into<Output>
    for Input
{
    fn into(self) -> Output { Output }
}
impl Into<Other> for Input {}
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-undocumented-unsafe-block" | "rust-impl-into-instead-of-from"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 13),
            ("rust-undocumented-unsafe-block".to_owned(), 14),
            ("rust-impl-into-instead-of-from".to_owned(), 26),
        ]
    );
}

#[test]
fn lint_allowances_do_not_hide_unrelated_calls_on_the_same_line() {
    let source = r#"#[allow(clippy::unwrap_used)] fn allowed() { value.unwrap(); } fn other() { value.unwrap(); }
fn ffi() { #[allow(clippy::undocumented_unsafe_blocks)] unsafe { allowed(); } unsafe { undocumented(); } }
/* SAFETY: all fields are thread-safe. */ unsafe impl Send for Handle {}
unsafe impl Sync for Other {}
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-undocumented-unsafe-block" | "rust-manual-send-sync-impl"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 1),
            ("rust-undocumented-unsafe-block".to_owned(), 2),
            ("rust-manual-send-sync-impl".to_owned(), 4),
        ]
    );
}

#[test]
fn honors_targeted_expect_policies_without_leaking_to_neighbors() {
    let source = r##"fn transfer() {
    #[expect(
        clippy::mem_forget,
        reason = "the moving pointer must not run its destructor (ownership transfer)"
    )]
    std::mem::forget(
        owner
    );
    std::mem::forget(other);
    #[expect(clippy::borrowed_box)]
    unsafe { undocumented(); }
    #[expect(clippy::undocumented_unsafe_blocks)]
    unsafe { invoke(); }
    unsafe { undocumented_again(); }
    #[expect(clippy::unwrap_used)]
    value.unwrap();
    another.unwrap();
    // #[expect(clippy::mem_forget)]
    let example = "#![expect(clippy::undocumented_unsafe_blocks)]";
    mem::forget(last);
}
mod internal {
    #![expect(clippy::mem_forget)]
    fn leak() { mem::forget(owner); }
}
fn outside() { mem::forget(owner); }
"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-mem-forget" | "rust-undocumented-unsafe-block" | "rust-unwrap"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 17),
            ("rust-mem-forget".to_owned(), 9),
            ("rust-mem-forget".to_owned(), 20),
            ("rust-mem-forget".to_owned(), 26),
            ("rust-undocumented-unsafe-block".to_owned(), 11),
            ("rust-undocumented-unsafe-block".to_owned(), 14),
        ]
    );
}

#[test]
fn honors_expect_for_panic_and_conversion_policy_only_on_its_item() {
    let source = r#"#[expect(clippy::panic, reason = "explicit abort policy")]
fn intentional() { panic!("abort"); }
fn unexpected() { panic!("runtime failure"); }
#[expect(
    clippy::from_over_into,
    reason = "conversion policy is explicit"
)]
impl Into<Target> for Source { fn into(self) -> Target { Target } }
impl Into<Other> for Different { fn into(self) -> Other { Other } }
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-panic-macro" | "rust-impl-into-instead-of-from"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-panic-macro".to_owned(), 3),
            ("rust-impl-into-instead-of-from".to_owned(), 9),
        ]
    );
}

#[test]
fn panic_policy_follows_test_only_module_declarations() {
    let calls = "fn run() {\n    input.unwrap();\n    input.expect(\"required\");\n    panic!(\"failed\");\n}\n";
    for newline in ["\n", "\r\n"] {
        let sources = BTreeMap::from([
            ("src/lib.rs".into(), "#[cfg(test)]\nmod helpers;\n#[cfg(test)] mod shared;\n#[cfg(any(test, unix))]\nmod runtime;\n// #[cfg(test)]\nmod live;\n#[cfg(test)] mod extra; mod ordinary;\n".replace('\n', newline)),
            ("src/main.rs".into(), "mod shared;\n".into()),
            ("src/helpers/mod.rs".into(), calls.replace('\n',newline)),
            ("src/shared.rs".into(), calls.into()),
            ("src/runtime.rs".into(), calls.into()),
            ("src/live.rs".into(), calls.into()),
            ("src/ordinary.rs".into(), calls.into()),
        ]);
        let findings = analyze(&sources);
        for code in ["rust-panic-macro", "rust-unwrap", "rust-expect"] {
            let paths = findings
                .iter()
                .filter(|f| f.code == code)
                .map(|f| f.path.as_str())
                .collect::<Vec<_>>();
            assert_eq!(
                paths,
                [
                    "src/live.rs",
                    "src/ordinary.rs",
                    "src/runtime.rs",
                    "src/shared.rs"
                ]
            );
        }
    }
}
