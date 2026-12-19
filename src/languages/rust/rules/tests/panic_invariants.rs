use super::*;

#[test]
fn distinguishes_capture_fallbacks_from_shadowed_and_optional_groups() {
    let source = r#"fn scan(input: &str, ordinary: &Record, value: Option<u32>) {
    value.unwrap();
    let pattern = Regex::new(r"^(?:(?P<left>x)|(?P<right>y))$").unwrap();
    if let Some(found) = pattern.captures(input) {
        found.name("left").or_else(|| found.name("right")) /* both branches */ .unwrap();
        {
            let found = ordinary;
            found.get(0).unwrap();
        }
        found.get(0).unwrap();
        found.get(1).unwrap();
    }
}"#;
    let lines = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [2, 8, 11]);
}

#[test]
fn ignores_proven_invariants_but_reports_dynamic_failures() {
    let source = r##"fn patterns(input: &str, suffix: &str, bytes: Vec<u8>, code: &str) {
    let first = Regex::new(r"^[a-z]+$").unwrap();
    let second = Regex::new(
        "^value$",
    ).expect("literal pattern must compile");
    let dynamic = Regex::new(input).unwrap();
    let escaped = Regex::new(&format!(r"^{}$", regex::escape(input))).unwrap();
    let partial = Regex::new(&format!(r"^{}{}", regex::escape(input), suffix)).unwrap();
    let metadata = rule_catalog::metadata(code).expect("rule metadata must exist");
    let severity = Severity::parse(metadata.default_severity).expect("catalog severity must be valid");
    let masked = String::from_utf8(bytes).expect("masking preserves UTF-8");
    let capture = pattern.captures(input).unwrap();
    let whole = captures.get(0).unwrap();
    let first = values.get(0).unwrap();
}"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            "rust-unwrap:6",
            "rust-unwrap:8",
            "rust-unwrap:12",
            "rust-unwrap:13",
            "rust-unwrap:14",
        ]
    );
}

#[test]
fn excludes_expect_calls_that_are_not_option_or_result_methods() {
    let source = r#"fn parse(
    args: &mut Args,
    parser: &mut Parser,
    result: Option<u8>,
    nested: Option<Result<u8, Error>>,
) -> Result<(), Error> {
    let value = args.expect("value")?;
    parser.expect(SyntaxKind::Colon);
    result.expect(message);
    nested.expect("outer result")?;
    Ok(())
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-expect")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();

    assert_eq!(selected, vec![9, 10]);
}

#[test]
fn ignores_statically_infallible_constructors() {
    let source = r#"fn constants(dynamic: u32, input: String) {
    let one = NonZeroU32::new(1).unwrap();
    let typed = NonZeroUsize::new(1024_usize).expect("positive literal");
    let empty = CString::new("").unwrap();
    let maybe = NonZeroU32::new(dynamic).unwrap();
    let text = CString::new(input).unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(selected, vec!["rust-unwrap:5", "rust-unwrap:6"]);
}

#[test]
fn proves_same_scope_none_guard_return_before_option_unwrap() {
    let source = r#"fn replace_separator<'a>(
    path: &'a OsStr,
    path_separator: Option<&str>,
) -> Cow<'a, OsStr> {
    if path_separator.is_none() {
        return Cow::Borrowed(path);
    }
    let path_separator = path_separator.unwrap();
    dynamic.unwrap();
}
fn borrowed(&mut self) {
    if self.value.is_none() { return; }
    self.other = None;
    self.value.as_ref().expect("required");
}
fn multiline(value: Option<&str>) {
    if
        (value.is_none())
    {
        return fallback();
    }
    let mut value = value.as_deref().unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| (finding.code, finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![("rust-unwrap".to_owned(), "src/lib.rs".to_owned(), 9)]
    );
}

#[test]
fn retains_invalidated_non_dominating_and_non_exiting_none_guards() {
    for source in [
        "fn f() { if other.is_none() { return; } value.unwrap(); }",
        "fn f() { if value.is_none() {} value.unwrap(); }",
        "fn f() { if value.is_none() { if ready { return; } } value.unwrap(); }",
        "fn f() { if ready {} else if value.is_none() { return; } value.unwrap(); }",
        "fn f() { { if value.is_none() { return; } } value.unwrap(); }",
        "fn f() { if value.is_none() { return; } value = None; value.unwrap(); }",
        "fn f() { if value.is_none() { return; } let value = None; let value = value.unwrap(); }",
        "fn f() { if value.is_none() { return; } replace(&mut value, None); value.unwrap(); }",
        "fn f() { if self.value.is_none() { return; } self.reset(); self.value.unwrap(); }",
        "fn f() { if self.value.is_none() { return; } replace(&mut self); self.value.unwrap(); }",
        "fn f() { if value.is_none() && ready { return; } value.unwrap(); }",
        "fn f() { if value.is_none() { let f = || return; f(); } value.unwrap(); }",
        "fn f() { if value.is_none() { return; } run(|| value.unwrap()); }",
        "fn f() { let example = \"if value.is_none() { return; }\"; value.unwrap(); }",
        "fn f() {\n// if value.is_none() { return; }\nvalue.unwrap(); }",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-unwrap")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{source}");
        assert_eq!(selected[0].path, "src/lib.rs", "{source}");
        assert_eq!(selected[0].line, source.lines().count(), "{source}");
    }
}

#[test]
fn retains_fallible_constructors_thread_results_and_shared_batch_state() {
    for source in [
        "fn f() { AhoCorasick::new([\"{{\", \"}}\", \"{}\"]).unwrap(); }",
        "fn f() { self.items.lock().unwrap(); }",
        "fn f() { self.lock().take().unwrap().into_iter(); }",
        "fn f() { if self.needs_flush(batch.as_ref()) { batch = self.batch.lock(); } batch.as_mut().unwrap(); }",
        "fn f() { handles.into_iter().map(|handle| handle.join().unwrap()); }",
        "fn f() { ctrlc::set_handler(move || quit()).unwrap(); }",
        "fn f() { receiver.join().unwrap(); }",
        "fn f() { absolute_path(path.normalize().unwrap().as_path()).unwrap(); }",
        "fn f() { for arg in args { if arg.has_tokens() { path_arg = Some(arg); } } path_arg.unwrap(); }",
        "fn f() { determine_command().map(|cmd| CommandSet::new_batch([cmd]).unwrap()); }",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-unwrap")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{source}");
        assert_eq!(selected[0].path, "src/lib.rs", "{source}");
        assert_eq!(selected[0].line, 1, "{source}");
    }
}

#[test]
fn retains_unsafe_signal_block_with_operation_comment_but_no_safety_rationale() {
    let source = r#"fn exit() {
    // Get rid of the SIGINT handler, if present, and raise SIGINT
    unsafe {
        if signal(SIGINT, SigDfl).is_ok() { let _ = raise(SIGINT); }
    }
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![("src/lib.rs".to_owned(), 3)]);
}

#[test]
fn proves_else_if_option_guard_without_changing_sibling_fields() {
    let source = r#"fn shorten(&mut self) {
    if self.width > limit {
        return;
    } else if self.width == limit && self.shortener.is_some() {
        let has_next = self.chars.clone().next().is_some();
        self.action = Action::Terminate;
        return has_next.then(|| self.shortener.unwrap()).or(Some(ch));
    }
    dynamic.unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![9]);
}

#[test]
fn retains_invalidated_mismatched_and_non_dominating_else_if_guards() {
    let source = r#"fn guarded(&mut self) {
    if ready {} else if self.shortener.is_some() {
        self.shortener = None;
        self.shortener.unwrap();
    }
    if ready {} else if self.shortener.is_some() {
        self.reset();
        self.shortener.unwrap();
    }
    if ready {} else if self.shortener.is_some() {
        self.other.unwrap();
    }
    if ready {} else if self.shortener.is_some() {}
    self.shortener.unwrap();
    if ready {} else if self.shortener.is_some() || ready {
        self.shortener.unwrap();
    }
    if ready {} else if self.shortener.is_some() && self.reset() {
        self.shortener.unwrap();
    }
    if ready {} else if self.shortener.is_some() {
        replace(&mut self);
        self.shortener.unwrap();
    }
    // if self.shortener.is_some() {
    self.shortener.unwrap();
    let example = "if self.shortener.is_some() {";
    self.shortener.unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![4, 8, 11, 14, 16, 19, 23, 26, 28]);
}

#[test]
fn proves_guarded_first_character_and_nonempty_char_case_mapping() {
    let source = r#"fn character(text: &str, shift: bool) {
    if text.chars().count() == 1 {
        let modifier = flags.contains(SHIFT);
        let ch = text
            .chars()
            .next()
            .unwrap();
        let lower = if shift { ch.to_lowercase().next().unwrap() } else { ch };
    }
    if text.chars().count() == 1 {
        let ch = text.chars().next().expect("one character");
        let upper = ch.to_uppercase().next().expect("first mapped character");
    }
    text.chars().next().unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![("rust-unwrap".to_owned(), 14)]);
}

#[test]
fn retains_unproven_or_invalidated_character_operations() {
    let source = r#"fn character(text: &mut String, other: &str, custom: Custom) {
    if other.chars().count() == 1 { text.chars().next().unwrap(); }
    if text.chars().count() == 1 {
        text.clear();
        text.chars().next().unwrap();
    }
    if text.chars().count() == 0 { text.chars().next().unwrap(); }
    if text.chars().count() == 1 || ready { text.chars().next().unwrap(); }
    if text.chars().count() == 1 {}
    text.chars().next().unwrap();
    custom.to_lowercase().next().unwrap();
    let ch = custom;
    ch.to_uppercase().next().unwrap();
    let ch = text.chars().next().unwrap();
    let ch = custom;
    ch.to_lowercase().next().unwrap();
    let mut ch = text.chars().next().unwrap();
    ch = custom;
    ch.to_lowercase().next().unwrap();
    // if text.chars().count() == 1 {
    text.chars().next().unwrap();
    let example = "if text.chars().count() == 1 {";
    text.chars().next().unwrap();
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-unwrap")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![2, 5, 7, 8, 10, 11, 13, 14, 16, 17, 19, 21, 23]
    );
}

#[test]
fn proves_nul_free_cstring_literals_and_unambiguous_root_constants() {
    let source = r##"const FALLBACK_LOCALE: &str = "UTF-8";
const OTHER: &str = r#"plain\0text"#;
fn locale(input: String) {
    CString::new(FALLBACK_LOCALE).unwrap();
    std::ffi::CString::new(OTHER).expect("constant text");
    CString::new("literal").unwrap();
    CString::new(r#"raw literal"#).unwrap();
    CString::new("line\nbreak").unwrap();
    CString::new(input).unwrap();
    CString::new("has\0nul").unwrap();
    CString::new("has\x00nul").unwrap();
    CString::new("has\u{0}nul").unwrap();
    let mixed = (CString::new("safe").unwrap(), CString::new(input).unwrap());
}"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![9, 10, 11, 12, 13]);
}

#[test]
fn retains_unresolved_and_shadowed_cstring_constants() {
    for source in [
        r#"const TEXT: &str = "has\0nul"; fn f() { CString::new(TEXT).unwrap(); }"#,
        r#"const TEXT: &str = input; fn f() { CString::new(TEXT).unwrap(); }"#,
        r#"const OTHER: &str = "safe"; fn f() { CString::new(TEXT).unwrap(); }"#,
        r#"mod inner { const TEXT: &str = "safe"; } fn f() { CString::new(TEXT).unwrap(); }"#,
        r#"const TEXT: &str = "safe"; mod inner { fn f() { CString::new(TEXT).unwrap(); } }"#,
        r#"const TEXT: &str = "safe"; fn f() { const TEXT: &str = input; CString::new(TEXT).unwrap(); }"#,
        r#"const TEXT: &str = "safe"; fn f() { use other::TEXT; CString::new(TEXT).unwrap(); }"#,
        r#"const TEXT: &str = "safe"; fn f() { use other::*; CString::new(TEXT).unwrap(); }"#,
        r#"// const TEXT: &str = "safe";
fn f() { CString::new(TEXT).unwrap(); }"#,
        r#"fn f() { let example = "const TEXT: &str = \"safe\";"; CString::new(TEXT).unwrap(); }"#,
        r#"fn f() { CString::new("safe" + input + "").unwrap(); }"#,
        r##"fn f() { CString::new(r#"safe"# + input + r#""#).unwrap(); }"##,
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-unwrap")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{source}");
    }
}

#[test]
fn ignores_documented_and_string_formatting_invariants() {
    let source = r#"use std::fmt::Write;
fn render(dynamic: Result<(), Error>) -> String {
    let mut output = String::new();
    writeln!(output, "header").unwrap();
    // OK because `set` returning an error means the value already exists.
    state.get_mut().unwrap();
    dynamic.unwrap();
    output
}
macro_rules! write {
    // We only write to `String`.
    ($($tt:tt)*) => { std::write!($($tt)*).unwrap(); }
}
fn impossible() {
    panic!("BUG for NoError: an impossible error occurred");
    panic!("external input was invalid");
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro"
            )
        })
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(selected, vec!["rust-unwrap:7", "rust-panic-macro:16"]);
}

#[test]
fn ignores_literal_parsing_and_documented_panic_contracts() {
    let source = r#"fn defaults() {
    let color: Color = "red".parse().unwrap();
    let dynamic: Color = input.parse().unwrap();
}
/// # Panics
///
/// Panics if adding the amount would overflow.
fn offset<T: AsRef<Path>>(value: usize, amount: usize) -> usize {
    value.checked_add(amount).unwrap()
}
/// This will panic when the caller violates the root invariant.
fn root_only() {
    panic!("not a root");
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro"
            )
        })
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(selected, vec!["rust-unwrap:3"]);
}

#[test]
fn checks_every_panic_call_on_a_line() {
    let source = r#"fn patterns(input: &str) {
    let mixed = (Regex::new("literal").unwrap(), Regex::new(input).unwrap());
    let reversed = (Regex::new(input).unwrap(), Regex::new("literal").unwrap());
    let safe = (Regex::new("first").unwrap(), Regex::new("second").unwrap());
}"#;

    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(selected, vec!["rust-unwrap:2", "rust-unwrap:3"]);
}

#[test]
fn preserves_simple_rule_line_boundaries_and_grouping_with_crlf_and_unicode() {
    let source = [
        "fn execute() {",
        "    consume(left.unwrap(), right.unwrap());",
        "    value.unwrap",
        "        ();",
        "    value.expect\u{00a0}(\"missing\");",
        "    value.expect",
        "        (\"missing\");",
        "    panic!",
        "        (\"failed\");",
        "    dbg!\t(input);",
        "    todo!\u{2028}(\"unfinished\");",
        "    std::mem::forget",
        "        (input);",
        "    std::mem::forget \r\t(input);",
        "    panic!(failure);",
        "}",
    ]
    .join("\r\n");
    let selected = findings(&source)
        .into_iter()
        .map(|finding| format!("{}:{}", finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            "rust-unwrap:2",
            "rust-expect:5",
            "rust-panic-macro:15",
            "rust-mem-forget:14",
            "rust-dbg-macro:10",
            "rust-todo-macro:11",
        ]
    );
}

#[test]
fn honors_documented_panic_contracts_without_leaking_to_other_functions() {
    let source = r#"/// # Panics
/// If the caller provides an unknown field or invalid index.
fn new_unchecked(
    field: &str,
) -> Self {
    info.index_of(field).expect("Field name should exist");
    field.parse().expect("Field name should be a valid tuple index");
    values.get(index).unwrap();
    fn nested() { external.unwrap(); }
    value.unwrap();
}
fn external() {
    let documentation = "/// # Panics";
    value.unwrap();
}
/// An ordinary function, not a panic contract.
fn sibling() { value.expect("always present by construction"); }
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 9),
            ("rust-unwrap".to_owned(), 14),
            ("rust-expect".to_owned(), 17),
        ]
    );
}

#[test]
fn honors_literal_doc_attributes_without_leaking_panic_policy() {
    let source = r##"macro_rules! taskpool {
    () => {
        #[doc = concat!("Gets the global instance.")]
        #[doc = ""]
        #[doc = " # Panics"]
        #[doc = " Panics if the global instance has not been initialized yet."]
        #[cfg_attr(
            target_arch = "wasm32",
            expect(unused_mut, reason = "not mutated on this target")
        )]
        pub fn get() {
            value.expect("initialize the pool first");
            value.unwrap();
            panic!("pool not initialized");
            fn nested() { value.expect("required"); }
        }
        fn sibling() { value.unwrap(); panic!("mismatched values"); }
    };
}"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro"
            )
        })
        .map(|finding| {
            assert_eq!(finding.path, "src/lib.rs");
            (finding.code, finding.line)
        })
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 17),
            ("rust-expect".to_owned(), 15),
            ("rust-panic-macro".to_owned(), 17),
        ]
    );
}

#[test]
fn attaches_panic_docs_across_multiline_attributes_and_qualifiers() {
    let source = r##"/// # Panics
/// If the caller supplies a mismatched value.
#[expect(
    clippy::match_same_arms,
    // This comment belongs to the attribute, not a neighboring function.
    reason = "the variants have different semantics"
)]
#[inline]
pub(crate) unsafe fn checked() {
    value.unwrap();
    panic!("mismatched values");
}
/**
 * # Panics
 * If the global instance is not initialized.
 */
pub async fn initialized() { value.expect("initialize first"); }
#[
    doc = r#" # Panics
If the requested value is missing."#
]
fn raw_documented() { value.unwrap(); }
fn sibling() { value.unwrap(); }
"##;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![("rust-unwrap".to_owned(), 23)]);
}

#[test]
fn rejects_unattached_quoted_and_nonliteral_panic_documentation() {
    let source = r###"#[doc = "# Panics"]
struct DocumentedType;
fn sibling() { value.unwrap(); }
#[deprecated(note = "Panics if the value is missing")]
fn unrelated_attribute() { value.expect("required"); }
#[doc = concat!("# Panics", " if input is invalid")]
fn unresolved_documentation() { panic!("invalid input"); }
// #[doc = "# Panics"]
fn comment() { value.unwrap(); }
const EXAMPLE: &str = r##"#[doc = "# Panics"]
fn quoted() {}"##;
fn quoted_neighbor() { value.unwrap(); }
//// # Panics
fn ordinary_comment() { value.unwrap(); }
/// # Panics
trait Contract { fn required(); }
fn after_trait() { value.unwrap(); }
"###;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "rust-unwrap" | "rust-expect" | "rust-panic-macro"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("rust-unwrap".to_owned(), 3),
            ("rust-unwrap".to_owned(), 9),
            ("rust-unwrap".to_owned(), 12),
            ("rust-unwrap".to_owned(), 14),
            ("rust-unwrap".to_owned(), 17),
            ("rust-expect".to_owned(), 5),
            ("rust-panic-macro".to_owned(), 7),
        ]
    );

    let malformed = "#[doc = \"# Panics\"\nfn runtime() { value.unwrap(); }";
    assert_eq!(
        findings(malformed)
            .into_iter()
            .filter(|finding| finding.code == "rust-unwrap")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn accepts_documented_utf8_reconstruction_but_not_arbitrary_expect_messages() {
    let source = r#"fn reconstruct(bytes: Vec<u8>) {
    String::from_utf8(bytes).expect("masking preserves UTF-8");
    String::from_utf8(self.masked).expect("masked Rust must remain UTF-8");
    String::from_utf8(normalized).expect("normalized source must remain UTF-8");
    String::from_utf8(structured).expect("structured source must remain UTF-8");
    String::from_utf8(stripped).expect("stripped source must remain UTF-8");
    String::from_utf8(input).expect("input is always valid UTF-8");
    String::from_utf8(input).expect("invalid UTF-8 data");
    read_network().expect("masking preserves UTF-8");
    dynamic.expect("always present by construction");
    (String::from_utf8(mask).expect("mask preserves UTF-8"), dynamic.expect("failure"));
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-expect")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![7, 8, 9, 10, 11]);
}

#[test]
fn attaches_invariant_comments_to_multiline_panic_expressions() {
    for source in [
        "fn domain() {\n// The non-emptiness invariant guarantees success.\nInterval::new(0.0, self.length())\n    .expect(\"invalid curve\");\n}",
        "fn domain() {\n/* The constructor guarantees this invariant.\n   The collection cannot be empty. */\nself.values\n    .first()\n    .unwrap();\n}",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
            .collect::<Vec<_>>();
        assert!(selected.is_empty(), "{source}");
    }
    for source in [
        "fn f() {\n// The invariant covers this operation only.\ncomplete();\nvalue\n    .unwrap();\n}",
        "fn f() {\n// The invariant covers this nested operation only.\nif ready { complete(); }\nvalue\n    .unwrap();\n}",
        "fn f() {\nlet example = \"// The invariant guarantees success.\";\nvalue\n    .unwrap();\n}",
        "fn f() {\n// The call may fail on invalid input.\nvalue\n    .expect(\"value\");\n}",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{source}");
        assert_eq!(selected[0].path, "src/lib.rs");
        assert_eq!(selected[0].confidence, "high");
        assert!(selected[0].related_files.is_empty());
        let offset = source.rfind('.').unwrap();
        assert_eq!(selected[0].line, source[..offset].lines().count());
    }
}

#[test]
fn regex_concat_requires_only_literal_parts() {
    let source = r###"fn patterns(input: &str) {
    Regex::new(concat!(
        r#"^(a,b)"#,
        "xyz$",
    )).unwrap();
    Regex::new(concat!("one", "two")).expect("pattern");
    Regex::new(concat!("^", env!("PATTERN"))).unwrap();
    Regex::new(concat!("a", "b").replace("b", input).as_str()).unwrap();
    Regex::new(input).expect("pattern");
}"###;
    let lines = findings(source)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [7, 8, 9]);
}
