use super::*;

#[test]
fn attaches_safety_comments_to_multiline_containing_expressions() {
    let source = r#"fn access() {
    // SAFETY: the row was bounds-checked.
    self.get_column(component_id)
        .map(|column| unsafe { column.get_unchecked(row) });
    /* SAFETY: pointer is valid. */ unsafe { pointer.read(); }
    // SAFETY: applies only to the first call.
    unsafe { first(); }
    unsafe { second(); }
    // SAFETY: an unrelated completed statement is not a rationale.
    consume();
    values.map(|value| unsafe { third(value) });
    let sample = "// SAFETY: not a source comment";
    unsafe { fourth(); }
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![8, 11, 13]);
}

#[test]
fn attaches_safety_rationales_to_fields_match_arms_and_conditions() {
    let source = r#"fn access() {
    let value = Pair {
        // SAFETY: the referenced cell remains uniquely borrowed.
        field: unsafe { cell.read() },
    };
    match status {
        // SAFETY: the row and pointer satisfy the caller contract.
        (Added, _) => unsafe { initialize(); },
        _ => {}
    }
    // SAFETY: only a borrowed backend handle is retrieved.
    if unsafe { device.raw_handle() }.is_some() {}
    // SAFETY: this applies to the copied field only.
    *unsafe { pointer.field() };
    unsafe { undocumented(); }
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![15]);
}

#[test]
fn accepts_fresh_same_owner_roundtrips_and_trait_object_unsizing_only() {
    let source = r#"fn convert() {
    unsafe { Box::from_raw(Box::into_raw(owner)) };
    unsafe { Rc::from_raw(Rc::into_raw(owner) as *const dyn Service) };
    unsafe {
        Arc::from_raw(
            Arc::into_raw(callback) as *const (dyn Fn() + Send + Sync + 'static)
        )
    };
    unsafe { Box::from_raw(Box::into_raw(owner) as *mut dyn Service) };
    unsafe { Box::from_raw(pointer) };
    unsafe { Arc::from_raw(Rc::into_raw(owner) as *const dyn Service) };
    unsafe { Arc::from_raw(Arc::into_raw(owner) as *const Other) };
    unsafe { Arc::from_raw(Arc::into_raw(owner).add(1) as *const dyn Service) };
    unsafe { Arc::from_raw(custom::Arc::into_raw(owner) as *const dyn Service) };
    unsafe { Arc::from_raw(Arc::into_raw(owner).cast::<Other>()) };
    unsafe { Vec::from_raw_parts(pointer, len, capacity) };
    // Arc::from_raw(Arc::into_raw(owner) as *const dyn Service)
    let example = "Box::from_raw(pointer)";
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-raw-ownership-reconstruction")
        .map(|finding| (finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        (10..=16)
            .map(|line| ("src/lib.rs".to_owned(), line, "high".to_owned()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn retains_undocumented_platform_calls_and_quoted_unsafe_review() {
    let source = r#"fn platform(signal: i32) {
    let signame = unsafe { libc::strsignal(signal) };
    if !signame.is_null() {
        let text = unsafe { std::ffi::CStr::from_ptr(signame) };
    }
    quote! { unsafe { emitted_pointer.read() } };
    // SAFETY: returned by the platform API and checked for null above.
    let text = unsafe { std::ffi::CStr::from_ptr(signame) };
    // Perform the platform operation.
    unsafe { windows_call() };
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| (finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        [2, 4, 6, 10].map(|line| ("src/lib.rs".to_owned(), line, "high".to_owned()))
    );
}

#[test]
fn accepts_only_documented_matching_direct_owner_roundtrips() {
    let source = r#"fn convert(owner: Box<Inner>, arc: Arc<Inner>, pointer: *mut Inner) {
    // SAFETY: Wrapper is a transparent wrapper around Inner.
    unsafe { Box::from_raw(Box::into_raw(owner) as *mut Wrapper) };
    // SAFETY: Wrapper is repr(transparent) around Inner.
    unsafe {
        Arc::from_raw(
            Arc::into_raw(arc).cast::<Wrapper>()
        )
    };
    // SAFETY: pointer is valid and ownership is documented elsewhere.
    unsafe { Box::from_raw(pointer) };
    // SAFETY: Wrapper is a transparent wrapper around Inner.
    unsafe { Box::from_raw(Rc::into_raw(rc) as *mut Wrapper) };
    // SAFETY: Wrapper is a transparent wrapper around Inner.
    unsafe { Box::from_raw(Box::into_raw(owner).add(1)) };
    // SAFETY: Wrapper is a transparent wrapper around Inner.
    completed();
    unsafe { Box::from_raw(Box::into_raw(owner).cast()) };
    // SAFETY: Wrapper is a transparent wrapper around Inner.
    unsafe { Vec::from_raw_parts(pointer, len, capacity) };
    unsafe { std::slice::from_raw_parts(pointer, len) };
    custom::Box::from_raw(pointer);
    custom::Arc::from_raw(pointer);
    custom::Slice::from_raw_parts(pointer, len);
    // Box::from_raw(pointer);
    let example = "Box::from_raw(pointer)";
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-raw-ownership-reconstruction")
        .map(|finding| (finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        [11, 13, 15, 18, 20].map(|line| ("src/lib.rs".to_owned(), line, "high".to_owned()))
    );
}

#[test]
fn inherits_unsafe_policy_only_through_unambiguous_declared_modules() {
    let sources = BTreeMap::from([
            ("ffi/lib.rs", r#"#![allow(clippy::undocumented_unsafe_blocks)]
pub mod api;
mod denied;
mod ambiguous;
mod inline { mod unreachable; }
// mod commented;
const EXAMPLE: &str = "mod quoted;";
"#),
            ("ffi/api.rs", "pub mod child;\nfn api() { unsafe { invoke(); } }\n"),
            ("ffi/api/child.rs", "fn child() { unsafe { invoke(); } }\n"),
            ("ffi/denied.rs", "#![deny(clippy::undocumented_unsafe_blocks)]\nmod child;\nfn api() { unsafe { invoke(); } }\n"),
            ("ffi/denied/child.rs", "fn child() { unsafe { invoke(); } }\n"),
            ("ffi/ambiguous.rs", "fn flat() { unsafe { invoke(); } }\n"),
            ("ffi/ambiguous/mod.rs", "fn nested() { unsafe { invoke(); } }\n"),
            ("ffi/unreachable.rs", "fn sibling() { unsafe { invoke(); } }\n"),
            ("ffi/commented.rs", "fn sibling() { unsafe { invoke(); } }\n"),
            ("ffi/quoted.rs", "fn sibling() { unsafe { invoke(); } }\n"),
            ("elsewhere/lib.rs", "fn unrelated() { unsafe { invoke(); } }\n"),
        ]).into_iter().map(|(path, source)| (path.to_owned(), source.to_owned())).collect();
    let selected = analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("elsewhere/lib.rs".to_owned(), 1),
            ("ffi/ambiguous.rs".to_owned(), 1),
            ("ffi/ambiguous/mod.rs".to_owned(), 1),
            ("ffi/commented.rs".to_owned(), 1),
            ("ffi/denied.rs".to_owned(), 3),
            ("ffi/denied/child.rs".to_owned(), 1),
            ("ffi/quoted.rs".to_owned(), 1),
            ("ffi/unreachable.rs".to_owned(), 1),
        ]
    );
}

#[test]
fn does_not_inherit_unsafe_policy_across_custom_or_shared_crate_roots() {
    let sources = BTreeMap::from([
        (
            "custom/lib.rs",
            "#![expect(clippy::undocumented_unsafe_blocks)]\n#[path = \"other.rs\"] mod api;\n",
        ),
        ("custom/api.rs", "fn api() { unsafe { invoke(); } }\n"),
        ("custom/other.rs", "fn other() { unsafe { invoke(); } }\n"),
        (
            "shared/lib.rs",
            "#![allow(clippy::undocumented_unsafe_blocks)]\nmod api;\n",
        ),
        ("shared/main.rs", "mod api;\nfn main() {}\n"),
        ("shared/api.rs", "fn api() { unsafe { invoke(); } }\n"),
    ])
    .into_iter()
    .map(|(path, source)| (path.to_owned(), source.to_owned()))
    .collect();
    let selected = analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| finding.path)
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec!["custom/api.rs", "custom/other.rs", "shared/api.rs"]
    );
}

#[test]
fn keeps_unsafe_function_contracts_separate_from_block_rationales() {
    let source = r#"/// # Safety
/// The pointer must remain valid for this call.
unsafe fn read(pointer: *mut Value) {
    unsafe { pointer.read(); }
}
fn generated() {
    // SAFE: the generated wrapper has the same representation.
    unsafe { convert(); }
    // SAFETY: this expression is never evaluated.
    Wrapper { ..unsafe { pointer.read() } };
    match state {
        // SAFETY: the caller upholds this operation's requirements.
        State::Ready { value, .. } => unsafe { invoke(value) },
        _ => {}
    }
    // SAFETY: an unrelated completed block must not donate its rationale.
    if ready { prepare(); }
    unsafe { undocumented(); }
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![4, 18]);
}

#[test]
fn does_not_mistake_custom_multiline_or_borrowed_raw_apis_for_owners() {
    let source = r#"fn borrow(pointer: *const u8, len: usize) {
    unsafe { custom ::
        Box::from_raw(pointer) };
    unsafe { custom::Slice::from_raw_parts(pointer, len) };
    unsafe { std::slice::from_raw_parts(pointer, len) };
    // SAFETY: The custom transfer is intentional.
    unsafe { ::std::boxed::Box::from_raw(pointer) };
    // SAFETY: pointer is valid, but provenance is not local.
    unsafe { Box::from_raw(pointer) };
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-raw-ownership-reconstruction")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![7, 9]);
}

#[test]
fn deny_and_forbid_prevent_unsafe_allowance_inheritance() {
    let sources = BTreeMap::from([
            ("ffi/lib.rs", "#![allow(clippy::undocumented_unsafe_blocks)]\nmod denied;\nmod forbidden;\n"),
            ("ffi/denied.rs", "#![expect(clippy::undocumented_unsafe_blocks)]\n#[deny(clippy::undocumented_unsafe_blocks)]\nfn api() { unsafe { invoke(); } }\n"),
            ("ffi/forbidden.rs", "#![forbid(clippy::undocumented_unsafe_blocks)]\nfn api() { unsafe { invoke(); } }\n"),
        ]).into_iter().map(|(path, source)| (path.to_owned(), source.to_owned())).collect();
    let selected = analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("ffi/denied.rs".to_owned(), 3),
            ("ffi/forbidden.rs".to_owned(), 2),
        ]
    );
}

#[test]
fn reports_qualified_standard_owner_reconstructions_with_arbitrary_provenance() {
    let source = r#"fn reclaim(pointer: *mut Value) {
    unsafe { std::boxed::Box::from_raw(pointer) };
    unsafe { alloc::boxed::Box::from_raw(pointer) };
    unsafe { ::std::sync::Arc::from_raw(pointer) };
    unsafe { std::vec::Vec::from_raw_parts(pointer, len, capacity) };
    unsafe { alloc::rc::Rc::from_raw(pointer) };
    unsafe { custom::boxed::Box::from_raw(pointer) };
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-raw-ownership-reconstruction")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![2, 3, 4, 5, 6]);
}

#[test]
fn scopes_declared_module_denials_without_disabling_sibling_policy() {
    let sources = BTreeMap::from([
            ("ffi/lib.rs", "#![allow(clippy::undocumented_unsafe_blocks)]\n#[deny(clippy::undocumented_unsafe_blocks)]\nmod denied;\nmod allowed;\n"),
            ("ffi/denied.rs", "mod child;\nfn api() { unsafe { invoke(); } }\n"),
            ("ffi/denied/child.rs", "fn api() { unsafe { invoke(); } }\n"),
            ("ffi/allowed.rs", "#[forbid(clippy::undocumented_unsafe_blocks)]\nmod forbidden;\nmod child;\nfn api() { unsafe { invoke(); } }\n"),
            ("ffi/allowed/forbidden.rs", "fn api() { unsafe { invoke(); } }\n"),
            ("ffi/allowed/child.rs", "fn api() { unsafe { invoke(); } }\n"),
        ]).into_iter().map(|(path, source)| (path.to_owned(), source.to_owned())).collect();
    let selected = analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![
            ("ffi/allowed/forbidden.rs".to_owned(), 1),
            ("ffi/denied.rs".to_owned(), 2),
            ("ffi/denied/child.rs".to_owned(), 1),
        ]
    );
}

#[test]
fn attaches_safety_rationales_to_containing_macro_expressions() {
    for source in [
        "fn emit() {\n// SAFETY: generated fields have the declared offsets and types.\nquote! {{\n    let fields = &[#(#fields),*];\n    Kind::Struct(unsafe { Struct::new(fields) })\n}};\n}",
        "fn emit() {\n// SAFETY: layout and vtable are generated from Self.\nOk(quote! {\n    unsafe impl Typed for Target {\n        const TYPE: Type = { unsafe { Type::new() } };\n    }\n})\n}",
        "fn emit() {\nmatch &implementation {\n    // SAFETY (all cases below): caller guarantees a valid pointer.\n    Custom(callback, span) => quote_spanned! {span=>\n        (|ptr| { unsafe { callback(ptr) } })\n    },\n}\n}",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
            .collect::<Vec<_>>();
        assert!(selected.is_empty(), "{source}");
    }
    for source in [
        "fn emit() {\n// SAFETY: applies to the completed macro only.\nquote! { valid() };\nquote! { unsafe { undocumented() } };\n}",
        "fn emit() {\n// SAFETY: applies to the completed expression only.\ncomplete();\nquote! { unsafe { undocumented() } };\n}",
        "fn emit() {\nlet example = \"// SAFETY: not a real comment\";\nquote! { unsafe { undocumented() } };\n}",
        "/// # Safety\n/// The caller must provide a valid pointer.\nunsafe fn read() {\n    quote! { unsafe { undocumented() } };\n}",
        "fn emit() {\n// SAFETY: a match-level comment is not attached to a nested arm.\nmatch &implementation {\n    Custom(callback, span) => quote_spanned! {span=> unsafe { callback() } },\n}\n}",
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-undocumented-unsafe-block")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 1, "{source}");
        assert_eq!(selected[0].path, "src/lib.rs");
        assert_eq!(selected[0].confidence, "high");
        assert!(selected[0].related_files.is_empty());
        let offset = source.rfind("unsafe {").unwrap();
        assert_eq!(selected[0].line, source[..offset].lines().count());
    }
}
