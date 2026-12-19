use super::*;

fn findings(source: &str) -> Vec<Finding> {
    super::super::analyze(&BTreeMap::from([(
        "src/output.rs".to_owned(),
        source.to_owned(),
    )]))
    .into_iter()
    .filter(|finding| finding.code == RULE)
    .collect()
}

#[test]
fn groups_direct_small_writes_by_loop_and_writer_with_stable_advisory_data() {
    let source = r#"use std::{fs::File, io::Write};
fn save(mut file: File, mut other: File, bytes: &[u8]) -> std::io::Result<()> {
    for &byte in bytes {
        file.write_all(bytes)?;
        file.write_all(&[byte])?;
        file.write_all(b"\n")?;
        writeln!(file)?;
        other.write_all(&[0u8, 1, b'\n'])?;
    }
    for _ in 0..10 { file.write_all(b"tail")?; }
    Ok(())
}"#;
    let reported = findings(source);
    assert_eq!(reported.len(), 3);
    assert_eq!(
        reported
            .iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [5, 8, 10]
    );
    for finding in reported {
        assert_eq!(finding.path, "src/output.rs");
        assert_eq!(finding.confidence, "high");
        assert_eq!(finding.severity, Severity::Info);
        assert!(finding.related_files.is_empty());
    }
}
#[test]
fn fixed_array_size_does_not_depend_on_element_expression_shape() {
    for payload in [
        "&[*byte]",
        "&[bytes[index]]",
        "&[make_byte()]",
        "&[b';']",
        "&[{ record(); *byte }, b',']",
        "&[b';'; 4]",
    ] {
        let source = format!(
            "use std::fs::File; fn save(file: &mut File, bytes: &[u8]) {{ for byte in bytes {{ file.write_all({payload})?; }} }}"
        );
        assert_eq!(findings(&source).len(), 1, "{payload}");
    }
}

#[test]
fn recognizes_extracted_standard_constructors_aliases_and_multiline_formats() {
    for source in [
        r#"use std::fs::File; fn save() { let mut file = File::create("out")?; for item in items { file.write_all(b"ok")?; } }"#,
        r#"use std::{fs::{File as DiskFile}, io::Write}; fn save() { let mut file = DiskFile::open("out").unwrap(); while ready { file.write_all(&[0; 32])?; } }"#,
        r#"use std::fs as disk; fn save() { let mut file = disk::File::create_new("out").expect("new output"); loop { writeln!(file, "{}", item)?; } }"#,
        r#"use std as standard; fn save() { let mut file = standard::fs::File::create("out")?; for item in items { writeln!(&mut file, "{item}")?; } }"#,
        r#"fn save(file: &mut ::std::fs::File) { for item in items {
            std::writeln! (
                &mut file,
                "item: {}",
                item
            )?;
        } }"#,
        r##"fn save<'a>(file: &'a mut std::fs::File) { for item in items { file.write_all(br#"ok"#)?; } }"##,
    ] {
        assert_eq!(findings(source).len(), 1, "{source}");
    }
}

#[test]
fn requires_standard_file_evidence_not_a_writer_trait_or_a_name() {
    for source in [
        r#"fn save(mut file: impl std::io::Write) { for byte in bytes { file.write_all(&[byte])?; } }"#,
        r#"fn save(file: &mut dyn std::io::Write) { for item in items { writeln!(file, "{item}")?; } }"#,
        r#"fn save() { let mut file = Vec::new(); for byte in bytes { file.write_all(&[byte])?; } }"#,
        r#"fn save() { let mut file = String::new(); for item in items { writeln!(file, "{item}")?; } }"#,
        r#"fn save(file: &mut std::io::BufWriter<std::fs::File>) { for item in items { writeln!(file, "{item}")?; } }"#,
        r#"fn save() { let mut file = std::io::BufWriter::new(std::fs::File::create("out")?); for byte in bytes { file.write_all(&[byte])?; } }"#,
        r#"struct File; fn save() { let mut file = File::create("out")?; for byte in bytes { file.write_all(&[byte])?; } }"#,
        r#"use other::File; fn save(file: &mut File) { for item in items { writeln!(file, "{item}")?; } }"#,
        r#"use std::fs::File; fn save<File: OtherFile>() { let mut file = File::create("out")?; for byte in bytes { file.write_all(&[byte])?; } }"#,
        r#"mod std { pub mod fs { pub struct File; } } fn save(file: &mut std::fs::File) { for item in items { writeln!(file, "{item}")?; } }"#,
        r#"fn save() { let mut file = create_file(); for item in items { writeln!(file, "{item}")?; } }"#,
        r#"fn save() { let mut file = std::fs::File::create("out"); for byte in bytes { file.write_all(&[byte])?; } }"#,
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
}

#[test]
fn rejects_dynamic_bulk_and_large_writes_but_accepts_small_fixed_arrays() {
    for payload in [
        "buffer",
        "&buffer",
        "&buffer[..]",
        "&[0; 65]",
        "&[0; count]",
        "&[]",
        "make_buffer()",
        "include_bytes!(\"data\")",
        "text.as_bytes()",
    ] {
        let source = format!(
            "fn save(file: &mut std::fs::File) {{ for _ in items {{ file.write_all({payload})?; }} }}"
        );
        assert!(findings(&source).is_empty(), "{payload}");
    }
    let large = format!(
        "fn save(file: &mut std::fs::File) {{ for _ in items {{ file.write_all(b\"{}\")?; }} }}",
        "a".repeat(65)
    );
    assert!(findings(&large).is_empty());
    assert_eq!(
        findings(
            "fn save(file: &mut std::fs::File) { for _ in items { file.write_all(&[0; 64])?; } }"
        )
        .len(),
        1
    );
}

#[test]
fn rejects_shadowed_bindings_reassignment_and_unknown_mutable_borrows() {
    for body in [
        "let mut file = Vec::new(); file.write_all(&[0])?;",
        "let (mut file, _) = pair; file.write_all(&[0])?;",
        "for mut file in buffers { file.write_all(&[0])?; }",
        "if let Some(mut file) = source { file.write_all(&[0])?; }",
        "match source { Some(mut file) => { file.write_all(&[0])?; }, _ => {} }",
        "file = acquire(); file.write_all(&[0])?;",
        "file.write_all(&[0])?; file = acquire();",
        "adapt(&mut file); file.write_all(&[0])?;",
        "file.write_all(&[0])?; adapt(&mut file);",
        "other.file.write_all(&[0])?;",
    ] {
        let source =
            format!("fn save(mut file: std::fs::File) {{ for item in items {{ {body} }} }}");
        assert!(findings(&source).is_empty(), "{body}");
    }
}

#[test]
fn restores_outer_binding_after_an_inner_block_and_avoids_nested_loop_duplicates() {
    let source = r#"fn save(file: &mut std::fs::File) {
        for item in items {
            { let mut file = Vec::new(); file.write_all(&[0])?; }
            file.write_all(&[1])?;
            for nested in item { file.write_all(&[nested])?; file.write_all(b"\n")?; }
        }
    }"#;
    assert_eq!(findings(source).len(), 2);
}

#[test]
fn excludes_deferred_closures_async_blocks_and_nested_function_bodies() {
    for body in [
        "let deferred = || { file.write_all(&[0])?; };",
        "let deferred = move || file.write_all(&[0]);",
        "let deferred = |file: std::fs::File| { file.write_all(&[0])?; };",
        "let deferred = async move { file.write_all(&[0])?; };",
        "fn deferred(file: &mut std::fs::File) { file.write_all(&[0])?; }",
    ] {
        let source = format!("fn save(file: &mut std::fs::File) {{ for _ in items {{ {body} }} }}");
        assert!(findings(&source).is_empty(), "{body}");
    }
    assert_eq!(
        findings(
            "async fn save(file: &mut std::fs::File) { for _ in items { file.write_all(&[0])?; } }"
        )
        .len(),
        1
    );
    assert_eq!(findings("fn outer() { fn save(file: &mut std::fs::File) { for _ in items { file.write_all(&[0])?; } } }").len(), 1);
}

#[test]
fn honors_explicit_iteration_visibility_and_durability_boundaries() {
    for boundary in ["flush", "sync_all", "sync_data"] {
        for body in [
            format!("file.write_all(&[0])?; file.{boundary}()?;"),
            format!("file.{boundary}()?; writeln!(file, \"ready\")?;"),
        ] {
            let source =
                format!("fn save(file: &mut std::fs::File) {{ for _ in items {{ {body} }} }}");
            assert!(findings(&source).is_empty(), "{source}");
        }
        let other = format!(
            "fn save(file: &mut std::fs::File, other: &mut std::fs::File) {{ for _ in items {{ file.write_all(&[0])?; other.{boundary}()?; }} }}"
        );
        assert_eq!(findings(&other).len(), 1);
    }
    let deferred = "fn save(file: &mut std::fs::File) { for _ in items { let deferred = || { file.flush()?; }; file.write_all(&[0])?; } }";
    assert_eq!(findings(deferred).len(), 1);
    let after = "fn save(file: &mut std::fs::File) { for _ in items { file.write_all(&[0])?; } file.flush()?; }";
    assert_eq!(findings(after).len(), 1);
}

#[test]
fn scopes_standard_imports_to_their_lexical_module_or_block() {
    let local = r#"mod output { use std::fs::File as Disk;
        fn save(file: &mut Disk) { for _ in items { file.write_all(&[0])?; } }
    }"#;
    assert_eq!(findings(local).len(), 1);
    let unrelated = r#"mod output { use std::fs::File; }
        fn save() { let mut file = File::create("out")?; for _ in items { file.write_all(&[0])?; } }
    "#;
    assert!(findings(unrelated).is_empty());
    let not_inherited = r#"use std::fs::File; mod output {
        fn save() { let mut file = File::create("out")?; for _ in items { file.write_all(&[0])?; } }
    }"#;
    assert!(findings(not_inherited).is_empty());
    let block = r#"fn save() { use std::fs::File as Disk;
        let mut file = Disk::create("out")?; for _ in items { file.write_all(&[0])?; }
    }"#;
    assert_eq!(findings(block).len(), 1);
}

#[test]
fn sibling_imports_and_declarations_do_not_hide_production_file_writers() {
    for sibling in [
        "#[cfg(test)] mod tests { use std::fs::File; }",
        "mod other { use custom::File; }",
        "mod other { struct File; }",
        "mod other { fn save<File: Custom>() {} }",
        "fn other<File: Custom>() {}",
    ] {
        for header in [
            "fn save(file: &mut File) {",
            "fn save() { let mut file = File::create(\"out\")?;",
        ] {
            let source = format!(
                "use std::fs::File;\n{header}\n    for _ in items {{ file.write_all(b\"ok\")?; }}\n}}\n{sibling}"
            );
            let reported = findings(&source);
            assert_eq!(reported.len(), 1, "{source}");
            assert_eq!(reported[0].code, RULE);
            assert_eq!(reported[0].path, "src/output.rs");
            assert_eq!(reported[0].line, 3);
            assert_eq!(reported[0].confidence, "high");
        }
    }
}

#[test]
fn visible_competing_file_bindings_remain_conservative() {
    for source in [
        r#"use std::fs::File; use custom::File;
fn save(file: &mut File) { for _ in items { file.write_all(b"ok")?; } }"#,
        r#"use std::fs::File; fn save() { use custom::File;
let mut file = File::create("out")?; for _ in items { file.write_all(b"ok")?; } }"#,
        r#"use std::fs::File; fn save() { struct File;
let mut file = File::create("out")?; for _ in items { file.write_all(b"ok")?; } }"#,
        r#"use std::fs::File; fn save<File: Custom>() {
let mut file = File::create("out")?; for _ in items { file.write_all(b"ok")?; } }"#,
        r#"mod output { use std::fs::File; use custom::{File};
fn save(file: &mut File) { for _ in items { file.write_all(b"ok")?; } } }"#,
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
    let source = r#"use std::fs::File;
fn save() {
    { use custom::File; let file = File::create("custom"); }
    let mut file = File::create("out")?;
    for _ in items { file.write_all(b"ok")?; }
}"#;
    let reported = findings(source);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].line, 5);
}

#[test]
fn generic_shadowing_depends_on_the_referenced_file_path() {
    let reports = |ty| {
        findings(&format!(
            "use std::fs::File;\nfn save<T: Outer<Inner>, File: Custom>(file: &mut {ty}) {{\n    for _ in items {{ file.write_all(b\"ok\")?; }}\n}}"
        ))
    };
    assert!(reports("File").is_empty());
    let reported = reports("std::fs::File");
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].path, "src/output.rs");
    assert_eq!(reported[0].line, 3);
    assert_eq!(reported[0].confidence, "high");
}

#[test]
fn standard_library_members_cannot_rebind_the_standard_crate_root() {
    let reports = |ty| {
        findings(&format!(
            "use ::std::io as std;\nfn save(file: &mut {ty}) {{\n    for _ in items {{ file.write_all(b\"ok\")?; }}\n}}"
        ))
    };
    assert!(reports("std::fs::File").is_empty());
    let reported = reports("::std::fs::File");
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].line, 3);
}

#[test]
fn excludes_comments_strings_and_embedded_test_code() {
    let source = r###"use std::fs::File;
// fn fake(file: &mut File) { for _ in items { file.write_all(&[0])?; } }
const SAMPLE: &str = r#"for _ in items { writeln!(file, "fake")?; }"#;
#[test]
fn fixture(file: &mut File) { for _ in items { file.write_all(&[0])?; } }
#[cfg(test)]
mod tests { fn fixture(file: &mut File) { for _ in items { file.write_all(&[0])?; } } }
fn real(file: &mut File) {
    for _ in items {
        /* file.flush()?; */
        let text = "file.sync_all()?;";
        file.write_all(
            &[ /* small */ 0, 1, b'\n', ]
        )?;
    }
}"###;
    let reported = findings(source);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].line, 12);
}

#[test]
fn rejects_shadowed_format_macros_without_disabling_qualified_std_macro() {
    let source = r#"macro_rules! writeln { ($($t:tt)*) => {} }
fn save(file: &mut std::fs::File) { for _ in items { writeln!(file, "fake"); } }"#;
    assert!(findings(source).is_empty());
    let qualified = source.replace("writeln!(file", "std::writeln!(file");
    assert_eq!(findings(&qualified).len(), 1);
}

#[test]
fn rejects_visible_custom_writeln_import_aliases_and_nested_use_trees() {
    for import in [
        "use crate::discard as writeln;",
        "use crate::{discard as writeln};",
        "use crate::{macros::{discard as writeln}, other};",
        "use crate::macros::{writeln};",
        "use crate::writeln;",
    ] {
        for source in [
            format!(
                "{import}\nfn save(file: &mut std::fs::File) {{ for _ in items {{ writeln!(file, \"ready\"); }} }}"
            ),
            format!(
                "fn save(file: &mut std::fs::File) {{ for _ in items {{ writeln!(file, \"ready\"); }} {import} }}"
            ),
        ] {
            assert!(findings(&source).is_empty(), "{source}");
            let qualified = source.replace("writeln!(file", "std::writeln!(file");
            assert_eq!(findings(&qualified).len(), 1, "{qualified}");
        }
    }
}

#[test]
fn unrelated_macro_imports_do_not_hide_standard_writeln() {
    for declaration in [
        "mod other { use crate::discard as writeln; }",
        "mod other { use crate::{macros::{discard as writeln}}; }",
        "fn other() { use crate::discard as writeln; }",
        "use std::writeln;",
        "use std::{writeln};",
        "// use crate::discard as writeln;",
        r#"const SAMPLE: &str = "use crate::discard as writeln;";"#,
    ] {
        let source = format!(
            "{declaration}\nfn save(file: &mut std::fs::File) {{\n    for _ in items {{ writeln!(file, \"ready\")?; }}\n}}"
        );
        let reported = findings(&source);
        assert_eq!(reported.len(), 1, "{declaration}");
        assert_eq!(reported[0].code, RULE);
        assert_eq!(reported[0].path, "src/output.rs");
        assert_eq!(reported[0].line, 3);
        assert_eq!(reported[0].confidence, "high");
    }
}

#[test]
fn nested_use_groups_preserve_file_and_macro_provenance_without_recursive_walks() {
    for depth in [2, 64, 512] {
        let groups = "{".repeat(depth);
        let closes = "}".repeat(depth);
        let imports =
            format!("use std::{{{groups}fs::{{self as disk, File}}, io::{{Write}}{closes}}};");
        let writer = r#"fn save(file: &mut File) {
    for _ in items { writeln!(file, "ready")?; }
}"#;
        let reported = findings(&format!("{imports}\n{writer}"));
        assert_eq!(reported.len(), 1, "depth {depth}");
        assert_eq!(reported[0].code, RULE);
        assert_eq!(reported[0].path, "src/output.rs");
        assert_eq!(reported[0].line, 3);
        assert_eq!(reported[0].confidence, "high");

        let custom = format!("use crate::{{{groups}discard as writeln{closes}}};");
        assert!(
            findings(&format!("{imports}\n{custom}\n{writer}")).is_empty(),
            "depth {depth}"
        );
        let qualified = writer.replace("writeln!", "std::writeln!");
        assert_eq!(
            findings(&format!("{imports}\n{custom}\n{qualified}")).len(),
            1,
            "depth {depth}"
        );
    }
}

#[test]
fn deeply_nested_irrelevant_imports_do_not_hide_file_writes() {
    let depth = 512;
    let unrelated = format!(
        "use crate::{{{}Thing{}}};",
        "unrelated::{".repeat(depth),
        "}".repeat(depth)
    );
    let source = format!(
        "{unrelated}\nuse std::fs::File;\nfn save(file: &mut File) {{\n    for _ in items {{ file.write_all(b\"ok\")?; }}\n}}"
    );
    let reported = findings(&source);
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].code, RULE);
    assert_eq!(reported[0].path, "src/output.rs");
    assert_eq!(reported[0].line, 4);
    assert_eq!(reported[0].confidence, "high");
}

#[test]
fn shares_existing_loop_performance_duration_and_metadata_contract() {
    let source = "fn save(file: &mut std::fs::File) { for _ in items { file.write_all(&[0])?; } }";
    let sources = BTreeMap::from([("src/output.rs".to_owned(), source.to_owned())]);
    let functions = function_sources::extract(&sources);
    let context = crate::source_analysis_context::SourceAnalysisContext::unmasked(&sources);
    let result = analyze_profiled(&context, &functions, true, Some(RULE));
    assert!(result.findings.iter().any(|finding| finding.code == RULE));
    assert!(
        result
            .rule_durations_microseconds
            .contains_key("rust-loop-performance")
    );
    assert!(!result.rule_durations_microseconds.contains_key(RULE));
    let metadata = rule_catalog::metadata(RULE).unwrap();
    assert_eq!(metadata.default_severity, "info");
}

#[test]
fn excludes_unexpanded_macros_and_files_recreated_each_iteration() {
    for body in [
        "quote! { for _ in items { file.write_all(&[0])?; } };",
        "macro_rules! later { () => { for _ in items { file.write_all(&[0])?; } }; }",
        "for _ in items { let mut file = std::fs::File::create(path)?; file.write_all(&[0])?; }",
    ] {
        let source = format!("fn save(file: &mut std::fs::File) {{ {body} }}");
        assert!(findings(&source).is_empty(), "{body}");
    }
}

#[test]
fn accepts_multiline_imports_fixed_payloads_and_newline_only_formats() {
    let source = r#"use std ::
        fs :: { self as disk };
fn save() {
    let mut file = disk :: File :: create("out")?;
    for _ in items {
        file.write_all(&[
            1, /* literal */ 0xffu8, b'\n',
        ])?;
        writeln! (
            &mut file
        )?;
    }
}"#;
    assert_eq!(findings(source).len(), 1);
}
