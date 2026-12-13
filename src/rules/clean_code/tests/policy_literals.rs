use super::*;

#[test]
fn separates_policy_concepts_and_ignores_tests_and_common_literals() {
    let sources = sources(&[
        ("lib/a.dart", "if (size > 30) reject();"),
        ("lib/b.dart", "if (size >= 30) stop();"),
        ("lib/c.dart", "if (width > 30) wrap();"),
        ("lib/d.dart", "if (count > 30) count();"),
        ("lib/e.dart", "if (size > 10) allow();"),
        ("test/a_test.dart", "if (size > 30) test();"),
    ]);
    let context = unchanged(&sources);
    let findings = repeated_policy_literals(&context);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "lib/a.dart");
    assert_eq!(findings[0].related_files, vec!["lib/b.dart".to_owned()]);
}

#[test]
fn policy_literals_do_not_read_numeric_type_suffixes() {
    let sources = sources(&[
        (
            "src/a.rs",
            "let duration = value.parse::<f64>();\nlet retries = value.parse::<u64>();",
        ),
        (
            "src/b.rs",
            "let duration = other.parse::<f64>();\nlet retries = other.parse::<u64>();",
        ),
    ]);
    let context = unchanged(&sources);

    assert!(repeated_policy_literals(&context).is_empty());
}

#[test]
fn ignores_digits_embedded_in_duration_factories_and_policy_identifiers() {
    let sources = sources(&[
        (
            "src/a.rs",
            "fn secs(duration: f32) -> Duration {\n    Duration::from_secs_f32(duration)\n}\nfn limits(config: Config) {\n    let timeout = config.max32;\n    let retries = config.capacity64;\n}",
        ),
        (
            "src/b.rs",
            "fn secs(duration: f64) -> Duration {\n    Duration::from_secs_f64(duration)\n}\nfn limits(config: Config) {\n    let timeout = config.max32;\n    let retries = config.capacity64;\n}",
        ),
    ]);
    let context = unchanged(&sources);

    assert!(repeated_policy_literals(&context).is_empty());
}

#[test]
fn ignores_common_policy_sentinels_and_unit_conversions() {
    let sources = sources(&[
        (
            "lib/a.py",
            "value = max(0.0, value)\nmegabytes = limit / 1024",
        ),
        (
            "lib/b.py",
            "value = max(0.0, value)\nkilobytes = size // 1024",
        ),
    ]);
    let context = unchanged(&sources);

    assert!(repeated_policy_literals(&context).is_empty());
}

#[test]
fn scopes_policy_repetition_and_ignores_python_comments_and_clamp_functions() {
    let sources = sources(&[
        ("api/a.py", "# timeout can consume 50% of the request"),
        ("api/b.py", "# timeout can consume 50% of the response"),
        ("first/settings.py", "if timeout > 30: stop()"),
        ("second/settings.py", "if timeout > 30: stop()"),
        ("math/a.py", "value = min(32, value)"),
        ("math/b.py", "value = min(32, value)"),
    ]);
    let context = unchanged(&sources);

    assert!(repeated_policy_literals(&context).is_empty());
}

#[test]
fn skips_incomplete_policy_declarations_without_changing_valid_findings() {
    let sources = sources(&[
        (
            "lib/a.dart",
            "const timeout =;\nif (size >) reject();\nif (size > 30) reject();",
        ),
        ("lib/b.dart", "if (size >= 30) stop();"),
    ]);
    let context = unchanged(&sources);
    let findings = repeated_policy_literals(&context);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "lib/a.dart");
    assert_eq!(findings[0].line, 3);
    assert_eq!(
        findings[0].message,
        "policy literal `30` for `size` appears 2 times without a shared name"
    );
    assert_eq!(findings[0].related_files, vec!["lib/b.dart".to_owned()]);
}

#[test]
fn preserves_policy_order_when_named_and_comparison_syntax_overlap() {
    let sources = sources(&[
        (
            "lib/a.dart",
            "const timeout = size > 30; if (width > 40) wrap();",
        ),
        (
            "lib/b.dart",
            "const timeout = size > 30; if (width > 40) wrap();",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = repeated_policy_literals(&context);

    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.message.as_str())
            .collect::<Vec<_>>(),
        vec![
            "policy literal `30` for `size` appears 2 times without a shared name",
            "policy literal `40` for `width` appears 2 times without a shared name",
            "policy literal `30` for `timeout` appears 2 times without a shared name",
        ]
    );
}

#[test]
fn separates_policy_units_and_ignores_comments_named_constants_and_arithmetic() {
    let sources = sources(&[
        (
            "src/a.rs",
            "/// threshold of approximately 1e-4\n// timeout = 5000;\n/*\nlet capacity = 64;\n*/\nconst FETCH_TIMEOUT: Duration = Duration::from_secs(30);\nlet duration_ms = duration.as_secs_f64() * 1000.0;\nlet margin = Duration::from_secs(5 * 60);\nlet delay = Duration::from_millis(30);\nlet limit = 32 * scale;\nif size > 40 + offset { stop(); }\nlet retry = Duration::from_secs(45);",
        ),
        (
            "src/b.rs",
            "/// threshold of approximately 1e-4\n// timeout = 5000;\n/*\nlet capacity = 64;\n*/\nconst ICON_TIMEOUT: Duration = Duration::from_secs(30);\nlet duration_ms = duration.as_secs_f64() * 1000.0;\nlet margin = Duration::from_secs(5 * 60);\nlet delay = Duration::from_secs(30);\nlet limit = 32 * scale;\nif size > 40 + offset { stop(); }\nlet retry = Duration::from_secs(45);",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = repeated_policy_literals(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "repeated-policy-literal");
    assert_eq!(findings[0].path, "src/a.rs");
    assert_eq!(findings[0].line, 12);
    assert_eq!(findings[0].confidence, "medium");
    assert_eq!(
        findings[0].message,
        "policy literal `45` for `duration::from_secs` appears 2 times without a shared name"
    );
    assert_eq!(findings[0].related_files, vec!["src/b.rs"]);
}
