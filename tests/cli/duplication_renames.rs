use super::*;

#[test]
fn duplication_matches_consistent_renames_only_in_normalized_modes() {
    let root = TempDirectory::new("renamed-operations");
    let source = r#"pub fn submit(input: Request) -> bool {
    if input.active && input.limit > 0 {
        let checked = normalize(input);
        validate(checked);
        persist(checked);
        audit("input");
        return true;
    }
    false
}
"#;
    let renamed = source
        .replace("input", "order")
        .replace("checked", "result")
        .replace("\"order\"", "\"input\"");
    root.write("src/a.rs", source.as_bytes());
    root.write("src/b.rs", renamed.as_bytes());
    let findings = || {
        let output = run_duplication(
            &root.path,
            &[
                "--only",
                "near-duplicate-function",
                "--no-cache",
                "--format",
                "json",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["findings"].as_array().unwrap().clone()
    };
    assert!(findings().is_empty());
    for mode in ["semantic", "normalized"] {
        root.write(
            "code-buster.toml",
            format!("[analysis]\nduplication_mode = \"{mode}\"\n").as_bytes(),
        );
        let pair = findings();
        assert_eq!(pair.len(), 1);
        assert_eq!(pair[0]["code"], "near-duplicate-function");
        assert_eq!(pair[0]["path"], "src/a.rs");
        assert_eq!(pair[0]["line"], 1);
        assert_eq!(pair[0]["related_files"][0], "src/b.rs:1-10");
        assert!(pair[0]["message"].as_str().unwrap().contains("renaming"));
    }
    for variant in [
        source.to_owned(),
        renamed.replace("0 {", "1 {"),
        renamed.replace("\"input\"", "\"order\""),
        renamed.replace("persist(result)", "persist(order)"),
        renamed.replace("order: Request", "order: Other"),
    ] {
        root.write("src/b.rs", variant.as_bytes());
        assert!(findings().is_empty(), "{variant}");
    }
}

#[test]
fn duplication_groups_only_consistent_validation_receivers() {
    let root = TempDirectory::new("validation-receivers");
    let guard = "if (item.active && item.verified && item.limit > 0) {\n  accept();\n}\n";
    let first = guard.replace("item", "user");
    let second = guard.replace("item", "order");
    let review = |last: &str| {
        let source = format!("/*\n{guard}*/\nconst demo = `\n{guard}`;\n{first}{second}{last}");
        root.write("src/check.ts", source.as_bytes());
        let output = run_root_command(
            "review",
            &root.path,
            &[
                "--only",
                "repeated-condition",
                "--advisory",
                "--verbose",
                "--no-cache",
                "--format",
                "json",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        report["findings"].as_array().unwrap().clone()
    };
    let findings = review(guard);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["code"], "repeated-condition");
    assert_eq!(findings[0]["line"], 11);
    assert_eq!(
        findings[0]["related_files"],
        serde_json::json!(["src/check.ts:14", "src/check.ts:17"])
    );
    for variant in [
        guard.replace("item.verified", "user.verified"),
        guard.replace("> 0", "> 1"),
        guard.replace("&&", "||"),
        guard.replace("active", "enabled"),
    ] {
        assert!(review(&variant).is_empty(), "{variant}");
    }
}

#[test]
fn dart_duplication_uses_source_locations_before_whitespace_normalization() {
    let root = TempDirectory::new("dart-renamed-operations");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    let source = r#"bool check(Request item) {
  if (item.active && item.limit > 0) {
    validate(item);
    process(item);
    save(item);
    return true;
  }
  return false;
}
"#;
    root.write("lib/first.dart", source.as_bytes());
    root.write(
        "lib/second.dart",
        source.replace("item", "request").as_bytes(),
    );
    let short = "/// A documented getter.\n/// More text.\nint get count {\n  if (cache != null) return cache;\n  if (!ready) return 0;\n  cache = parse(value);\n  return cache;\n}\n";
    root.write("lib/count.dart", short.as_bytes());
    root.write(
        "lib/total.dart",
        short.replace("parse(value)", "convert(value)").as_bytes(),
    );
    let output = run_root_command(
        "review",
        &root.path,
        &[
            "--only",
            "near-duplicate-function",
            "--no-cache",
            "--format",
            "json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["actionableFindingCount"], 1);
    assert_eq!(
        report["findings"][0]["related_files"][0],
        "lib/second.dart:1-9"
    );
}

#[test]
fn duplication_links_every_copy_once_beyond_the_old_location_limit() {
    let root = TempDirectory::new("many-duplicates");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    let source = (0..120).map(|i|format!("pub fn handle_{i}(item: Request) {{\n    if item.ready {{\n        validate(item);\n        update(item);\n        persist(item);\n    }}\n}}\n")).collect::<String>();
    root.write("src/lib.rs", source.as_bytes());
    let output = run_duplication(
        &root.path,
        &[
            "--only",
            "near-duplicate-function",
            "--no-cache",
            "--format",
            "json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["actionableFindingCount"], 1);
    let links = report["findings"][0]["related_files"].as_array().unwrap();
    assert_eq!(links.len(), 119);
    assert_eq!(links[0], "src/lib.rs:8-14");
    assert_eq!(links[118], "src/lib.rs:834-840");
}

#[test]
fn duplication_requires_a_direct_match_for_each_link() {
    let root = TempDirectory::new("nontransitive-duplicates");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    for (name, count) in [("a", 0), ("b", 5), ("c", 10)] {
        let mut source = format!("pub fn {name}(item: Request) {{\n");
        for i in 0..10 {
            source.push_str(if i < count {
                "    changed(item);\n"
            } else {
                "    original(item);\n"
            });
        }
        source.push_str("}\n");
        root.write(&format!("src/{name}.rs"), source.as_bytes());
    }
    let output = run_duplication(
        &root.path,
        &[
            "--only",
            "near-duplicate-function",
            "--no-cache",
            "--format",
            "json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let groups = &report["findings"];
    assert_eq!(report["actionableFindingCount"], 2, "{groups}");
    assert_eq!(groups[0]["path"], "src/a.rs");
    assert_eq!(
        groups[0]["related_files"],
        serde_json::json!(["src/b.rs:1-12"])
    );
    assert_eq!(groups[1]["path"], "src/b.rs");
    assert_eq!(
        groups[1]["related_files"],
        serde_json::json!(["src/c.rs:1-12"])
    );
}

#[test]
fn duplication_requires_shared_behavior_beyond_a_fallback_or_stub() {
    let root = TempDirectory::new("near-duplicate-behavior");
    let wrapper = "function NAME(value) {\n  try {\n    return CALL(value);\n  } catch {\n    return null;\n  }\n}\n";
    for ext in ["ts", "js"] {
        for (name, call) in [
            ("a", "storage.read"),
            ("b", "paths.resolve"),
            ("c", "paths.resolve"),
        ] {
            let source = wrapper.replace("NAME", name).replace("CALL", call);
            let source = if ext == "js" {
                source.replace(
                    "(value);",
                    "(\n      value, /* ignored() */ \"fallback()\"\n    );",
                )
            } else {
                source
            };
            root.write(&format!("src/{name}.{ext}"), source.as_bytes());
        }
    }
    let signature = "def NAME(\n    request: Request,\n    context: Context,\n    target: Target,\n    options: Options,\n    active: bool,\n) -> Response:";
    for (name, body) in [
        ("a", " ..."),
        ("b", "\n    pass # placeholder"),
        (
            "c",
            "\n    \"\"\"Contract.\"\"\"\n    raise NotImplementedError()",
        ),
        ("d", "\n    return submit(request, target)"),
        ("e", "\n    return submit(request, target)"),
    ] {
        root.write(
            &format!("src/{name}.py"),
            (signature.replace("NAME", name) + body).as_bytes(),
        );
    }
    for mode in ["normalized", "semantic"] {
        root.write(
            "code-buster.toml",
            format!("[analysis]\nduplication_mode = \"{mode}\"\n").as_bytes(),
        );
        let output = run_duplication(
            &root.path,
            &[
                "--only",
                "near-duplicate-function",
                "--no-cache",
                "--format=json",
            ],
        );
        assert!(output.status.success(), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let groups = report["findings"].as_array().unwrap();
        assert_eq!(groups.len(), 3, "{groups:?}");
        for (path, link) in [
            ("b.js", "c.js:1-9"),
            ("b.ts", "c.ts:1-7"),
            ("d.py", "e.py:1-8"),
        ] {
            let group = groups
                .iter()
                .find(|g| g["path"] == format!("src/{path}"))
                .unwrap_or_else(|| panic!("{groups:?}"));
            assert_eq!(group["line"], 1);
            assert_eq!(group["code"], "near-duplicate-function");
            assert_eq!(group["confidence"], "high");
            assert_eq!(
                group["related_files"],
                serde_json::json!([format!("src/{link}")])
            );
        }
    }
}

#[test]
fn guarded_callbacks_need_more_than_a_shared_property_check() {
    let root = TempDirectory::new("guarded-callbacks");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    for extension in ["js", "tsx"] {
        for (file, property, operation) in [
            (
                "a",
                "current",
                "resize(previous => {\n      return previous + item.width;\n    })",
            ),
            ("b", "current", "publish(item)"),
            ("c", "selected", "publish(item)"),
        ] {
            let source = format!(
                "listen(() => {{\n  const item = box.{property};\n\n  if (item) {{\n    {operation};\n  }}\n}});\n"
            );
            root.write(&format!("src/{file}.{extension}"), source.as_bytes());
        }
    }
    let output = run_duplication(
        &root.path,
        &[
            "--only",
            "near-duplicate-function",
            "--no-cache",
            "--format=json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let groups = report["findings"].as_array().unwrap();
    assert_eq!(groups.len(), 2, "{groups:?}");
    for extension in ["js", "tsx"] {
        let group = groups
            .iter()
            .find(|g| g["path"] == format!("src/b.{extension}"))
            .unwrap_or_else(|| panic!("{groups:?}"));
        assert_eq!(group["code"], "near-duplicate-function");
        assert_eq!(group["line"], 1);
        assert_eq!(group["confidence"], "high");
        assert_eq!(
            group["related_files"],
            serde_json::json!([format!("src/c.{extension}:1-7")])
        );
    }
}

#[test]
fn python_near_duplicates_ignore_trailing_blank_lines() {
    let root = TempDirectory::new("python-function-spacing");
    for (mode, newline) in [("normalized", "\n"), ("semantic", "\r\n")] {
        root.write(
            "code-buster.toml",
            format!("[analysis]\nduplication_mode = \"{mode}\"\n").as_bytes(),
        );
        for (extra, expected) in [("", 0), ("    audit(result)\n", 1)] {
            for (file, call) in [("first", "prepare"), ("second", "convert")] {
                let code = format!(
                    "def submit(item):\n    result = {call}(item.value)\n    validate(result)\n    save(result)\n    notify(result)\n{extra}    return result\n  \n\n"
                );
                root.write(
                    &format!("src/{file}.py"),
                    code.replace('\n', newline).as_bytes(),
                );
            }
            let output = run_duplication(
                &root.path,
                &[
                    "--only",
                    "near-duplicate-function",
                    "--no-cache",
                    "--format=json",
                ],
            );
            assert!(output.status.success(), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(
                report["findings"].as_array().unwrap().len(),
                expected,
                "{mode}"
            );
        }
    }
}

#[test]
fn semantic_contracts_distinguish_mapping_lookups_and_prose_from_calls_and_queries() {
    let root = TempDirectory::new("semantic-contract-context");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"semantic\"\n",
    );
    for (name, receiver, setup) in [
        ("first", "client", ""),
        ("second", "self.session", "    prepare()\n"),
    ] {
        let code = format!(
            r#"def load(fields):
{setup}    title = fields.get("/Title")
    label = "Select a value to insert into the form"
    help_text = "Choose an item to delete from the list"
    example = 'client.get("/example")'
    db.execute("INSERT INTO jobs (id) VALUES (?)")
    db.execute("DELETE FROM jobs WHERE done = 1")
    return {receiver}.get("/jobs")
"#
        );
        root.write(&format!("src/{name}.py"), code.as_bytes());
    }
    let contracts = semantic_contract_messages(&root.path);
    assert_eq!(contracts.len(), 3, "{contracts:?}");
    for expected in ["HTTP GET /jobs", "SQL insert on jobs", "SQL delete on jobs"] {
        assert!(
            contracts.iter().any(|message| message.contains(expected)),
            "{contracts:?}"
        );
    }
}

fn semantic_contract_messages(path: &std::path::Path) -> Vec<String> {
    let output = run_duplication(
        path,
        &[
            "--only",
            "parallel-contract-implementation",
            "--advisory",
            "--no-cache",
            "--format=json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["message"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn semantic_routes_include_literal_go_group_prefixes() {
    let root = TempDirectory::new("semantic-route-groups");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"semantic\"\n",
    );
    for (file, prefix, setup) in [
        ("first", "/jobs", ""),
        ("second", "/logs", "    initLogs()\n"),
        ("third", "/jobs", "    initJobs()\n"),
    ] {
        let code = format!(
            r#"package routes
func register(router Router) {{
{setup}    sub := router.Group("{prefix}").Bind(auth)
    sub.GET("/{{id}}", view)
}}
"#
        );
        root.write(&format!("src/{file}.go"), code.as_bytes());
    }
    let contracts = semantic_contract_messages(&root.path);
    assert_eq!(contracts.len(), 1, "{contracts:?}");
    assert!(
        contracts[0].starts_with("2 functions independently implement HTTP GET /jobs/{id}"),
        "{contracts:?}"
    );
}

#[test]
fn nested_python_contract_locations_belong_to_the_inner_function() {
    let root = TempDirectory::new("nested-contracts");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"semantic\"\n",
    );
    root.write("src/a.py", b"def start(db):\n    def clear():\n        db.execute('DELETE FROM jobs')\n    return clear\n");
    root.write(
        "src/b.py",
        b"def reset(db):\n    log()\n    db.execute('DELETE FROM jobs')\n",
    );
    let contracts = semantic_contract_messages(&root.path);
    assert_eq!(contracts.len(), 1);
    assert!(
        contracts[0].starts_with("2 functions independently implement SQL delete on jobs"),
        "{contracts:?}"
    );
}

#[test]
fn python_docstrings_do_not_supply_duplicate_lines_or_similarity_tokens() {
    let root = TempDirectory::new("documented-functions");
    let docs = "    r\"\"\"Describe (the operation).\n    A second line.\n    A third line.\n    \"\"\"  # Notes\n";
    for (mode, newline) in [("normalized", "\n"), ("semantic", "\r\n")] {
        root.write(
            "code-buster.toml",
            format!("[analysis]\nduplication_mode = \"{mode}\"\n").as_bytes(),
        );
        let compare = |first: &str, second: &str, extra: &str| {
            for (file, call, doc) in [("first", "prepare", first), ("second", "convert", second)] {
                let code = format!(
                    "def submit(item):\n{doc}    result = {call}(item.value)\n    validate(result)\n    save(result)\n    notify(result)\n{extra}    return result"
                );
                root.write(
                    &format!("src/{file}.py"),
                    code.replace('\n', newline).as_bytes(),
                );
            }
            let output = run_duplication(
                &root.path,
                &[
                    "--only",
                    "near-duplicate-function",
                    "--no-cache",
                    "--format=json",
                ],
            );
            assert!(output.status.success(), "{output:?}");
            let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
            report["findings"].as_array().unwrap().clone()
        };
        assert!(compare(docs, docs, "").is_empty(), "{mode}");
        let extra = "    audit(result)\n";
        let plain = compare("", "", extra);
        let documented = compare(docs, "    'Short description.'\n", extra);
        assert_eq!(plain.len(), 1);
        assert_eq!(documented.len(), 1);
        assert_eq!(documented[0]["message"], plain[0]["message"]);
        assert_eq!(documented[0]["end_line"], 11);
        assert_eq!(documented[0]["related_files"][0], "src/second.py:1-8");
    }
}

fn near_matches(path: &std::path::Path) -> Vec<serde_json::Value> {
    let output = run_duplication(
        path,
        &[
            "--only",
            "near-duplicate-function",
            "--no-cache",
            "--format=json",
        ],
    );
    assert!(output.status.success(), "{output:?}");
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    report["findings"].as_array().unwrap().clone()
}

#[test]
fn comments_do_not_pad_short_handlers_or_change_similarity() {
    for (ext, signature) in [
        ("js", "function submit(item)"),
        ("ts", "function submit(item: Item)"),
        ("java", "public void submit(Item item)"),
    ] {
        let root = TempDirectory::new("commented-handlers");
        for (mode, newline) in [("normalized", "\n"), ("semantic", "\r\n")] {
            root.write(
                "code-buster.toml",
                format!("[analysis]\nduplication_mode = \"{mode}\"\n").as_bytes(),
            );
            let pair = |comments: &str, extra: &str| {
                for (file, call) in [("a", "save"), ("b", "publish")] {
                    let source = format!(
                        "{signature} {{\n{comments}  validate(item.value);\n  log(\"https://site/*\");\n  {call}(item.value);\n{extra}  finish(item);\n}}"
                    );
                    root.write(
                        &format!("src/{file}.{ext}"),
                        source.replace('\n', newline).as_bytes(),
                    );
                }
                near_matches(&root.path)
            };
            let comments = "  // résumé: verify item\n  /* check {\n     then submit } */\n";
            assert!(pair(comments, "").is_empty(), "{ext} {mode}");
            let extra = "  audit(item);\n";
            let plain = pair("", extra);
            let documented = pair(comments, extra);
            assert_eq!(plain.len(), 1, "{ext}");
            assert_eq!(documented.len(), 1, "{ext}");
            assert_eq!(plain[0]["message"], documented[0]["message"]);
            assert_eq!(documented[0]["end_line"], 10);
        }
    }
}

#[test]
fn java_empty_overrides_are_not_duplicate_behavior() {
    let root = TempDirectory::new("empty-java-callbacks");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    for (body, expected) in [
        ("", 0),
        ("        audit(event);\n        send(event);\n", 1),
    ] {
        for (file, modifiers) in [("a", "static final"), ("b", "final")] {
            let code = format!(
                "  {modifiers} Listener listener = new Listener() {{\n    @Override\n    public void onStart(Event event) {{\n{body}    }}\n\n    @java.lang.Override\n    public void onStop(Event event) {{\n        // intentionally empty\n    }}\n  }};"
            );
            root.write(&format!("src/{file}.java"), code.as_bytes());
        }
        let hits = near_matches(&root.path);
        assert_eq!(hits.len(), expected, "{hits:?}");
    }
}

#[test]
fn java_literal_concatenation_does_not_supply_duplicate_operations() {
    let root = TempDirectory::new("java-literal-joins");
    root.write(
        "code-buster.toml",
        b"[analysis]\nduplication_mode = \"normalized\"\n",
    );
    for (term, expected) in [(r#""more""#, 0), ("read(input)", 1)] {
        for (file, method) in [("a", "first"), ("b", "second")] {
            let code = format!(
                "public String {method}(String input) {{\n    return wrap(\n        \"{file}\"\n{}    );\n}}",
                format!("        + {term}\n").repeat(8)
            );
            root.write(&format!("src/{file}.java"), code.as_bytes());
        }
        let hits = near_matches(&root.path);
        assert_eq!(hits.len(), expected, "{hits:?}");
    }
}
