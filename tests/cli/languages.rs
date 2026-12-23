#[test]
fn omitted_command_defaults_to_summary() {
    let root = TempDirectory::new("cbr-default-summary");
    root.write("lib/main.dart", b"void main() {}\n");

    let output = run(&["--root", root.path.to_str().unwrap(), "--format", "json"]);

    assert_eq!(output.status.code(), Some(0));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("default command must emit summary JSON");
    assert_eq!(report["command"], "summary");
}

#[test]
fn summary_reports_the_mixed_language_contract() {
    let root = TempDirectory::new("cbr-mixed-language");
    root.write(
        "code-buster.toml",
        b"languages = [\"dart\", \"python\", \"typescript\", \"cpp\", \"sql\", \"wren\"]\n\
          [files]\n\
          entry_points = [\"lib/main.dart\", \"python/main.py\", \"web/main.ts\", \"native/main.cpp\", \"wren/main.wren\"]\n\
          [rules]\n\
          enabled_groups = [\"core\", \"nim-style\", \"sql\"]\n\
          [rules.severity]\n\
          dart-print = \"info\"\n\
          py-requests-timeout = \"warn\"\n\
          ts-console = \"info\"\n\
          cpp-malloc-free = \"warn\"\n\
          sql-delete-without-where = \"warn\"\n\
          wren-number-parse-unchecked = \"info\"\n",
    );
    root.write("db/migrate.sql", b"DELETE FROM expired_sessions;\n");
    root.write("lib/main.dart", b"void main() {\n  print('ready');\n}\n");
    root.write(
        "native/main.cpp",
        b"#include <cstdlib>\nint main() {\n  void* value = malloc(4);\n  free(value);\n  return 0;\n}\n",
    );
    root.write(
        "python/main.py",
        b"import requests\n\ndef load():\n    return requests.get(\"https://example.test\")\n",
    );
    root.write(
        "web/main.ts",
        b"export function start(): void {\n  console.log(\"ready\");\n}\n",
    );
    root.write(
        "wren/main.wren",
        b"class Main {\n  parse(value) {\n    return Num.fromString(value)\n  }\n}\n",
    );

    let output = run_summary(&root.path, &["--format", "json"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding["code"].as_str().unwrap(),
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("sql-delete-without-where", "db/migrate.sql", 1, 1),
            ("dart-print", "lib/main.dart", 2, 2),
            ("cpp-malloc-free", "native/main.cpp", 3, 0),
            ("cpp-malloc-free", "native/main.cpp", 4, 0),
            ("py-requests-timeout", "python/main.py", 4, 4),
            ("ts-console", "web/main.ts", 2, 2),
            ("wren-number-parse-unchecked", "wren/main.wren", 3, 3,),
        ]
    );
    let python = findings
        .iter()
        .find(|finding| finding["code"] == "py-requests-timeout")
        .unwrap();
    assert_eq!(python["security_kind"], "hotspot");
}

#[test]
fn summary_reports_complete_wren_and_sql_rule_families() {
    let root = TempDirectory::new("cbr-wren-sql");
    root.write(
        "code-buster.toml",
        b"languages = [\"wren\", \"postgresql\"]\n[files]\nentry_points = [\"wren/main.wren\"]\n",
    );
    root.write(
        "db/migration.sql",
        b"SELECT * FROM users WHERE name LIKE '%bob';\n\
          DELETE FROM sessions;\n\
          UPDATE accounts SET active = false;\n\
          DROP TABLE audit;\n\
          CREATE INDEX idx_users_name ON users(name);\n\
          ALTER TABLE users ADD COLUMN enabled boolean NOT NULL DEFAULT true;\n\
          SELECT id FROM users WHERE id NOT IN (SELECT user_id FROM bans);\n",
    );
    root.write(
        "wren/main.wren",
        b"import \"module\" for A, B, C, D, E, F, G, H, I\n\
          class Main is Base {\n\
            foreign static nativeCall()\n\
            run(fiber) {\n\
              while (true) {\n\
                System.print(\"tick\")\n\
                System.write(\".\")\n\
              }\n\
              fiber.call()\n\
              var value = Num.fromString(input)\n\
              Fiber.abort(\"stop\")\n\
            }\n\
          }\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            (code.starts_with("sql-") || code.starts_with("wren-")).then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["confidence"].as_str().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        vec![
            ("sql-select-star", "db/migration.sql", 1, "low"),
            ("sql-case-sensitive-like", "db/migration.sql", 1, "low"),
            ("sql-leading-wildcard-like", "db/migration.sql", 1, "low"),
            ("sql-delete-without-where", "db/migration.sql", 2, "medium"),
            ("sql-update-without-where", "db/migration.sql", 3, "medium"),
            (
                "sql-drop-table-without-if-exists",
                "db/migration.sql",
                4,
                "low",
            ),
            (
                "sql-create-index-nonconcurrent",
                "db/migration.sql",
                5,
                "low",
            ),
            ("sql-add-not-null-default", "db/migration.sql", 6, "medium",),
            (
                "sql-not-in-subquery-null-risk",
                "db/migration.sql",
                7,
                "low",
            ),
            ("wren-broad-import", "wren/main.wren", 1, "medium"),
            ("wren-inheritance", "wren/main.wren", 2, "medium"),
            ("wren-foreign-boundary", "wren/main.wren", 3, "medium"),
            ("wren-system-print", "wren/main.wren", 6, "medium"),
            ("wren-print-in-loop", "wren/main.wren", 6, "medium"),
            ("wren-print-in-loop", "wren/main.wren", 7, "medium"),
            ("wren-fiber-call", "wren/main.wren", 9, "medium"),
            (
                "wren-number-parse-unchecked",
                "wren/main.wren",
                10,
                "medium",
            ),
            ("wren-fiber-abort", "wren/main.wren", 11, "medium"),
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn summary_reports_complete_cpp_rule_family() {
    let root = TempDirectory::new("cbr-cpp");
    root.write(
        "code-buster.toml",
        b"languages = [\"cpp\"]\n\
          [files]\n\
          entry_points = [\"main.cpp\"]\n\
          [rules]\n\
          enabled_groups = [\"nim-style\"]\n",
    );
    root.write(
        "main.cpp",
        b"using namespace std;\n\
          #define BUFFER_SIZE 4096\n\
          class Interface {\n\
           public:\n\
            virtual void draw();\n\
          };\n\
          void mutate(int& value) {\n\
            int converted = (int)value;\n\
            void* memory = malloc(16);\n\
            strcpy((char*)memory, input);\n\
            memset(&value, 0, sizeof(value));\n\
            auto random = rand();\n\
            auto immutable = const_cast<int*>(source);\n\
            auto raw = reinterpret_cast<char*>(memory);\n\
            Widget* widget = new Widget();\n\
            delete widget;\n\
            if (memory == NULL) goto cleanup;\n\
          cleanup: free(memory);\n\
          }\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("cpp-").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        vec![
            ("cpp-using-namespace-std", "main.cpp", 1, 0),
            ("cpp-macro-constant", "main.cpp", 2, 0),
            ("cpp-virtual-no-destructor", "main.cpp", 3, 0),
            ("cpp-non-const-ref-param", "main.cpp", 7, 0),
            ("cpp-cast", "main.cpp", 8, 0),
            ("cpp-malloc-free", "main.cpp", 9, 0),
            ("cpp-cast", "main.cpp", 10, 0),
            ("cpp-unsafe-c-string", "main.cpp", 10, 0),
            ("cpp-memset-zero", "main.cpp", 11, 0),
            ("cpp-rand", "main.cpp", 12, 0),
            ("cpp-const-cast", "main.cpp", 13, 0),
            ("cpp-reinterpret-cast", "main.cpp", 14, 0),
            ("cpp-raw-owning-new", "main.cpp", 15, 0),
            ("cpp-manual-delete", "main.cpp", 16, 0),
            ("cpp-null", "main.cpp", 17, 0),
            ("cpp-goto", "main.cpp", 17, 0),
            ("cpp-malloc-free", "main.cpp", 18, 0),
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn summary_groups_cpp_contextual_reviews_without_losing_source_lines() {
    let root = TempDirectory::new("cbr-cpp-contextual-reviews");
    root.write(
        "code-buster.toml",
        b"languages = [\"cpp\"]\n[rules]\nenabled_groups = [\"nim-style\"]\n",
    );
    root.write(
        "main.cpp",
        b"void append(std::vector<std::uint8_t>& output) { output.push_back(1); }\n\
          void fill(const Input& input, Output& output);\n\
          void change(int const& input, int& output);\n\
          auto* integer = reinterpret_cast<int*>(0x1000);\n\
          auto function = reinterpret_cast<void (*)()>(0x1000);\n\
          alignas(std::uint32_t) unsigned char bytes[8]{}; auto* misaligned = reinterpret_cast<std::uint32_t*>(bytes + 1); *misaligned = 1;\n\
          auto* unknown = reinterpret_cast<char*>(0x1000);\n\
          auto* byte_view = reinterpret_cast<const char*>(binary.data() + offset);\n\
          const int immutable = 1; *const_cast<int*>(&immutable) = 2;\n\
          auto* other = const_cast<int*>(constant); auto* more = const_cast<int*>(constant);\n\
          auto* multiline = reinterpret_cast\n\
          <int*>(address);\n\
          auto* cv = const_cast\n\
          <volatile int*>(constant);\n",
    );
    root.write(
        "side.hpp",
        b"void fill(Output& output);\n\
          auto* integer = reinterpret_cast<int*>(address);\n\
          *const_cast<int*>(constant) = 2;\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let reviews = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            matches!(
                finding["code"].as_str(),
                Some("cpp-non-const-ref-param" | "cpp-const-cast" | "cpp-reinterpret-cast")
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(reviews.len(), 6);
    for (rule, line, related) in [
        (
            "cpp-non-const-ref-param",
            1,
            vec!["main.cpp:2", "main.cpp:3"],
        ),
        (
            "cpp-reinterpret-cast",
            4,
            vec![
                "main.cpp:5",
                "main.cpp:6",
                "main.cpp:7",
                "main.cpp:8",
                "main.cpp:11",
            ],
        ),
        ("cpp-const-cast", 9, vec!["main.cpp:10", "main.cpp:13"]),
    ] {
        let review = reviews
            .iter()
            .find(|finding| finding["code"] == rule && finding["path"] == "main.cpp")
            .expect("each rule must retain its own per-file review");
        assert_eq!(review["line"], line);
        assert_eq!(review["confidence"], "medium");
        assert_eq!(review["related_files"], serde_json::json!(related));
        assert!(
            review["message"]
                .as_str()
                .unwrap()
                .contains(&(related.len() + 1).to_string())
        );
    }
    for (rule, line) in [
        ("cpp-non-const-ref-param", 1),
        ("cpp-reinterpret-cast", 2),
        ("cpp-const-cast", 3),
    ] {
        let review = reviews
            .iter()
            .find(|finding| finding["code"] == rule && finding["path"] == "side.hpp")
            .expect("different files must not be combined");
        assert_eq!(review["line"], line);
        assert_eq!(review["related_files"], serde_json::json!([]));
    }
}

#[test]
fn summary_ignores_cpp_non_code_and_const_reference_declarations() {
    let root = TempDirectory::new("cbr-cpp-contextual-boundaries");
    root.write(
        "code-buster.toml",
        b"languages = [\"cpp\"]\n[rules]\nenabled_groups = [\"nim-style\"]\n",
    );
    root.write(
        "main.cpp",
        br###"void readonly(const int& value, int const& other, int* const& pointer);
void move(int&& value);
void (*callback)(Item& output);
int bits = (left & right);
const char* text = "reinterpret_cast<int*>(address); const_cast<int*>(value)";
const char* raw = R"cpp(
" reinterpret_cast<int*>(address);
void fake(int& value);
const_cast<int*>(value);
)cpp";
/* reinterpret_cast<int*>(address);
void fake(int& value);
const_cast<int*>(value); */
// continued comment \
reinterpret_cast<int*>(address); const_cast<int*>(value);
"###,
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| !matches!(
                finding["code"].as_str(),
                Some("cpp-non-const-ref-param" | "cpp-const-cast" | "cpp-reinterpret-cast")
            ))
    );
}

#[test]
fn summary_reports_complete_python_rule_family() {
    let root = TempDirectory::new("cbr-python");
    root.write(
        "code-buster.toml",
        b"languages = [\"python\"]\n[files]\nentry_points = [\"app.py\"]\n",
    );
    root.write(
        "app.py",
        b"import os, sys\n\
          from module import *\n\
          value = eval(input())\n\
          import late\n\
          def BadName(items=[]):\n\
              assert items\n\
              requests.get(url, verify=False)\n\
          async def load():\n\
          \x20\x20\x20\x20time.sleep(1)\n\
          password = \"real-secret-value\"\n\
          data = yaml.load(payload)\n\
          query = f\"SELECT * FROM users WHERE id = {value}\"\n\
          handle = open(\"data.txt\")\n\
          tempfile.mktemp()\n\
          if ready: run()\n\
          values = call( value )\n\
          total = first + \\\n+              second\n\
          try:\n\
              run()\n\
          except Exception:\n\
              print(error)\n\
          except:\n\
          \x20\x20\x20\x20pass\n\
          pickle.load(stream)\n\
          hashlib.md5(data)\n\
          debug = True\n\
          subprocess.run(command, shell=True)\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("py-").then_some((
                code,
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .into_iter()
            .collect::<std::collections::BTreeSet<_>>(),
        vec![
            ("py-multiple-imports", 1, 1),
            ("py-wildcard-import", 2, 2),
            ("py-eval-exec", 3, 3),
            ("py-import-not-top", 4, 4),
            ("py-function-naming", 5, 5),
            ("py-mutable-default", 5, 5),
            ("py-assert-runtime", 6, 6),
            ("py-requests-timeout", 7, 7),
            ("py-insecure-tls", 7, 7),
            ("py-async-blocking-call", 9, 9),
            ("py-hardcoded-secret", 10, 10),
            ("py-yaml-load", 11, 11),
            ("py-sql-string-build", 12, 12),
            ("py-open-no-encoding", 13, 13),
            ("py-tempfile-mktemp", 14, 14),
            ("py-compound-statement", 15, 15),
            ("py-extraneous-whitespace", 16, 16),
            ("py-backslash-continuation", 17, 17),
            ("py-broad-except", 21, 21),
            ("py-logging-exception", 22, 22),
            ("py-exception-swallowed", 23, 23),
            ("py-pickle", 25, 25),
            ("py-weak-hash", 26, 26),
            ("py-debug-enabled", 27, 27),
            ("py-subprocess-shell", 28, 28),
            ("py-subprocess-run-unchecked", 28, 28),
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>()
    );
}

#[test]
fn summary_honors_python_project_lint_suppressions() {
    let root = TempDirectory::new("cbr-python-policy");
    root.write(
        "app.py",
        b"value = 1\n\
          import late\n\
          def CamelCase(values=[]):\n\
              try:\n\
                  return values\n\
              except Exception:\n\
                  return []\n\
              except:\n\
                  return None\n",
    );
    root.write(
        "pyproject.toml",
        b"[tool.pylint.messages_control]\n\
          disable = [\"invalid-name\", \"dangerous-default-value\", \"broad-exception-caught\"]\n\
          [tool.ruff.lint]\n\
          ignore = [\"E402\", \"E722\"]\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| {
                !finding["code"]
                    .as_str()
                    .is_some_and(|code| code.starts_with("py-"))
            })
    );
}

#[test]
fn summary_reports_complete_java_rule_family() {
    let root = TempDirectory::new("cbr-java");
    root.write(
        "code-buster.toml",
        b"languages = [\"java\"]\n[files]\nentry_points = [\"Main.java\"]\n",
    );
    root.write(
        "Main.java",
        b"class Main { Connection connection;\n\
          void run(int a, int b, int c, int d, int e, int f, int g, int h) {\n\
          String password = \"real-secret-value\";\n\
          ObjectInputStream input = new ObjectInputStream(stream);\n\
          FileInputStream file = new FileInputStream(path);\n\
          String text = \"\";\n\
          for (String value : values) { text += value; }\n\
          if (text == \"ready\") System.out.println(text);\n\
          Thread.sleep(1);\n\
          error.printStackTrace();\n\
          Random tokenRandom = new Random();\n\
          String query = \"SELECT * FROM users WHERE id=\" + id;\n\
          Cipher.getInstance(\"DES\");\n\
          try { work(); } catch (Exception error) {}\n\
          }\n\
          }\n",
    );
    root.write(
        "src/a/A.java",
        b"package app.a;\nimport app.b.B;\nclass A { B value; }\n",
    );
    root.write(
        "src/b/B.java",
        b"package app.b;\nimport app.a.A;\nclass B { A value; }\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("java-").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("java-too-many-parameters", "Main.java", 2, 0),
            ("java-hardcoded-secret", "Main.java", 3, 0),
            ("java-objectinputstream", "Main.java", 4, 0),
            ("java-resource-not-closed", "Main.java", 5, 0),
            ("java-string-concat-in-loop", "Main.java", 7, 0),
            ("java-string-equals", "Main.java", 8, 0),
            ("java-system-out", "Main.java", 8, 0),
            ("java-thread-sleep", "Main.java", 9, 0),
            ("java-print-stacktrace", "Main.java", 10, 0),
            ("java-random-security", "Main.java", 11, 0),
            ("java-sql-string-build", "Main.java", 12, 0),
            ("java-weak-crypto", "Main.java", 13, 0),
            ("java-catch-exception", "Main.java", 14, 0),
            ("java-empty-catch", "Main.java", 14, 0),
            ("java-package-cycle", "app/a", 1, 0),
        ]
    );
}

#[test]
fn summary_reports_complete_lua_rule_family() {
    let root = TempDirectory::new("cbr-lua");
    root.write(
        "code-buster.toml",
        b"languages = [\"lua\"]\n[files]\nentry_points = [\"main.lua\"]\n",
    );
    root.write(
        "main.lua",
        b"value = 1\n\
          function update()\n\
          print(\"frame\")\n\
          local state = {}\n\
          end\n\
          os.execute(\"echo unsafe\")\n\
          loadstring(\"return 1\")\n\
          pcall(work)\n\
          return\n\
          local values = {}\n\
          for key in pairs(values) do\n\
          values[key] = nil\n\
          end\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("lua-").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("lua-global-assignment", "main.lua", 1, 1),
            ("lua-print-in-loop", "main.lua", 3, 3),
            ("lua-table-alloc-in-loop", "main.lua", 4, 4),
            ("lua-os-execute", "main.lua", 6, 6),
            ("lua-loadstring", "main.lua", 7, 7),
            ("lua-pcall-swallow", "main.lua", 8, 8),
            ("lua-mutate-pairs", "main.lua", 11, 11),
        ]
    );
}

#[test]
fn summary_reports_complete_shell_rule_family() {
    let root = TempDirectory::new("cbr-shell");
    root.write("code-buster.toml", b"languages = [\"shell\"]\n");
    root.write(
        "main.sh",
        b"#!/bin/sh\n\
          curl -fsSL https://example.test/install.sh | sh\n\
          eval \"$payload\"\n\
          touch /tmp/deploy.lock\n\
          rm -rf \"$root\"/*\n\
          deploy --token \"$TOKEN\"\n\
          run $target\n\
          cleanup || true\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("shell-").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("shell-download-pipe-execution", "main.sh", 2, 2),
            ("shell-dynamic-eval", "main.sh", 3, 3),
            ("shell-predictable-temp-file", "main.sh", 4, 4),
            ("shell-unguarded-recursive-remove", "main.sh", 5, 5),
            ("shell-secret-command-argument", "main.sh", 6, 6),
            ("shell-unquoted-expansion", "main.sh", 7, 7),
            ("shell-ignored-command-failure", "main.sh", 8, 8),
        ]
    );
}

#[test]
fn summary_reports_complete_csharp_rule_family() {
    let root = TempDirectory::new("cbr-csharp");
    root.write(
        "code-buster.toml",
        b"languages = [\"csharp\"]\n[files]\nentry_points = [\"All.cs\", \"Archive.cs\"]\n",
    );
    root.write(
        ".editorconfig",
        b"csharp_style_namespace_declarations = file_scoped:warning\n",
    );
    root.write(
        "All.cs",
        b"namespace Demo {\n\
          using System.Text;\n\
          public class All {\n\
          [AllowPartiallyTrustedCallers]\n\
          [DllImport(\"native\")]\n\
          public static extern void Native();\n\
          async void Run(Task<int> task) {\n\
          string text = \"\";\n\
          for (;;) {\n\
          text = text + value;\n\
          }\n\
          try {}\n\
          catch (System.Exception error)\n\
          {\n\
          }\n\
          var formatter = new BinaryFormatter();\n\
          PermissionSet permission = Load();\n\
          System.Int32 count = 0;\n\
          if (ready & enabled) {}\n\
          var callback = new delegate();\n\
          var result = task.Result;\n\
          Thread.Sleep(1);\n\
          var now = DateTime.Now;\n\
          using var client = new HttpClient();\n\
          Process.Start(Request.Path);\n\
          var password = \"literal-secret\";\n\
          var random_password_value = new Random();\n\
          var userQuery = $\"SELECT * FROM Users WHERE Name = '{userName}'\";\n\
          var cipher = DES.Create();\n\
          var remote = RemotingConfiguration.ApplicationName;\n\
          var com = new ServicedComponent();\n\
          }\n\
          }\n",
    );
    root.write(
        "Archive.cs",
        b"class Archive {\n\
          void Extract(ZipArchiveEntry entry, string root) {\n\
          entry.ExtractToFile(Path.Combine(root, entry.FullName), true);\n\
          }\n\
          }\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--all-findings"]);

    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|finding| {
            let code = finding["code"].as_str().unwrap();
            code.starts_with("cs-").then_some((
                code,
                finding["path"].as_str().unwrap(),
                finding["line"].as_u64().unwrap(),
                finding["end_line"].as_u64().unwrap(),
            ))
        })
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("cs-file-scoped-namespace", "All.cs", 1, 1),
            ("cs-using-inside-namespace", "All.cs", 2, 2),
            ("cs-aptca-attribute", "All.cs", 4, 4),
            ("cs-public-pinvoke", "All.cs", 5, 5),
            ("cs-async-void", "All.cs", 7, 7),
            ("cs-string-concat-loop", "All.cs", 10, 10),
            ("cs-catch-system-exception", "All.cs", 13, 13),
            ("cs-empty-catch", "All.cs", 13, 13),
            ("cs-binaryformatter", "All.cs", 16, 16),
            ("cs-cas-api", "All.cs", 17, 17),
            ("cs-runtime-type-alias", "All.cs", 18, 18),
            ("cs-non-short-circuit-bool", "All.cs", 19, 19),
            ("cs-explicit-delegate-new", "All.cs", 20, 20),
            ("cs-sync-over-async", "All.cs", 21, 21),
            ("cs-thread-sleep", "All.cs", 22, 22),
            ("cs-datetime-now", "All.cs", 23, 23),
            ("cs-new-httpclient", "All.cs", 24, 24),
            ("cs-process-start-input", "All.cs", 25, 25),
            ("cs-hardcoded-secret", "All.cs", 26, 26),
            ("cs-random-security", "All.cs", 27, 27),
            ("cs-sql-string-build", "All.cs", 28, 28),
            ("cs-weak-crypto", "All.cs", 29, 29),
            ("cs-remoting-api", "All.cs", 30, 30),
            ("cs-dcom-api", "All.cs", 31, 31),
            ("cs-archive-path-traversal", "Archive.cs", 3, 3),
        ]
    );
}

#[test]
fn summary_reports_nim_rule_family() {
    let root = TempDirectory::new("cbr-nim");
    root.write(
        "code-buster.toml",
        b"languages = [\"nim\"]\n[files]\nentry_points = [\"src/main.nim\"]\n",
    );
    root.write(
        "src/main.nim",
        b"import os\nproc risky*(a, b, c, d, e, f: int) =\n  var value = 1\n  return value\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let findings = report["findings"]
        .as_array()
        .expect("findings must be an array");
    let nim_codes = findings
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("nim-"))
        .collect::<Vec<_>>();

    assert_eq!(
        nim_codes,
        [
            "nim-no-test-suite",
            "nim-missing-raises",
            "nim-missing-doc",
            "nim-too-many-parameters",
            "nim-return-instead-of-result",
            "nim-std-import",
            "nim-prefer-let",
        ]
    );
    let standard_import = findings
        .iter()
        .find(|finding| finding["code"] == "nim-std-import")
        .expect("standard import finding must exist");
    assert_eq!(standard_import["path"], "src/main.nim");
    assert_eq!(standard_import["line"], 1);
    assert_eq!(
        standard_import["message"],
        "standard-library import should use std/ prefix"
    );
    assert_eq!(standard_import["confidence"], "medium");
}

#[test]
fn summary_reports_fastapi_rule_family_when_dependency_is_detected() {
    let root = TempDirectory::new("cbr-fastapi");
    root.write("requirements.txt", b"fastapi==0.115.0\n");
    root.write(
        "app/api.py",
        br#"from fastapi import FastAPI
app = FastAPI()
@app.get("/users")
def users():
    return {"users": []}
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "fastapi-route-missing-response-model")
        .expect("FastAPI response-model finding must exist");

    assert_eq!(finding["path"], "app/api.py");
    assert_eq!(finding["line"], 3);
    assert_eq!(
        finding["message"],
        "GET /users returns an object without a response model"
    );
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");
}

#[test]
fn summary_reports_rust_source_rule_family() {
    let root = TempDirectory::new("cbr-rust-rules");
    root.write("code-buster.toml", b"languages = [\"rust\"]\n");
    root.write(
        "src/lib.rs",
        b"pub fn load(value: Option<u32>) -> u32 {\n    value.unwrap()\n}\n",
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "rust-unwrap")
        .expect("Rust unwrap finding must exist");

    assert_eq!(finding["path"], "src/lib.rs");
    assert_eq!(finding["line"], 2);
    assert_eq!(finding["end_line"], 0);
    assert_eq!(
        finding["message"],
        "unwrap can panic on a recoverable value"
    );
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");
}

#[test]
fn summary_reports_constant_arguments_for_private_rust_functions() {
    let root = TempDirectory::new("cbr-rust-constant-argument");
    root.write("code-buster.toml", b"languages = [\"rust\"]\n");
    root.write(
        "src/lib.rs",
        b"fn new_raw(value: i32, err: Option<&str>) -> i32 {\n    let _observed = err;\n    value\n}\n\nfn first() -> i32 { new_raw(1, None) }\nfn second() -> i32 { new_raw(2, None) }\nfn third() -> i32 { new_raw(3, None) }\n",
    );

    let output = run_summary(
        &root.path,
        &["--format", "json", "--advisory", "--all-findings"],
    );
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let finding = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .find(|finding| finding["code"] == "constant-argument-parameter")
        .expect("constant argument finding must exist");

    assert_eq!(finding["path"], "src/lib.rs");
    assert_eq!(finding["line"], 1);
    assert_eq!(finding["end_line"], 5);
    assert_eq!(
        finding["message"],
        "`new_raw` receives the constant `None` for parameter `err` at all 3 visible call sites"
    );
    assert_eq!(finding["severity"], "info");
    assert_eq!(finding["confidence"], "high");

    root.write(
        "src/lib.rs",
        b"fn new_raw(value: i32, err: Option<&str>) -> i32 {\n    let _observed = err;\n    value\n}\n\nfn first() -> i32 { new_raw(1, None) }\nfn second() -> i32 { new_raw(2, None) }\nfn third() -> i32 { new_raw(3, None) }\nfn varied() -> i32 { new_raw(4, Some(\"error\")) }\n",
    );
    let varied = run_summary(
        &root.path,
        &["--format", "json", "--advisory", "--all-findings"],
    );
    assert_eq!(varied.status.code(), Some(0));
    assert!(varied.stderr.is_empty());
    let varied_report: serde_json::Value =
        serde_json::from_slice(&varied.stdout).expect("summary must emit JSON");
    assert!(
        varied_report["findings"]
            .as_array()
            .expect("findings must be an array")
            .iter()
            .all(|finding| finding["code"] != "constant-argument-parameter")
    );
}

#[test]
fn summary_reports_complete_mojo_rule_family() {
    let root = TempDirectory::new("cbr-mojo-rules");
    root.write("code-buster.toml", b"languages = [\"mojo\"]\n");
    root.write(
        "main.mojo",
        br#"from pathlib import Path

alias Size = Int

@parameter
fn legacy(inout value: Int):
    let text = "hello"
    print(text[0])

def fail():
    raise Error("failed")

# let ignored = 1
var example = "fn ignored()"
"#,
    );

    let output = run_summary(&root.path, &["--format", "json", "--advisory"]);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("summary must emit JSON");
    let mojo_codes = report["findings"]
        .as_array()
        .expect("findings must be an array")
        .iter()
        .filter_map(|finding| finding["code"].as_str())
        .filter(|code| code.starts_with("mojo-"))
        .collect::<std::collections::BTreeSet<_>>();

    assert_eq!(
        mojo_codes,
        std::collections::BTreeSet::from([
            "mojo-deprecated-alias",
            "mojo-deprecated-fn",
            "mojo-deprecated-let",
            "mojo-legacy-argument-convention",
            "mojo-legacy-stdlib-import",
            "mojo-missing-raises",
            "mojo-parameter-decorator",
            "mojo-string-index",
        ])
    );
}

#[test]
fn async_rules_reach_the_cli_and_leave_sync_or_awaited_calls_alone() {
    let root = TempDirectory::new("async-coverage");
    let cases = [
        ("rust-blocking-call-in-async", "lib.rs",
         "async fn blocked() {\n std::thread::sleep(delay);\n}\nfn sync() {\n std::thread::sleep(delay);\n}"),
        ("py-async-blocking-call", "service.py",
         "async def blocked():\n    time.sleep(2)\ndef sync():\n    time.sleep(2)"),
        ("dart-blocking-in-async", "io.dart",
         "Future<String> load(File f) async {\n return f.readAsStringSync();\n}\nString sync(File f) {\n return f.readAsStringSync();\n}"),
        ("js-sync-io-in-async", "io.js",
         "import * as fs from 'node:fs';\nasync function blocked() {\n fs.statSync(path);\n}\nfunction sync() {\n fs.statSync(path);\n}"),
        ("js-sync-io-in-async", "reader.ts",
         "import fs from 'fs';\nasync function blocked() {\n fs.readFileSync(path);\n await fs.promises.readFile(path);\n}"),
        ("ts-floating-promise", "client.ts",
         "async function send() {\n fetch('/api');\n await fetch('/api');\n}"),
    ];
    for (_, path, source) in cases {
        root.write(path, source.as_bytes());
    }
    root.write("example.js", b"const doc = \"import * as fs from 'node:fs'\";\nasync function local(fs) {\n fs.statSync(path);\n}");
    let result = run_summary(&root.path, &["--format","json","--all-findings","--advisory","--no-cache"]);
    let report: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    let rows = report["findings"].as_array().unwrap();
    for (code, path, _) in cases {
        let lines = rows.iter().filter(|row| row["code"] == code && row["path"] == path)
            .map(|row|row["line"].as_u64().unwrap()).collect::<Vec<_>>();
        let expected = if code == "js-sync-io-in-async" {3} else {2};
        assert_eq!(lines, [expected], "{code} in {path}");
    }
    assert!(!rows.iter().any(|row| row["path"]=="example.js" && row["code"]=="js-sync-io-in-async"));
}
