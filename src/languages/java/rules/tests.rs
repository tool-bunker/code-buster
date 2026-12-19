mod performance;
mod security;

use std::collections::{BTreeMap, BTreeSet};

use super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;

#[test]
fn reports_all_standalone_java_rules() {
    let sources = BTreeMap::from([
        (
            "src/a/A.java".to_owned(),
            "package app.a;\nimport app.b.B;\nclass A { B value; }\n".to_owned(),
        ),
        (
            "src/b/B.java".to_owned(),
            "package app.b;\nimport app.a.A;\nclass B { A value; }\n".to_owned(),
        ),
        (
            "Main.java".to_owned(),
            "class Main { Connection connection;\n\
+  void run(int a, int b, int c, int d, int e, int f, int g, int h) {\n\
+    String password = \"real-secret-value\";\n\
+    ObjectInputStream input = new ObjectInputStream(stream);\n\
+    FileInputStream file = new FileInputStream(path);\n\
+    String text = \"\";\n\
+    for (String value : values) { text += value; }\n\
+    if (text == \"ready\") System.out.println(text);\n\
+    Thread.sleep(1);\n\
+    error.printStackTrace();\n\
+    Random tokenRandom = new Random();\n\
+    String query = \"SELECT * FROM users WHERE id=\" + id;\n\
+    Cipher.getInstance(\"DES\");\n\
+    try { work(); } catch (Exception error) {}\n\
+    String mismatch = \"vector dimensions incompatible: \" + left + \"!= \" + right;\n\
+  }\n\
+}\n"
                .replace("\n+", "\n"),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context);
    assert!(findings.iter().all(|finding| finding.end_line == 0));
    let codes = findings
        .iter()
        .map(|finding| finding.code.clone())
        .collect::<BTreeSet<_>>();

    assert_eq!(
        codes,
        BTreeSet::from([
            "java-catch-exception".to_owned(),
            "java-empty-catch".to_owned(),
            "java-hardcoded-secret".to_owned(),
            "java-objectinputstream".to_owned(),
            "java-package-cycle".to_owned(),
            "java-print-stacktrace".to_owned(),
            "java-random-security".to_owned(),
            "java-resource-not-closed".to_owned(),
            "java-sql-string-build".to_owned(),
            "java-string-concat-in-loop".to_owned(),
            "java-string-equals".to_owned(),
            "java-system-out".to_owned(),
            "java-thread-sleep".to_owned(),
            "java-too-many-parameters".to_owned(),
            "java-weak-crypto".to_owned(),
        ])
    );
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            ("java-catch-exception", "Main.java", 14),
            ("java-empty-catch", "Main.java", 14),
            ("java-hardcoded-secret", "Main.java", 3),
            ("java-objectinputstream", "Main.java", 4),
            ("java-package-cycle", "app/a", 1),
            ("java-print-stacktrace", "Main.java", 10),
            ("java-random-security", "Main.java", 11),
            ("java-resource-not-closed", "Main.java", 5),
            ("java-sql-string-build", "Main.java", 12),
            ("java-string-concat-in-loop", "Main.java", 7),
            ("java-string-equals", "Main.java", 8),
            ("java-system-out", "Main.java", 8),
            ("java-thread-sleep", "Main.java", 9),
            ("java-too-many-parameters", "Main.java", 2),
            ("java-weak-crypto", "Main.java", 13),
        ])
    );
}

#[test]
fn retains_broad_catches_unless_the_original_failure_is_rethrown() {
    let sources = BTreeMap::from([(
            "Boundary.java".to_owned(),
            r#"class Boundary {
 void run() throws Throwable {
  try { work(); } catch (Exception e) { throw e; }
  try { work(); } catch (Throwable cause) { logger.warn("return; throw other;", cause); throw cause; }
  try { work(); } catch (Exception e) { if (retry) return; throw e; }
  try { work(); } catch (Exception e) { e = other; throw e; }
  try { work(); } catch (Exception e) { throw new Wrapped(e); }
  try { work(); } catch (Exception e) { if (retry) throw e; }
  try { work(); } catch (Exception e) { reset(); throw e; }
  try { work(); } catch (Exception e) { log.error("failure", e); return; }
  try { work(); } catch (Exception e) { /* throw e; */ recover(); }
  try { work(); } catch (Exception e) { throw existing; }
  try { work(); } catch (Exception e) { log.error("failure", e = other); throw e; }
  String example = "catch (Exception e) { recover(); }";
 }
}"#
                .to_owned(),
        )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .iter()
            .filter(|finding| finding.code == "java-catch-exception")
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.confidence.as_str()
            ))
            .collect::<Vec<_>>(),
        (5..=13)
            .map(|line| ("Boundary.java", line, "medium"))
            .collect::<Vec<_>>()
    );
}

#[test]
fn preserves_java_findings_after_unicode_comments_and_literals() {
    let sources = BTreeMap::from([
        (
            "Unicode.java".to_owned(),
            "/* ── */\n\
class Unicode {\n\
 void run() {\n\
  String example = \"catch (IOException error) {}\";\n\
  String greeting = \"你好🙂\";\n\
  String exampleBlock = \"\"\"\n\
  \"catch (IOException error) {}\"\n\
  \"\"\";\n\
  try { work(); } catch (IOException error) {}\n\
  try { work(); } catch (IOException error) { /* 失败 */ }\n\
  try { work(); } catch (IOException ignored) {}\n\
 }\n\
}\n"
            .to_owned(),
        ),
        (
            "Patterns.java".to_owned(),
            "class Patterns {\n\
 void run(List<String> values) {\n\
  String label = \"├─ café 🙂\";\n\
  // 日本語\n\
  for (String value : values) {\n\
   Pattern.compile(\"汉字\");\n\
  }\n\
 }\n\
}\n"
            .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context);

    assert_eq!(
        findings
            .iter()
            .filter(|finding| matches!(
                finding.code.as_str(),
                "java-empty-catch" | "java-pattern-compile-in-loop"
            ))
            .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        [
            ("java-empty-catch", "Unicode.java", 9),
            ("java-pattern-compile-in-loop", "Patterns.java", 6),
        ]
    );
}

#[test]
fn distinguishes_sensitive_random_values_from_non_secret_key_identifiers() {
    let sources = BTreeMap::from([(
        "Session.java".to_owned(),
        "int currentKeyID = new Random(System.nanoTime()).nextInt();\n\
             int keyboardIndex = new Random().nextInt();\n\
             int apiToken = new Random().nextInt();\n\
             int encryptionKey = new Random().nextInt();"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-random-security")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [3, 4]
    );
}

#[test]
fn applies_java_exclusions_and_once_per_file_behavior() {
    let sources = BTreeMap::from([
            (
                "Orders.java".to_owned(),
                "class Orders {\n\
  void acceptable(Map<String, Integer> values, int b, int c, int d, int e, int f, int g) {}\n\
  void excessive(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
  @Inject(method = \"render\")\n\
  void injected(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
  @Override\n\
  void callback(int a, int b, int c, int d, int e, int f, int g, int h) {}\n\
}\n\
class Derived extends Base {\n\
  Derived(int a, int b, int c, int d, int e, int f, int g, int h) { super(a, b, c, d, e, f, g, h); }\n\
}\n"
                    .to_owned(),
            ),
            (
                "Loader.java".to_owned(),
                "class Loader {\n\
 void load() {\n\
  try { first(); } catch (IOException error) {}\n\
  try { second(); } catch (IOException error) { /* intentionally ignored */ }\n\
  try { third(); } catch (IOException ignored) {}\n\
  try { fourth(); } catch (IOException _) {}\n\
 }\n\
}\n"
                    .to_owned(),
            ),
            (
                "Main.java".to_owned(),
                "import java.io.ObjectInputStream;\n\
ObjectInputStream first = new ObjectInputStream(stream);\n\
ObjectInputStream second = reopen();\n\
Thread.sleep(100);\n\
String sleepExample = \"Thread.sleep(100)\";\n\
error.printStackTrace();\n\
String traceExample = \"error.printStackTrace()\";\n\
Random tokenRandom = new Random();\n\
Random animationRandom = new Random();\n\
System.out.println(value);\n\
String outputExample = \"System.err.println(value)\";\n"
                    .to_owned(),
            ),
            (
                "src/test/java/AppTest.java".to_owned(),
                "System.out.println(\"fixture\");".to_owned(),
            ),
            (
                "app-cli/src/main/java/Command.java".to_owned(),
                "System.out.println(result);".to_owned(),
            ),
            (
                "tools/src/main/java/MetadataCommand.java".to_owned(),
                "System.out.println(metadata);".to_owned(),
            ),
            (
                "build-tools-internal/src/main/java/BuildReporter.java".to_owned(),
                "System.out.println(summary);".to_owned(),
            ),
            (
                "service/src/main/java/Command.java".to_owned(),
                "public static void main(String[] args) {\n\
                 System.out.println(result);\n\
                 }"
                .to_owned(),
            ),
            (
                "service/src/main/java/CommandLineUtils.java".to_owned(),
                "System.err.println(message);\n\
                 error.printStackTrace();\n\
                 Functions.printStackTrace(error, writer);"
                    .to_owned(),
            ),
            (
                "service/src/main/java/StackTraceFormatter.java".to_owned(),
                "Functions.printStackTrace(error, writer);".to_owned(),
            ),
            (
                "service/src/main/java/ViolationReporter.java".to_owned(),
                "void printToConsole() {\n\
                 System.out.println(report);\n\
                 }"
                .to_owned(),
            ),
            (
                "service/src/main/java/Worker.java".to_owned(),
                "System.out.println(debugValue);".to_owned(),
            ),
        ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| {
            [
                "java-empty-catch",
                "java-objectinputstream",
                "java-print-stacktrace",
                "java-random-security",
                "java-system-out",
                "java-thread-sleep",
                "java-too-many-parameters",
            ]
            .contains(&finding.code.as_str())
        })
        .map(|finding| (finding.code, finding.path, finding.line))
        .collect::<BTreeSet<_>>();

    assert_eq!(
        findings,
        BTreeSet::from([
            ("java-empty-catch".to_owned(), "Loader.java".to_owned(), 3),
            (
                "java-objectinputstream".to_owned(),
                "Main.java".to_owned(),
                2,
            ),
            (
                "java-print-stacktrace".to_owned(),
                "Main.java".to_owned(),
                6,
            ),
            ("java-random-security".to_owned(), "Main.java".to_owned(), 8,),
            ("java-system-out".to_owned(), "Main.java".to_owned(), 10),
            (
                "java-system-out".to_owned(),
                "service/src/main/java/Worker.java".to_owned(),
                1,
            ),
            ("java-thread-sleep".to_owned(), "Main.java".to_owned(), 4),
            (
                "java-too-many-parameters".to_owned(),
                "Orders.java".to_owned(),
                3,
            ),
        ])
    );
}
#[test]
fn ignores_serialization_hooks_documentation_examples_and_non_database_query_dsls() {
    let sources = BTreeMap::from([(
        "Safe.java".to_owned(),
        r#"/** Example: FileInputStream file = new FileInputStream(path); */
class Safe {
  private void readObject(ObjectInputStream input) throws Exception {
    input.defaultReadObject();
  }
  void query(String eventType) {
    Query query = new Query("SELECT * FROM " + eventType);
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "java-objectinputstream" | "java-resource-not-closed" | "java-sql-string-build"
            )
        })
        .collect::<Vec<_>>();

    assert!(findings.is_empty(), "unexpected findings: {findings:?}");
}

#[test]
fn reports_only_resources_that_remain_owned_by_the_creating_method() {
    let sources = BTreeMap::from([(
        "Resources.java".to_owned(),
        r#"class Resources {
  void load(Path path) {
    FileReader transferred = new FileReader(path.toFile());
    BufferedReader buffered = new BufferedReader(transferred);
    buffered.close();
    FileReader leaked = new FileReader(path.toFile());
    leaked.read();
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-resource-not-closed")
            .map(|finding| (finding.line, finding.message))
            .collect::<Vec<_>>(),
        [(
            6,
            "locally-created resource `leaked` is not closed".to_owned()
        )]
    );
}

#[test]
fn distinguishes_secrets_from_symbolic_token_labels() {
    let sources = BTreeMap::from([(
        "Secrets.java".to_owned(),
        "String api_token = \"real-secret-value\";\n\
             String DEFAULT_SUPERUSER_PASSWORD = \"cassandra\";\n\
             String DEFAULT_UNK_TOKEN = \"<unk>\";\n\
             String MASK_TOKEN = \"[MASK]\";\n\
             String BY_TOKEN = \" by \";\n\
             String TOKEN_METADATA_NAME = \"saml_nameid_val\";\n\
             String API_KEY_ID_KEY = \"_security_api_key_id\";\n\
             String WEB_IDENTITY_TOKEN_FILE_LOCATION = \"service/token-file\";\n\
             String MISSING_PASSWORD_MESSAGE = \"No password is configured.\";\n\
             String AUTH_API_KEY = \"apiKey\";\n\
             String API_KEY_EXPIRATION = \"30m\";\n\
             String COLUMN_TOKEN_VALUE = \"token_value\";\n\
             String REMOVED_TOKEN = \"removed\";\n\
             String TOKEN = \"ownership_token\";\n\
             String PASSWD_OPTION = \"password\";\n\
             String MISMATCHING_TOKEN = \"token did not match\";\n\
             String TOKEN_QUERY = \"/latest/api/token\";\n\
             String JDK_SCRIPT_TOKEN_1 = \"configure\";\n\
             String JDK_SCRIPT_TOKEN_2 = \".jcheck\";\n\
             String EXCLUDE_PARSE_TOKEN_1 = \"gtest\";\n\
             String _TAG_KA_NONCE = \"KA-Nonce\";"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-hardcoded-secret")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn distinguishes_string_identity_from_boolean_string_methods() {
    let sources = BTreeMap::from([(
        "Comparisons.java".to_owned(),
        "if (false == \"http\".equals(scheme)) {}\n\
             if (\"js\" == language) {}"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-string-equals")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn package_cycle_returns_to_first_package_after_a_shorter_back_edge() {
    let sources = BTreeMap::from([
        ("Parent.java", "package app;\nimport app.a.A;"),
        ("A.java", "package app.a;\nimport static app.b.B.run;"),
        ("B.java", "package app.b;\nimport app.c.*;\nimport app.d.D;"),
        ("C.java", "package app.c;\nimport app.b.B;"),
        ("D.java", "package app.d;\nimport app.a.A;"),
    ]);
    let findings = super::packages::package_cycles(&sources);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "app/a");
    assert_eq!(
        findings[0].message,
        "package cycle: app.a -> app.b -> app.d -> app.a (4 modules in strongly connected component)"
    );
    assert_eq!(findings[0].related_files, ["app/c"]);
}
