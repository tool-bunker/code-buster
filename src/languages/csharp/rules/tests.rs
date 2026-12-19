use std::collections::BTreeMap;

use super::{
    analyze, analyze_source, structure::has_top_level_non_short_circuit_operator, without_comments,
};
use crate::config::Config;

#[test]
fn masks_comments_without_changing_strings_or_line_positions() {
    let source = concat!(
        r#"var interpolated = $"https://{host}/*path*/"; // trailing"#,
        "\n",
        r#"var verbatim = @"// ""quoted"" /* text */"; /* block"#,
        "\n",
        "continues */Call();\n",
        "var character = '/';\n",
    );
    let expected = concat!(
        r#"var interpolated = $"https://{host}/*path*/"; "#,
        "\n",
        r#"var verbatim = @"// ""quoted"" /* text */"; "#,
        "\n",
        "Call();\n",
        "var character = '/';\n",
    );

    assert_eq!(without_comments(source), expected);
}

#[test]
fn identifies_only_unquoted_operators_at_the_condition_depth() {
    assert!(has_top_level_non_short_circuit_operator(
        "if ((ready) & enabled) {}"
    ));
    assert!(has_top_level_non_short_circuit_operator(
        "if (ready | enabled"
    ));
    assert!(!has_top_level_non_short_circuit_operator(
        "if ((ready & enabled)) {}"
    ));
    assert!(!has_top_level_non_short_circuit_operator(
        r#"if (text == "&" && ready) {}"#
    ));
    assert!(!has_top_level_non_short_circuit_operator(
        r#"if (left &"quoted"& right) {}"#
    ));
    assert!(!has_top_level_non_short_circuit_operator(
        r#"if ("unterminated & enabled"#
    ));
}

#[test]
fn excludes_only_explicitly_narrowed_exception_filters() {
    let source = r#"catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Recover(); }
catch (System.Exception error) when ((error is System.IO.IOException) || (error is TimeoutException)) { Recover(); }
catch (
    global::System.Exception failure
)
when (
    failure is IOException
        or UnauthorizedAccessException
) { Recover(); }
catch (Exception ex) { Recover(); }
catch (Exception) { Recover(); }
catch (Exception ex) when (ex is not IOException) { Recover(); }
catch (Exception ex) when (ex is IOException || true) { Recover(); }
catch (Exception ex) when (ex is IOException or Exception) { Recover(); }
catch (Exception ex) when (other is IOException) { Recover(); }
catch (Exception ex) when (IsRecoverable(ex)) { Recover(); }
catch (Exception ex) when (ex is IOException && enabled) { Recover(); }
catch (Exception ex) when (ex is IOException or) { Recover(); }
catch (Exception ex) when (ex is IOException || ex is object) { Recover(); }
catch (Exception ex) when (ex is IOException)
{ Recover(); }
catch (ExceptionLike ex) { Recover(); }
// catch (Exception ex) { Recover(); }
var example = "catch (Exception ex) { Recover(); }";
"#;
    assert_eq!(
        analyze_source("Catches.cs", source, false)
            .into_iter()
            .filter(|finding| finding.code == "cs-catch-system-exception")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        (10..=19).collect::<Vec<_>>()
    );
}

#[test]
fn retains_exception_filters_with_unresolved_type_aliases() {
    let source = "using FailureException = System.Exception;\n\
catch (Exception ex) when (ex is FailureException) { Recover(); }\n\
catch (Exception ex) when (ex is IOException)) { Recover(); }\n\
catch (Exception ex) when (ex is IOException) { Recover(); }\n";
    assert_eq!(
        analyze_source("Aliases.cs", source, false)
            .into_iter()
            .filter(|finding| finding.code == "cs-catch-system-exception")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [2, 3]
    );
}

#[test]
fn reports_complete_csharp_source_family() {
    let sources = BTreeMap::from([(
        "All.cs".to_owned(),
        "namespace Demo {\n\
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
}\n"
        .to_owned(),
    )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-unit"));

    let findings = analyze(&sources, &config);
    let codes = findings
        .iter()
        .map(|finding| finding.code.as_str())
        .collect::<std::collections::BTreeSet<_>>();

    assert!(codes.contains("cs-aptca-attribute"));
    assert!(codes.contains("cs-async-void"));
    assert!(codes.contains("cs-binaryformatter"));
    assert!(codes.contains("cs-cas-api"));
    assert!(codes.contains("cs-catch-system-exception"));
    assert!(codes.contains("cs-datetime-now"));
    assert!(codes.contains("cs-dcom-api"));
    assert!(codes.contains("cs-empty-catch"));
    assert!(codes.contains("cs-explicit-delegate-new"));
    assert!(codes.contains("cs-hardcoded-secret"));
    assert!(codes.contains("cs-new-httpclient"));
    assert!(codes.contains("cs-non-short-circuit-bool"));
    assert!(codes.contains("cs-process-start-input"));
    assert!(codes.contains("cs-public-pinvoke"));
    assert!(codes.contains("cs-random-security"));
    assert!(codes.contains("cs-remoting-api"));
    assert!(codes.contains("cs-runtime-type-alias"));
    assert!(codes.contains("cs-sql-string-build"));
    assert!(codes.contains("cs-string-concat-loop"));
    assert!(codes.contains("cs-sync-over-async"));
    assert!(codes.contains("cs-thread-sleep"));
    assert!(codes.contains("cs-using-inside-namespace"));
    assert!(codes.contains("cs-weak-crypto"));
}

#[test]
fn accepts_unambiguous_datetime_offset_now() {
    let sources = BTreeMap::from([(
            "Clock.cs".to_owned(),
            "/// <example>Log.Debug(\"Started {At}\", DateTime.Now);</example>\nvar localInstant = DateTimeOffset.Now;".to_owned(),
        )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-clock-unit"));

    assert!(
        analyze(&sources, &config)
            .into_iter()
            .all(|finding| finding.code != "cs-datetime-now")
    );
}

#[test]
fn applies_csharp_handler_resource_legacy_and_bitmask_exclusions() {
    let sources = BTreeMap::from([(
        "Safe.cs".to_owned(),
        "class Safe {\n\
private async void Click(object sender, EventArgs e) {}\n\
protected override async void OnClose(EventArgs e) {}\n\
private async void Generic(object? source, GenericEventArgs<User> args) {}\n\
private async void Renamed(object? source, EventArgs? args) {}\n\
private async void Refresh() {}\n\
public static HttpClient Shared { get; } = new HttpClient();\n\
private readonly HttpClient Cached;\n\
Safe() {\n\
Cached = new HttpClient();\n\
}\n\
void Work() {\n\
using var local = new HttpClient();\n\
if ((mask & Flag.Read) == Flag.Read) {}\n\
if (ready & enabled) {}\n\
var example = \"BinaryFormatter\";\n\
// BinaryFormatter\n\
var formatter = new BinaryFormatter();\n\
}\n\
}\n"
        .to_owned(),
    )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-safe-unit"));

    let findings = analyze(&sources, &config)
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("cs-async-void".to_owned(), 6),
            ("cs-new-httpclient".to_owned(), 13),
            ("cs-non-short-circuit-bool".to_owned(), 15),
            ("cs-binaryformatter".to_owned(), 18),
        ]
    );
}
#[test]
fn ignores_comments_inside_multiline_raw_strings() {
    let sources = BTreeMap::from([(
        "Generator.cs".to_owned(),
        concat!(
            "using RuntimeInt = System.Int32;\n",
            "class Generator {\n",
            "private string Generated = $$\"\"\"\n",
            "/// generated P:Example.Item(System.Int32)\n",
            "// generated source with { braces }\n",
            "\"\"\";\n",
            "#region Hidden System.Object members\n",
            "System.Int32 Parse(System.Int32 value) => value;\n",
            "}\n",
        )
        .to_owned(),
    )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-raw-string-unit"));

    let runtime_alias_lines = analyze(&sources, &config)
        .into_iter()
        .filter(|finding| finding.code == "cs-runtime-type-alias")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();

    assert_eq!(runtime_alias_lines, vec![8]);
}

#[test]
fn follows_archive_paths_through_extraction_wrappers() {
    let sources = BTreeMap::from([(
        "Archive.cs".to_owned(),
        "class Archive {\n\
private static void Save(ZipArchiveEntry entry, string destination) {\n\
entry.ExtractToFile(destination);\n\
}\n\
void Extract(ZipArchiveEntry entry) {\n\
var output = entry.FullName;\n\
Save(entry, output);\n\
}\n\
}\n"
        .to_owned(),
    )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-archive-unit"));

    let findings = analyze(&sources, &config)
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(findings, vec![("cs-archive-path-traversal".to_owned(), 7)]);
}

#[test]
fn tolerates_incomplete_concat_and_archive_extraction_expressions() {
    let sources = BTreeMap::from([(
        "Incomplete.cs".to_owned(),
        "class Incomplete {\n\
private static void Save(ZipArchiveEntry entry, string destination) {\n\
entry.ExtractToFile(destination);\n\
}\n\
void Run(ZipArchiveEntry entry) {\n\
string text = \"\";\n\
for (;;) {\n\
text = + value;\n\
text = text + value;\n\
}\n\
var output = entry.FullName;\n\
Save(\n\
Save(entry, output);\n\
}\n\
}\n"
        .to_owned(),
    )]);
    let config = Config::defaults(std::env::temp_dir().join("cbr-csharp-incomplete-unit"));

    let findings = analyze(&sources, &config)
        .into_iter()
        .filter(|finding| {
            finding.code == "cs-string-concat-loop" || finding.code == "cs-archive-path-traversal"
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("cs-string-concat-loop".to_owned(), 9),
            ("cs-archive-path-traversal".to_owned(), 13),
        ]
    );
}
#[test]
fn reports_csharp_loop_performance_patterns() {
    let source = "class Scan {\n\
+  void Run(List<string> blocked, List<string> values) {\n\
+    string output = \"\";\n\
+    foreach (var value in values) {\n\
+      var matcher = new Regex(\"^[a-z]+$\");\n\
+      if (blocked.Contains(value)) {\n\
+        output += value;\n\
+      }\n\
+    }\n\
+  }\n\
+}\n"
        .replace("\n+", "\n");

    assert_eq!(
        analyze_source("Scan.cs", &source, false)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "cs-regex-created-in-loop"
                        | "cs-linear-membership-in-loop"
                        | "cs-string-concat-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("cs-regex-created-in-loop".to_owned(), 5),
            ("cs-linear-membership-in-loop".to_owned(), 6),
            ("cs-string-concat-loop".to_owned(), 7),
        ]
    );
}

#[test]
fn accepts_csharp_loop_performance_safe_variants() {
    let source = "class SafeScan {\n\
+  void Run(string pattern, HashSet<string> allowed, List<string> values) {\n\
+    var stable = new Regex(\"^[a-z]+$\");\n\
+    var output = new StringBuilder();\n\
+    foreach (var value in values) {\n\
+      var dynamic = new Regex(pattern);\n\
+      string perIteration = \"\";\n\
+      perIteration += value;\n\
+      if (allowed.Contains(value)) output.Append(value);\n\
+      // new Regex(\"commented\");\n\
+      var example = \"new Regex(\\\"literal\\\")\";\n\
+    }\n\
+  }\n\
+}\n"
        .replace("\n+", "\n");

    let selected = analyze_source("SafeScan.cs", &source, false)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "cs-regex-created-in-loop"
                    | "cs-linear-membership-in-loop"
                    | "cs-string-concat-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
#[test]
fn accepts_non_task_result_members_and_completed_tasks() {
    let source = "class SafeResult {\n\
+  int Read(Outcome outcome, ValueTask<int> task) {\n\
+    if (task.IsCompleted) {\n\
+      return task.Result;\n\
+    }\n\
+    if (task.IsCompletedSuccessfully) {\n\
+      return task.GetAwaiter().GetResult();\n\
+    }\n\
+    return outcome.Result;\n\
+  }\n\
+  async Task<int> ReadOutcome() {\n\
+    var outcome = await LoadOutcomeAsync();\n\
+    return outcome.Result;\n\
+  }\n\
+}\n"
        .replace("\n+", "\n");

    let selected = analyze_source("SafeResult.cs", &source, false)
        .into_iter()
        .filter(|finding| finding.code == "cs-sync-over-async")
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
#[test]
fn reports_weak_identity_lock_targets() {
    let source = r#"class Locks {
  private string gate = "shared";
  private readonly object safeGate = new();
  void Run() {
    lock ("literal") {}
    lock (typeof(Locks)) {}
    lock (this) {}
    lock (gate) {}
    lock (safeGate) {}
  }
}"#;

    assert_eq!(
        analyze_source("Locks.cs", source, false)
            .into_iter()
            .filter(|finding| finding.code == "cs-lock-weak-identity")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![5, 6, 7, 8]
    );
}

#[test]
fn dependency_mask_preserves_expression_offsets_in_interpolated_strings() {
    let source = concat!(
        r#"var regular = $"é {{Hidden}} {new Order { Id = Format("Hidden") }}";"#,
        "\r\n",
        r#"var nested = $@"Hidden {Wrap($"{User.Name}")} {{Hidden}}";"#,
        "\n",
        r#"var raw = $$"""Hidden {Hidden} {{Product.Id /* Hidden */}}""";"#,
        "\n",
        r#"var after = new Customer();"#,
    );
    let code = super::code_mask(source);
    assert_eq!(code.len(), source.len());
    assert!(!code.contains("Hidden"));
    for token in ["Order", "Format", "User", "Product", "Customer"] {
        assert_eq!(code.find(token), source.find(token), "{token}");
    }
}
