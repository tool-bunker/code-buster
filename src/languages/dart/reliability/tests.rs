use crate::languages::dart::test_helpers::Fixture;

use super::*;

#[test]
fn finds_string_throws_and_failure_erasing_catches() {
    let fixture = Fixture::new([(
        "lib/failures.dart",
        "Object? parse() {\n  try {\n    return decode();\n  } catch (error) {\n    logger.error(error);\n    return null;\n  }\n}\nNever fail() => throw 'invalid';",
    )]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-catch-return-null".to_owned(), 4),
            ("dart-catch-without-stack-trace".to_owned(), 4),
            ("dart-throw-string".to_owned(), 9),
        ]
    );
}

#[test]
fn accepts_intentional_nullable_fallbacks_and_preserved_failures() {
    let fixture = Fixture::new([(
        "lib/safe.dart",
        "Object? readCache({required String key}) {\n  try { return decodeCache(); } on Object { return null; }\n}\nint? parseWidth(String source) {\n  try { return int.parse(source); } on FormatException { return null; }\n}\nvoid forward() {\n  try { decode(); } catch (error, stackTrace) { logger.error(error, stackTrace); rethrow; }\n}\nResponse handle() {\n  try { return execute(); } on Exception catch (error) { return Response.error(500, error.toString()); }\n}",
    )]);

    assert!(analyze(&fixture.context()).is_empty());
}

#[test]
fn reports_logged_exceptions_only_when_stack_context_is_discarded() {
    let fixture = Fixture::new([(
        "lib/catches.dart",
        "void unsafe() {\n  try { decode(); } catch (error) { logger.error(error); }\n}\nvoid safeStack() {\n  try { decode(); } catch (error, stack) { logger.error(error, stack); }\n}\nvoid safeThrow() {\n  try { decode(); } catch (error) { logger.error(error); rethrow; }\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-catch-without-stack-trace")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn reports_synchronous_file_operations_only_inside_async_scopes() {
    let fixture = Fixture::new([(
        "lib/io.dart",
        r#"Future<String> load(File source) async => source.readAsStringSync();
String loadBlocking(File source) => source.readAsStringSync();
void register() {
  callback(() async { file.writeAsBytesSync(bytes); });
}
Future<void> persist(
  String fileName, {
  FileSystem fs = const LocalFileSystem(),
}) async {
  fs.file(fileName).existsSync();
}
Future<Iterable<File>> get targets async {
  return directory.listSync();
}
Stream<File> enumerate(Directory directory) async* {
  if (directory.existsSync()) {
    yield* directory.list();
  }
}
Future<void> offload(File file) async {
  await Isolate.run(() {
    file.readAsStringSync();
  });
}
Future<void> branch(File file, bool enabled) async {
  if (enabled) {
    await prepare();
  } else if (file.existsSync()) {
    await recover();
  }
}"#,
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-synchronous-file-io-in-async")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![1, 4, 10, 13, 16, 28]
    );
}

#[test]
fn limits_set_state_findings_to_reachable_unguarded_flutter_calls() {
    let fixture = Fixture::new([(
        "lib/state.dart",
        "class DemoState {\n  Future<void> load(bool existing) async {\n    if (existing) {\n      await save();\n    } else {\n      setState(() {});\n    }\n    await refresh();\n    server.setState((state) => state);\n    this.setState(() {});\n  }\n  Future<void> recover() async {\n    try {\n      await fetch();\n    } catch (_) {\n      setState(() {});\n    }\n  }\n  Future<void> guarded() async {\n    await fetch();\n    if (updated && this.mounted) {\n      setState(() {});\n    }\n  }\n  Future<void> early(Object? result) async {\n    await fetch();\n    if (result == null || !mounted) return;\n    setState(() {});\n  }\n  Future<void> delegated(bool useDelegate) async {\n    if (useDelegate) {\n      return await loadFromDelegate();\n    }\n    setState(() {});\n  }\n}\nFuture<void> updateWithCallback(void Function(void Function()) setState) async {\n  await fetch();\n  setState(() {});\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "flutter-set-state-after-await")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![10, 16]
    );
}

#[test]
fn handles_malformed_scopes_and_interpolated_catch_logging() {
    let fixture = Fixture::new([
        (
            "lib/broken.dart",
            "void broken() {\n  try {\n    decode();\n",
        ),
        (
            "lib/catch.dart",
            "void load() {\n  try { decode(); } catch (error) {\n    logger.error('decode failed: $error');\n    return null;\n  }\n}\n",
        ),
    ]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-catch-return-null".to_owned(), 2),
            ("dart-catch-without-stack-trace".to_owned(), 2),
        ]
    );
}

#[test]
fn skips_malformed_catches_and_invocations_without_losing_valid_findings() {
    let fixture = Fixture::new([
        (
            "lib/broken_catch.dart",
            "void broken() {\n  try { decode(); } catch (error) {\n    logger.error(error);\n",
        ),
        (
            "lib/broken_invocation.dart",
            "Future<void> broken(File file) async {\n  file.readAsStringSync(\n",
        ),
        (
            "lib/valid.dart",
            "Future<void> load(File file) async {\n  file.readAsStringSync();\n}\nvoid parse() {\n  try { decode(); } catch (error) {\n    logger.error(error);\n    return null;\n  }\n}\n",
        ),
    ]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-catch-return-null".to_owned(), 5),
            ("dart-catch-without-stack-trace".to_owned(), 5),
            ("dart-synchronous-file-io-in-async".to_owned(), 2),
        ]
    );
}

fn findings_for(fixture: &Fixture, code: &str) -> Vec<Finding> {
    analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == code)
        .collect()
}

fn code_lines(fixture: &Fixture) -> Vec<(String, usize)> {
    let mut findings = analyze(&fixture.context())
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    findings.sort();
    findings
}
