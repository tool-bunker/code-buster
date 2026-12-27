use crate::languages::dart::test_helpers::Fixture;

use super::*;

#[test]
fn finds_certificate_sql_process_path_and_logging_risks() {
    let fixture = Fixture::new([(
        "lib/advanced.dart",
        "class Risky {\n  void init() {\n    client.badCertificateCallback = (_, __, ___) => true;\n  }\n  Future<void> load(String command, String userPath, String password) async {\n    Process.run(command, <String>[userPath]);\n    final file = File(userPath);\n    db.rawQuery('SELECT * FROM users WHERE name = $password');\n    logger.info('password=$password');\n  }\n}",
    )]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-bad-certificate-callback".to_owned(), 3),
            ("dart-path-traversal".to_owned(), 7),
            ("dart-process-untrusted-argument".to_owned(), 6),
            ("dart-sensitive-data-logging".to_owned(), 9),
            ("dart-sql-interpolation".to_owned(), 8),
        ]
    );
}

#[test]
fn detects_both_unconditional_certificate_callback_names() {
    let fixture = Fixture::new([(
        "lib/client.dart",
        "void configure(dynamic config) {\n  config.onBadCertificate = (_) => true;\n  config.badCertificateCallback = (_) { return true; };\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-bad-certificate-callback")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2, 3]
    );
}

#[test]
fn allows_literal_sql_constants_but_reports_runtime_and_shadowed_values() {
    let fixture = Fixture::new([(
        "lib/queries.dart",
        "const String logTable = 'logs';\nclass Schema {\n  static const String idColumn = '_id';\n  static const String messageColumn = 'message';\n  void safe() { db.execute('create table $logTable (${Schema.idColumn}, $messageColumn)'); }\n  void query(String column) { db.rawQuery('select $column from $logTable'); }\n  void shadow() { final logTable = runtimeTable(); db.execute('delete from $logTable'); }\n  void concatenate(String suffix) { db.execute('select * from ' + suffix); }\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-sql-interpolation")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![6, 7, 8]
    );
}

#[test]
fn logs_secret_values_but_not_sensitive_metadata_or_plain_text() {
    let fixture = Fixture::new([(
        "lib/logging.dart",
        "void report(validationResponse, passwordReset, config, password, cookieName, String apiKey) {\n  log(validationResponse.passwordHash);\n  log(password);\n  log(passwordReset.userId);\n  log(config.minPasswordLength);\n  log(cookieName);\n  print('No --service-key provided');\n  print('Using $apiKey');\n}\nvoid validate(String email, String token) {\n  Log.info('Validate reset password token: $email, $token');\n}\nvoid parse(String token) {\n  Log.info('Parsed token: $token');\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-sensitive-data-logging")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2, 3, 8, 11]
    );
}

#[test]
fn requires_untrusted_provenance_and_complete_prior_path_guards() {
    let fixture = Fixture::new([(
        "lib/paths.dart",
        "final windowsAbsolutePath = RegExp(r'^[A-Za-z]:[\\\\/]');\nfinal pathSeparator = RegExp(r'[\\\\/]');\nFile bundled(String fileName) => File(join(root, fileName));\nFile guarded(String root, String relativePath) {\n  if (relativePath.startsWith('/') || relativePath.startsWith(r'\\') || windowsAbsolutePath.hasMatch(relativePath) || relativePath.split(pathSeparator).contains('..')) {\n    return null;\n  }\n  return File('$root/$relativePath');\n}\nFile incomplete(String root, String relativePath) {\n  if (relativePath.startsWith('/') || relativePath.split(pathSeparator).contains('..')) throw ArgumentError.value(relativePath);\n  return File('$root/$relativePath');\n}\nFile late(String root, String relativePath) {\n  final file = File('$root/$relativePath');\n  if (relativePath.startsWith('/') || relativePath.startsWith(r'\\') || windowsAbsolutePath.hasMatch(relativePath) || relativePath.split(pathSeparator).contains('..')) throw ArgumentError.value(relativePath);\n  return file;\n}\nvoid safeProcess(String fileName) { Process.run('cat', <String>[fileName]); }",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-path-traversal")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![12, 15]
    );
    assert!(findings_for(&fixture, "dart-process-untrusted-argument").is_empty());
}

#[test]
fn malformed_security_syntax_does_not_hide_valid_findings() {
    let fixture = Fixture::new([(
        "lib/malformed.dart",
        "class Broken {\n  void malformed(String password) {\n    final = password;\n    db.rawQuery('SELECT ${');\n    logger.info('password=${');\n  }\n  void valid(String password) {\n    db.rawQuery('SELECT $password');\n    logger.info('password=$password');\n  }",
    )]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-sensitive-data-logging".to_owned(), 9),
            ("dart-sql-interpolation".to_owned(), 8),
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

#[test]
fn logging_uses_live_expressions_instead_of_literal_and_commented_examples() {
    let source = r#"void report(String password, String apiKey, String token) {
  log(r'example: $password');
  log('cost: \$password');
  log('info' /* password */);
  print('''café ${format(r'$password')}''');
  log('user: $password');
  log('key: ${format(apiKey)}');
  log('escaped slash: \\$password');
  log(password);
  log(token /* reset password token */);
}"#;
    for text in [source.to_owned(), source.replace('\n', "\r\n")] {
        let fixture = Fixture::new([("lib/report.dart", text.as_str())]);
        let hits = findings_for(&fixture, "dart-sensitive-data-logging");
        assert_eq!(
            hits.iter().map(|f| f.line).collect::<Vec<_>>(),
            [6, 7, 8, 9]
        );
        assert!(hits.iter().all(|f| f.path == "lib/report.dart"
            && f.confidence == "medium"
            && f.related_files.is_empty()));
    }
}

#[test]
fn sql_ignores_callback_bodies_and_bound_data_but_checks_query_fragments() {
    let fixture = Fixture::new([(
        "lib/search.dart",
        r#"void run(String id) {
  queue.execute(() async {
    await save('path/$id');
  });
  queue.execute((value) => log('entry: $value'));
  db.rawQuery('select * from t where id = ?', ['${id}']);
  db.query('t', where: 'id = ?', whereArgs: ['$id']);
  db.execute(r'SELECT $id');
  db.execute('SELECT \$id');
  db.rawQuery('SELECT 1' /* $id */);
  db.execute(
    'SELECT name, title FROM t WHERE id = $id',
    [],
  );
  db.query('t', where: 'id = ${id}');
  db.rawQuery('SELECT ' + id);
  queue.execute(() => db.execute('SELECT $id'));
}"#,
    )]);
    let hits = findings_for(&fixture, "dart-sql-interpolation");
    assert_eq!(
        hits.iter()
            .map(|f| (f.line, f.end_line))
            .collect::<Vec<_>>(),
        [(11, 14), (15, 15), (16, 16), (17, 17)]
    );
    assert!(hits.iter().all(|f| f.path == "lib/search.dart"
        && f.confidence == "high"
        && f.related_files.is_empty()));
}

#[test]
fn process_and_path_parameter_names_require_executable_references() {
    let fixture = Fixture::new([(
        "lib/paths.dart",
        r#"void run(String command, String userPath) {
  File('userPath');
  File(r'$userPath');
  Process.run('command', []);
  Process.run('echo', [/* command */ 'ok']);
  File('input/$userPath');
  Process.run('echo', ['${command.trim()}']);
  File(userPath);
  Process.run(command, []);
}"#,
    )]);
    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-path-traversal".to_owned(), 6),
            ("dart-path-traversal".to_owned(), 8),
            ("dart-process-untrusted-argument".to_owned(), 7),
            ("dart-process-untrusted-argument".to_owned(), 9)
        ]
    );
}
