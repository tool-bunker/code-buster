mod comments;
mod mutable_state;
mod peer_naming;
mod policy_literals;

use super::*;
use std::collections::{BTreeMap, BTreeSet};

#[test]
fn reports_all_clean_code_rules_in_repository_order() {
    let sources = sources(&[
        ("lib/account.dart", "class Account {\n  int balance = 0;\n}"),
        ("lib/comment.dart", "// final result = legacy.load();"),
        ("lib/download.dart", "if (size >= 30) stop();"),
        (
            "lib/registration.dart",
            "void registerUser() {\n  validate();\n  database.save(user);\n  client.post(request);\n  File('audit').writeAsString(event);\n  normalize();\n  updateCache();\n  notifyUser();\n  finish();\n}",
        ),
        (
            "lib/decision.dart",
            "void decide() {\n  if (a) act();\n  if (b) act();\n  if (c) act();\n  if (d) act();\n  if (e) act();\n  if (f) act();\n  if (g) act();\n  if (h) act();\n  if (i) act();\n}",
        ),
        ("lib/upload.dart", "if (size > 30) reject();"),
        ("src/api.ts", "export class Foo {}"),
        ("lib/services/PaymentService.dart", ""),
        ("lib/services/audit_service.dart", ""),
        ("lib/services/cache_service.dart", ""),
        ("lib/services/mail_service.dart", ""),
        ("lib/services/order_service.dart", ""),
        ("lib/services/user_service.dart", ""),
    ]);
    let base = self::sources(&[("lib/decision.dart", "void decide() { act(); }")]);
    let changed = set(&["lib/account.dart"]);
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
    let findings = analyze(&context);

    for expected in &findings {
        assert_eq!(
            analyze_selected(&context, Some(&expected.code)),
            std::slice::from_ref(expected),
            "{}",
            expected.code
        );
    }

    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.code.as_str(),
                finding.severity.as_str(),
                finding.path.as_str(),
                finding.line,
                finding.end_line,
                finding.confidence.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                "public-mutable-state",
                "info",
                "lib/account.dart",
                2,
                0,
                "high",
            ),
            (
                "commented-out-code",
                "info",
                "lib/comment.dart",
                1,
                0,
                "high",
            ),
            ("placeholder-identifier", "info", "src/api.ts", 1, 0, "high",),
            (
                "mixed-boundary-responsibility",
                "info",
                "lib/registration.dart",
                1,
                0,
                "medium",
            ),
            (
                "repeated-policy-literal",
                "info",
                "lib/download.dart",
                1,
                0,
                "medium",
            ),
            (
                "inconsistent-peer-file-naming",
                "info",
                "lib/services/PaymentService.dart",
                1,
                0,
                "high",
            ),
            (
                "changed-public-api-without-test",
                "info",
                "lib/account.dart",
                1,
                0,
                "medium",
            ),
            (
                "changed-complexity-regression",
                "info",
                "lib/decision.dart",
                1,
                11,
                "high",
            ),
        ]
    );
    assert_eq!(
        findings[0].message,
        "public mutable field `balance` exposes writable state"
    );
    assert_eq!(
        findings[3].message,
        "registerUser directly coordinates persistence, network, filesystem boundaries"
    );
    assert_eq!(
        findings[4].message,
        "policy literal `30` for `size` appears 2 times without a shared name"
    );
    assert_eq!(
        findings[4].related_files,
        vec!["lib/upload.dart".to_owned()]
    );
    assert_eq!(
        findings[7].message,
        "decide complexity increased from 1 to 10"
    );
}

#[test]
fn mixed_boundary_ignores_control_blocks_and_regex_exec_calls() {
    let sources = sources(&[(
        "src/plugin.ts",
        "export async function main(source: string) {\n\
  if (source.length > 0) {\n\
    readFile(source);\n\
    logger.warn(source);\n\
    fetch(source);\n\
  }\n\
}\n\
export function handler(source: string) {\n\
  const matcher = /asset/g;\n\
  matcher.exec(source);\n\
  readFile(source);\n\
  logger.warn(source);\n\
  return source;\n\
}",
    )]);
    let context = unchanged(&sources);

    assert!(mixed_boundary_responsibilities(&context, &CleanFiles::default()).is_empty());
}

#[test]
fn changed_public_api_accepts_a_concept_related_changed_test() {
    let sources = sources(&[(
        "lib/user_service.dart",
        "class UserService { void save() {} }",
    )]);
    let base = BTreeMap::new();
    let uncovered_paths = set(&["lib/user_service.dart"]);
    let uncovered = SourceAnalysisContext::new(&sources, &base, &uncovered_paths, true);
    assert_eq!(changed_public_api_without_test(&uncovered).len(), 1);

    let covered_paths = set(&["lib/user_service.dart", "test/user_service_test.dart"]);
    let covered = SourceAnalysisContext::new(&sources, &base, &covered_paths, true);
    assert!(changed_public_api_without_test(&covered).is_empty());
}

#[test]
fn complexity_regression_requires_a_large_threshold_crossing() {
    let sources = sources(&[
        (
            "lib/large.dart",
            "void decide() {\nif(a){}\nif(b){}\nif(c){}\nif(d){}\nif(e){}\nif(f){}\nif(g){}\nif(h){}\nif(i){}\n}",
        ),
        (
            "lib/small.dart",
            "void choose() {\nif(a){}\nif(b){}\nif(c){}\n}",
        ),
    ]);
    let base = self::sources(&[
        ("lib/large.dart", "void decide() { act(); }"),
        ("lib/small.dart", "void choose() { act(); }"),
    ]);
    let changed = BTreeSet::new();
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);

    let findings = changed_complexity_regressions(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "lib/large.dart");
}

#[test]
fn requires_external_apis_for_structural_boundary_advice() {
    let sources = sources(&[
        (
            "src/state.rs",
            "fn reload_buffer() {\n  let values = state.update(cx);\n  headers.insert(key, value);\n  let file = buffer.file();\n  client.send(values);\n  std::thread::spawn(move || finish());\n  prepare();\n  normalize();\n  finish();\n}",
        ),
        (
            "src/comments.rs",
            "fn render() {\n  let sample = r###\"\ndatabase.save(value);\nclient.post(value);\nFile(path);\n\"###;\n  // database.save(value); client.post(value); File(path);\n  prepare();\n  finish();\n}",
        ),
        (
            "src/service.dart",
            "void registerUser() {\n  database.save(user);\n  client.post(request);\n  File(path).writeAsString(event);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = mixed_boundary_responsibilities(&context, &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "mixed-boundary-responsibility");
    assert_eq!(findings[0].path, "src/service.dart");
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[0].confidence, "medium");
    assert!(findings[0].related_files.is_empty());
}

#[test]
fn complexity_growth_ignores_comment_decisions_and_raw_sample_bodies() {
    let source = "fn decide() {\n  let example = r###\"\nif a { act(); }\nif b { act(); }\nif c { act(); }\nif d { act(); }\nif e { act(); }\nif f { act(); }\nif g { act(); }\nif h { act(); }\nif i { act(); }\n\"###;\n  // if a && b || c { act(); }\n  run();\n}";
    let sources = sources(&[("src/decision.rs", source)]);
    let base = self::sources(&[("src/decision.rs", "fn decide() { run(); }")]);
    let changed = set(&["src/decision.rs"]);
    let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
    assert!(changed_complexity_regressions(&context).is_empty());
}

#[test]
fn preserves_explicit_process_boundary_positives() {
    let sources = sources(&[(
        "src/publish.dart",
        "void publish() {\n  database.save(record);\n  client.post(request);\n  Process.run(command, args);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
    )]);
    let context = unchanged(&sources);
    let findings = mixed_boundary_responsibilities(&context, &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].path, "src/publish.dart");
    assert_eq!(
        findings[0].message,
        "publish directly coordinates persistence, network, process boundaries"
    );
}

fn unchanged(sources: &BTreeMap<String, String>) -> SourceAnalysisContext<'_> {
    SourceAnalysisContext::unchanged(sources)
}

fn sources(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect()
}

fn set(paths: &[&str]) -> BTreeSet<String> {
    paths.iter().map(|path| (*path).to_owned()).collect()
}

#[test]
fn two_substantial_boundary_groups_need_four_distinct_functions_each() {
    let files = |network: usize, io: &str| {
        let mut code = String::new();
        for (prefix, count, operation) in [("load", 4, io), ("send", network, "client.post(url)")] {
            for i in 0..count {
                code.push_str(&format!("fn {prefix}_{i}() {{\n start();\n // db.insert();\n prepare();\n {operation};\n clean();\n finish();\n}}\n"));
            }
        }
        sources(&[("src/worker.rs", &code)])
    };
    let positive = files(4, "readFile(path)");
    let findings = analyze_selected(&unchanged(&positive), Some("mixed-file-responsibilities"));
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "mixed-file-responsibilities");
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[0].confidence, "medium");
    for negative in [
        files(3, "readFile(path)"),
        files(4, "Row::File(key)"),
        files(4, "Row::Directory(key)"),
    ] {
        assert!(
            mixed_boundary_responsibilities(&unchanged(&negative), &CleanFiles::default())
                .is_empty()
        );
    }
}

#[test]
fn responsibility_spans_cover_multiline_declarations_and_named_arrows() {
    for (path, code) in [
        (
            "src/send.ts",
            "export const publish = async (\n  input: Input & { id: string },\n) => {\n  db.save(input);\n  await fetch(url);\n  writeFile(path);\n  finish();\n};",
        ),
        (
            "src/send.js",
            "async function publish(\n  input,\n) {\n  db.save(input);\n  await fetch(url);\n  writeFile(path);\n  finish();\n}",
        ),
        (
            "src/send.cs",
            "public void publish(\n  Data input)\n{\n  db.save(input);\n  client.post(url);\n  writeFile(path);\n  finish();\n}",
        ),
        (
            "src/send.py",
            "@decorator\nasync def publish(\n    input: dict,\n) -> None:\n    db.save(input)\n    with open(path) as output:\n        send(output)\n    requests.post(url)\n    finish()",
        ),
    ] {
        let sources = sources(&[(path, &code.replace('\n', "\r\n"))]);
        let findings =
            mixed_boundary_responsibilities(&unchanged(&sources), &CleanFiles::default());
        assert_eq!(findings.len(), 1, "{path} {findings:?}");
        assert_eq!(findings[0].code, "mixed-boundary-responsibility");
        assert_eq!(findings[0].line, if path.ends_with(".py") { 2 } else { 1 });
        assert_eq!(
            findings[0].message,
            "publish directly coordinates persistence, network, filesystem boundaries"
        );
    }
}

#[test]
fn nested_functions_literals_and_adjacent_declarations_do_not_leak_boundaries() {
    let sources = sources(&[
        (
            "src/render.ts",
            "export function render() {\n db.save(input);\n fetch(url);\n const nested = () => {\n  writeFile(path);\n };\n const text = `\n readFile(path);\n `;\n finish();\n}",
        ),
        (
            "src/render.py",
            "def render():\n    db.save(input)\n    fetch(url)\n    def nested():\n        readFile(path)\n    # subprocess.run(cmd)\n    text = '''\n    logger.warn()\n    '''\n    finish()\n\ndef other():\n    readFile(path)\n",
        ),
        (
            "src/render.cs",
            "void dispatch();\nif (check(\n  id)) {\n  db.save(input);\n  fetch(url);\n  writeFile(path);\n  finish();\n  clean();\n}\n",
        ),
    ]);
    assert!(
        mixed_boundary_responsibilities(&unchanged(&sources), &CleanFiles::default()).is_empty()
    );
}

#[test]
fn browser_properties_are_not_navigation_or_telemetry() {
    let code = "function draw() {\n  const connection = navigator.connection;\n  track.style.height = size;\n  fetch(url);\n  start();\n  drawFrame();\n  finish();\n}";
    let files = sources(&[("src/scroll.js", code)]);
    assert!(mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).is_empty());
    let positive = code
        .replace("navigator.connection", "Navigator.of(context)")
        .replace("track.style.height = size", "analytics.track(size)");
    let files = sources(&[("src/route.js", &positive)]);
    assert_eq!(
        mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).len(),
        1
    );
}

#[test]
fn python_continuations_keep_the_body_and_exclude_default_arguments() {
    let code = "def send(\n    client=fetch(url),\n):\n    db.save(value)\n    result = build(\n        value,\n)\n    with open(path) as output:\n        output.write(result)\n    return result";
    let files = sources(&[("src/worker.py", code)]);
    assert!(mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).is_empty());
    let extended = code.replace("return result", "httpx.post(url)\n    return result");
    let files = sources(&[("src/worker.py", &extended)]);
    assert_eq!(
        mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).len(),
        1
    );
}

#[test]
fn diagnostic_logging_is_not_an_independent_external_system() {
    let code = "def convert(path):\n    logger.info(path)\n    with open(path) as output:\n        subprocess.run(args, stdout=output)\n    prepare()\n    clean()\n    finish()\n    return path";
    let files = sources(&[("src/worker.py", code)]);
    assert!(mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).is_empty());
    let positive = code.replace("logger.info(path)", "metrics.increment(counter)");
    let files = sources(&[("src/worker.py", &positive)]);
    assert_eq!(
        mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default()).len(),
        1
    );
}

#[test]
fn file_groups_include_python_methods_and_block_arrows() {
    let mut python = String::from("class Worker:\n");
    let mut script = String::new();
    for (index, call) in [
        "db.save(x)",
        "db.load(x)",
        "client.post(x)",
        "fetch(x)",
        "subprocess.run(x)",
        "subprocess.call(x)",
    ]
    .iter()
    .enumerate()
    {
        python.push_str(&format!("    def step{index}(\n        self, x,\n    ):\n        prepare()\n        {call}\n        clean()\n        finish()\n        return x\n"));
        script.push_str(&format!("export const step{index} = (\n  x: Data,\n) => {{\n  prepare();\n  {call};\n  clean();\n  return x;\n}};\n"));
    }
    let files = sources(&[
        ("src/worker.py", &python),
        ("src/worker.mts", &script),
        ("tests/worker.py", &python),
    ]);
    let findings = mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default());
    assert_eq!(findings.len(), 2, "{findings:?}");
    assert!(
        findings
            .iter()
            .all(|f| f.code == "mixed-file-responsibilities" && f.confidence == "medium")
    );
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[1].line, 2);
}

#[test]
fn nested_script_helpers_preserve_unicode_offsets_and_outer_calls() {
    let code = r#"// Före
function publish() {
    const title = "日本語";
    db.save(title);
    const helper = () => {
        const label = "🎨";
        navigate(label);
    };
    fetch(url);
    writeFile(path);
}"#;
    let files = sources(&[("src/worker.ts", code)]);
    let findings = mixed_boundary_responsibilities(&unchanged(&files), &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 2);
    assert_eq!(
        findings[0].message,
        "publish directly coordinates persistence, network, filesystem boundaries"
    );
}

#[test]
fn one_line_python_helpers_own_their_boundary_calls() {
    let code = "def prepare(item):\n    db.save(item)\n    fetch(url)\n    async def store(): writeFile(path)\n    def run(): subprocess.run(cmd)\n    schedule(store)\n    schedule(run)\n    return item";
    let inputs = sources(&[("src/task.py", code)]);
    assert!(
        mixed_boundary_responsibilities(&unchanged(&inputs), &CleanFiles::default()).is_empty()
    );
    let direct = code.replace("schedule(store)", "writeFile(path)");
    let inputs = sources(&[("src/task.py", &direct)]);
    let findings = mixed_boundary_responsibilities(&unchanged(&inputs), &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(
        findings[0].message,
        "prepare directly coordinates persistence, network, filesystem boundaries"
    );
}

#[test]
fn changed_script_configuration_keys_are_not_branch_growth() {
    let path = "src/options.ts";
    let base = sources(&[(path, "function setup() { initialize(); }")]);
    let changed = set(&[path]);
    for (statement, expected) in [
        ("run({ catch: handle });", 0),
        ("task.catch(handle);", 0),
        ("show(<p>Wait for help if needed</p>);", 0),
        ("show(<p>Common case.</p>);", 0),
        ("run((arg = value || other) => { send(arg); });", 0),
        ("switch (kind) { case 1: run(); }", 1),
        ("const value = data?.field ?? fallback;", 0),
        ("run(() => { if (failed) handle(); });", 0),
        ("const value = active ? start() : stop();", 1),
        ("try { run(); } catch (error) { handle(error); }", 1),
        ("if (failed) handle();", 1),
    ] {
        let code = format!(
            "function setup() {{\n{}}}",
            format!("{statement}\n").repeat(10)
        );
        let current = sources(&[(path, &code)]);
        let context = SourceAnalysisContext::new(&current, &base, &changed, true);
        assert_eq!(changed_complexity_regressions(&context).len(), expected);
    }
}
