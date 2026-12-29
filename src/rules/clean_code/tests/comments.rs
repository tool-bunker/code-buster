use super::*;

#[test]
fn sharing_comment_scans_preserves_narration_and_skips_literal_examples() {
    let sources = sources(&[
        (
            "lib/service.dart",
            "// final result = legacy.load();\n// First, we load the cache.\nloadCache();",
        ),
        (
            "lib/example.dart",
            "final sample = '''\n// Now we load the cache.\n''';",
        ),
    ]);
    let context = unchanged(&sources);
    let expected = crate::generated_code_risks::analyze(&context, |_| true);
    assert_eq!(expected.len(), 1);
    assert_eq!(expected[0].code, "narrating-implementation-comment");
    assert_eq!(expected[0].line, 2);
    assert!(context.comment_cache("lib/service.dart").get().is_none());
    assert_eq!(
        commented_out_code(&context, &CleanFiles::default()).len(),
        1
    );
    assert!(context.comment_cache("lib/service.dart").get().is_some());
    assert_eq!(
        crate::generated_code_risks::analyze(&context, |_| true),
        expected
    );
    assert!(context.comment_cache("lib/example.dart").get().is_none());
}

#[test]
fn distinguishes_disabled_code_from_prose_and_documented_examples() {
    let sources = sources(&[
        (
            "lib/service.dart",
            "// final result = legacy.load();\n// Keep this ordering because the server requires it.\n// Example: call load before save.\n// finish(value);",
        ),
        (
            "src/generator.py",
            "# return legacy();\n# ContentType.toString already handles this;",
        ),
        (
            "middleware/example.go",
            "// A route may look like:\n\
// r.Get(\"/long\", handler)\n\
const route = true\n\
// e.g. foo.a = 0;\n\
const assignment = true\n\
// P[m, n] \\approx 1 - e^{-m^2/2n}\n\
const probability = true\n\
// run();\n\
// Here's a snippet for generated output:",
        ),
        (
            "src/visitor.js",
            "return {\n\
// var {x} = value;\n\
ObjectPattern: checkPattern,\n\
// var value = {x: 'y'}\n\
ObjectExpression: checkObject,\n\
}\n\
if (ready ||\n\
// new (a().b)(); new (a.b().c)();\n\
fallback) run();",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = commented_out_code(&context, &CleanFiles::default());

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("lib/service.dart", 1), ("src/generator.py", 1)]
    );
}

#[test]
fn groups_commented_code_per_file() {
    let sources = sources(&[(
        "src/legacy.cs",
        "// var first = legacy.Load();\n\
             // first.Run();\n\
             int active = 1;\n\
             // return legacy.Save();",
    )]);
    let context = unchanged(&sources);

    assert_eq!(
        commented_out_code(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn finds_disabled_code_after_literal_and_documentation_candidates() {
    let sources = sources(&[
        (
            "src/scanner.py",
            "text = '''\n# return phantom();\n'''\n# return legacy();",
        ),
        (
            "src/scanner.rs",
            "/// return documented();\npub fn documented() {}\n// return legacy();",
        ),
    ]);
    let context = unchanged(&sources);

    assert_eq!(
        commented_out_code(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [
            ("src/scanner.py".to_owned(), 4),
            ("src/scanner.rs".to_owned(), 3)
        ]
    );
}

#[test]
fn requires_placeholder_exposure_or_repeated_use() {
    let sources = sources(&[(
        "src/api.ts",
        "/// pub struct Foo {}\n/** public class Bar {} */\nexport class Foo {}\n\
function small() { let dummy = make(); return dummy + dummy; }\n\
function broad() {\n\
  let dummy = make();\n\
  prepare();\n\
  validate();\n\
  transform();\n\
  persist();\n\
  notify();\n\
  audit();\n\
  return dummy + dummy;\n\
}",
    )]);
    let context = unchanged(&sources);
    let findings = placeholder_identifiers(&context, &CleanFiles::default());

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("placeholder-identifier", "src/api.ts", 3),
            ("placeholder-identifier", "src/api.ts", 6),
        ]
    );
}

#[test]
fn preserves_placeholder_case_unicode_suffixes_and_non_candidate_scope_transitions() {
    let sources = sources(&[(
        "src/identifiers.ts",
        "function settled() {\r\n  const unrelated = input;\r\n}\r\n\
const FoO٤٥ = input;\r\nclass BaR12 {}\r\nconst football = input;\r\n\
const DUMMY2Model = input;\r\n// const baz = input;\r\n\
const text = 'const stuff = input;';\r\n",
    )]);
    let context = unchanged(&sources);
    let findings = placeholder_identifiers(&context, &CleanFiles::default());
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("placeholder-identifier", "src/identifiers.ts", 4),
            ("placeholder-identifier", "src/identifiers.ts", 5),
        ]
    );
}

#[test]
fn ignores_placeholder_identifiers_in_python_main_demos() {
    let sources = sources(&[
        (
            "src/repr.py",
            "if __name__ == \"__main__\":\n    class Foo:\n        pass\n    foo = Foo()\n    print(foo)\n\nclass Bar:\n    pass\nbar = Bar()\nprint(Bar)\n",
        ),
        (
            "src/nested.py",
            r#"if ready:
    if __name__ == "__main__":
        if enabled:
            if __name__ == "__main__":
                class Foo:
                    pass
                first = Foo()

# A comment does not end the guarded demo.
                prepare()
                process()
                finish()
                second = Foo()
        class Bar:
            pass
        first = Bar()

# The outer main guard still contains this declaration.
        prepare()
        process()
        finish()
        second = Bar()
class Dummy:
    pass
"#,
        ),
        (
            "src/repeated.py",
            r#"example = 'if __name__ == "__main__":'
class Foo:
    pass
if __name__ == "__main__":
    class Bar:
        pass
    first = Bar()

    prepare()
    process()
    finish()
    second = Bar()
class Baz:
    pass
if __name__ == "__main__":
    class Dummy:
        pass
    first = Dummy()

    prepare()
    process()
    finish()
    second = Dummy()
"#,
        ),
    ]);
    let context = unchanged(&sources);

    assert_eq!(
        placeholder_identifiers(&context, &CleanFiles::default())
            .iter()
            .map(|finding| (finding.path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("src/nested.py", 23),
            ("src/repeated.py", 2),
            ("src/repeated.py", 13),
            ("src/repr.py", 7),
        ]
    );
}

#[test]
fn recognizes_documented_samples_and_prose_without_hiding_disabled_calls() {
    let sources = sources(&[
        (
            "src/fenced.rs",
            "// Usage of the accumulator:\n// ```rust\n// let sum = accumulate();\n// sum.finish();\n// ```\nfn active() {}",
        ),
        (
            "src/asn1.rs",
            "// PrivateKeyInfo ::= SEQUENCE {\n// attributes [0] IMPLICIT Attributes OPTIONAL }\nfn active() {}",
        ),
        (
            "src/prose.py",
            "# Single-flight lease: compilation is shared.\n# compile. The lease is best-effort;\n# it. Cancelling first guarantees no callback runs;\npass",
        ),
        (
            "src/config.rs",
            "// Next.js: next.config.{js,mjs,ts}\nfn active() {}",
        ),
        (
            "src/foreign.rs",
            "// interface Foo { new<T>(arg: any): any }\nfn active() {}",
        ),
        (
            "src/api.ts",
            "// Target API:\n// let s = net.connect({port: 80});\nexport const active = true;",
        ),
        (
            "src/sample.rs",
            "let example = r###\"\n// legacy.run();\n\"###;\nfn active() {}",
        ),
        ("src/template.mjs", "const sample = `\n// legacy.run();\n`;"),
        (
            "src/live.rs",
            "// DEV ONLY: Enable to inspect the buffer.\n// _dump(ctx);\n// legacy.run();",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = commented_out_code(&context, &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "commented-out-code");
    assert_eq!(findings[0].path, "src/live.rs");
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].confidence, "high");
    assert!(findings[0].related_files.is_empty());
}

#[test]
fn distinguishes_formula_and_annotation_prose_from_disabled_implementations() {
    let sources = sources(&[
        (
            "src/formula.rs",
            "// Finds intersection of the line defined by\n// L = L0 * (1 - t) + t * L1;\n// C = t * C1;\nfn active() {}",
        ),
        (
            "src/alternative.rs",
            "// NOTE: This could be simplified to:\n// cluster_far = cluster_near * ratio;\nfn active() {}",
        ),
        (
            "src/situation.js",
            "// Take the following situation:\n// req1 = client.request('GET', '/');\nexport const active = true;",
        ),
        (
            "src/annotation.rs",
            "// TODO(owner): Currently this fast fn won't throw like `disabled`;\nfn active() {}",
        ),
        (
            "src/disabled.rs",
            "fn active() {\n  // TODO(owner): restore the fallback;\n  // if (ready()) {\n  //   fallback(nested(value));\n  // }\n}\n",
        ),
        (
            "src/strings.rs",
            "const SAMPLE: &str = r###\"\n// fallback(nested(value));\n\"###;\n",
        ),
        ("tests/disabled.rs", "// fallback(nested(value));"),
    ]);
    let context = unchanged(&sources);
    let findings = commented_out_code(&context, &CleanFiles::default());
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "commented-out-code");
    assert_eq!(findings[0].path, "src/disabled.rs");
    assert_eq!(findings[0].line, 3);
    assert_eq!(findings[0].confidence, "high");
    assert!(findings[0].related_files.is_empty());
}
