use super::*;
use crate::function_sources::extract;
use std::path::PathBuf;

#[test]
fn nested_python_handlers_own_their_decisions_without_shortening_the_registrar() {
    let source = r#"def register(router):
    if enabled:
        prepare()
    @router.get("/if")
    async def handler(
        request,
    ):
        if request:
            dispatch()
        if cached:
            reuse()
        def local(): return one if valid else two
    def other():
        if ready:
            send()
    if done:
        finish()"#;
    for text in [source.to_owned(), source.replace('\n', "\r\n")] {
        let sources = BTreeMap::from([("app.py".to_owned(), text)]);
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 2;
        config.max_function_lines = 12;
        let findings = analyze(&extract(&sources), &sources, &config);
        let decisions = findings
            .iter()
            .filter(|f| f.code == "complex-function")
            .map(|f| (f.line, f.message.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            decisions,
            [
                (1, "register complexity=3 cognitive=2"),
                (5, "handler complexity=3 cognitive=2")
            ]
        );
        let long = findings.iter().find(|f| f.code == "long-function").unwrap();
        assert_eq!((long.line, long.end_line), (1, 17));
    }
}

#[test]
fn script_options_are_not_decisions_but_real_handlers_and_cases_are() {
    let source = r#"function configure() {
  const options = { if: enabled, for: items, case: field, while: retry, catch: report };
  run({ catch : onError, switch: mode });
}
function apply(value) {
  try {
    switch (value) {
      case "first": return 1;
      case 'second': return 2;
    }
  } catch (error) { notify(error); }
}
listen(() => {
  if (active && ready) run();
  if (done) finish();
});"#;
    for path in ["src/app.js", "src/app.ts"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 2;
        config.cognitive_threshold = 1;
        let findings = analyze(&extract(&sources), &sources, &config);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].line, 5);
        assert!(findings[0].message.starts_with("apply complexity=4 "));
        assert_eq!(findings[1].line, 13);
        assert!(findings[1].message.starts_with("<anonymous> complexity=4 "));
    }
}

#[test]
fn final_python_handler_preserves_physical_length() {
    for ending in ["", "\n"] {
        let code = format!(
            "def register():\n    def respond():\n        if active:\n            reply(){ending}"
        );
        let sources = BTreeMap::from([("app.py".to_owned(), code)]);
        let mut config = Config::defaults(PathBuf::from("."));
        config.max_function_lines = 3;
        config.complexity_threshold = 1;
        let findings = analyze(&extract(&sources), &sources, &config);
        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].code, "long-function");
        assert_eq!(findings[0].end_line, 4);
        assert_eq!(findings[1].code, "complex-function");
        assert_eq!(findings[1].line, 2);
    }
}

#[test]
fn script_member_calls_do_not_count_as_handlers_or_loops() {
    let source = r#"function load() {
  queue.catch(report).catch(log);
  Symbol.for("cache");
  return request()
    .catch(report);
}"#;
    for path in ["worker.js", "worker.ts"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let mut config = Config::defaults(PathBuf::from("."));
        config.complexity_threshold = 1;
        config.cognitive_threshold = 1;
        assert!(analyze(&extract(&sources), &sources, &config).is_empty());
    }
}

#[test]
fn template_text_and_patterns_do_not_count_as_script_decisions() {
    let source = r#"function render(input) {
  const pattern = /if|for|while|catch/;
  return `if for case catch || ${input && `while ${input || fallback}`}`;
}"#;
    for path in ["view.ts", "view.js"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None, &[], None);
        assert_eq!((metrics.cyclomatic, metrics.cognitive), (3, 2));
        assert_eq!(metrics.length, 4);
    }
}

#[test]
fn generic_callback_controls_belong_to_the_callback() {
    let source = r#"function register() {
  install(function* <T extends Box<Item>>(item: T) {
    if (item.ready && item.active) yield item;
    if (item.cached) refresh();
  });
}"#;
    let sources = BTreeMap::from([("app.ts".to_owned(), source.to_owned())]);
    let functions = extract(&sources);
    let scores = functions
        .iter()
        .map(|f| (f.line, measure(f, None, &[], None).cyclomatic))
        .collect::<Vec<_>>();
    assert_eq!(scores, [(1, 1), (2, 4)]);
}

#[test]
fn object_methods_with_destructured_defaults_own_their_decisions() {
    let source = r#"function createView() {
  return {
    render({ title, compact = true } = {}) {
      if (compact) return `<b>${title || fallback}</b>`;
      return title;
    }
  };
}"#;
    let sources = BTreeMap::from([("view.js".to_owned(), source.to_owned())]);
    let functions = extract(&sources);
    let scores = functions
        .iter()
        .map(|f| (f.name.as_str(), measure(f, None, &[], None).cyclomatic))
        .collect::<Vec<_>>();
    assert_eq!(scores, [("createView", 1), ("render", 3)]);
}

#[test]
fn jsx_prose_is_not_control_flow_but_expressions_and_split_headers_are() {
    let source = r#"async function render(rows) {
  for await /* stream */ (const row of rows) {
    if
      (row.skip) continue;
    try { save(row); } catch { warn(); }
  }
  return <section>
    Ask for help if needed while we catch up
    {ready && <span>switch to preview</span>}
  </section>;
}"#;
    for path in ["view.tsx", "view.jsx"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        assert_eq!(measure(&functions[0], None, &[], None).cyclomatic, 5);
    }
}

#[test]
fn typed_generators_and_object_methods_own_their_decisions() {
    let source = r#"function build() {
  install(function* (value: string): Task<
    { payload: { count: number }; retry?: boolean; handle: () => void },
    Error
  > {
    if (value && ready) yield value;
  });
  return {
    read(fn: () => void, opts: { enabled: boolean; id: string }): { ok: boolean } {
      if (opts.enabled) fn();
      return { ok: true };
    },
    async plan(): Promise<{ ok: boolean } | { error: string }> {
      if (bad) throw reason;
      return { ok: true };
    }
  };
}"#;
    for code in [source.to_owned(), source.replace('\n', "\r\n")] {
        let sources = BTreeMap::from([("service.ts".to_owned(), code)]);
        let functions = extract(&sources);
        let scores = functions
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.line,
                    f.end_line,
                    measure(f, None, &[], None).cyclomatic,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            scores,
            [
                ("build", 1, 18, 1),
                ("<anonymous>", 2, 7, 3),
                ("read", 9, 12, 2),
                ("plan", 13, 16, 2),
            ]
        );
    }
}

#[test]
fn parenthesized_jsx_keeps_decisions_before_block_callbacks() {
    let source = r#"function render() {
  const panel = (
    <Panel disabled={busy || pending} onClick={() => {
      if (ready) submit();
    }} />
  );
  return active && panel;
}"#;
    for path in ["view.tsx", "view.jsx"] {
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let functions = extract(&sources);
        let scores = functions
            .iter()
            .map(|f| {
                (
                    f.name.as_str(),
                    f.line,
                    measure(f, None, &[], None).cyclomatic,
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(scores, [("render", 1, 3), ("<anonymous>", 3, 2)]);
    }
}

#[test]
fn callback_defaults_belong_to_the_callback_not_the_caller() {
    let source = r#"function register() {
  events.close = (
    code = choose(current || fallback)
  ): void => {
    if (code) record(code);
  };
  const submit = (value = read(input && ready)) => {
    if (value) save(value);
  };
  if (active) start();
}"#;
    for text in [source.to_owned(), source.replace('\n', "\r\n")] {
        let sources = BTreeMap::from([("events.ts".to_owned(), text)]);
        let functions = extract(&sources);
        let scores = functions
            .iter()
            .map(|f| (f.name.as_str(), measure(f, None, &[], None).cyclomatic))
            .collect::<Vec<_>>();
        assert_eq!(scores, [("register", 2), ("<anonymous>", 3), ("submit", 3)]);
    }
}

#[test]
fn jsx_case_prose_does_not_count_as_a_switch_label() {
    let source = r#"function render(kind) {
  switch (getKind(kind)) {
    case "first": return <p>First case.</p>;
    case labels.other: return <div>Other</div>;
    case .5: return <p>Half</p>;
    case value < limit: return <p>Low</p>;
  }
  return <p>Use this for the common case.</p>;
}"#;
    let sources = BTreeMap::from([("view.tsx".to_owned(), source.to_owned())]);
    let functions = extract(&sources);
    assert_eq!(measure(&functions[0], None, &[], None).cyclomatic, 5);
}

#[test]
fn python_counts_match_arms_but_not_soft_keywords_or_foreign_controls() {
    let source = r#"def choose(items, case):
    catch = switch = foreach = case
    match = pattern.match(case)
    for case in items:
        if case.ready and case.active:
            match case.value:
                case 1 if case.allowed:
                    case = case.next()
                case _:
                    return case
    return case"#;
    let sources = BTreeMap::from([("app.py".to_owned(), source.to_owned())]);
    let functions = extract(&sources);
    let metrics = measure(&functions[0], None, &[], None);
    assert_eq!(metrics.cyclomatic, 7);
    assert_eq!(metrics.cognitive, 8);
}

#[test]
fn python_interpolations_count_expressions_and_skip_literal_text() {
    let source = r####"def render(rows, value):
    example = "if and or {x or y}"
    label = rf"if {{for x in y}} {value or 'if or'}"
    text = f"""while {sum(x for x in rows if x)}
        {value:{width if wide else 4}}"""
    return f"{f'{value and label}'} {data["if"] or text}"  # if or"####;
    for text in [source.to_owned(), source.replace('\n', "\r\n")] {
        let sources = BTreeMap::from([("render.py".to_owned(), text)]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None, &[], None);
        assert_eq!(metrics.cyclomatic, 7);
        assert_eq!(metrics.length, 6);
    }
}

#[test]
fn python_continuations_and_comments_preserve_the_body_but_not_separator_lines() {
    let source = "def size(x):\n    a = (\nx // 2 if x else 1\n)\n# comment\n    return a // 2 or 1\n\n\ndef after(): pass\n";
    for text in [source.to_owned(), source.replace('\n', "\r\n")] {
        let sources = BTreeMap::from([("app.py".to_owned(), text)]);
        let functions = extract(&sources);
        let metrics = measure(&functions[0], None, &[], None);
        assert_eq!(metrics.cyclomatic, 3);
        assert_eq!(metrics.length, 6);
        assert_eq!(functions[1].line, 9);
    }
}
