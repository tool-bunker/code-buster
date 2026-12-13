use super::super::analyze;
use super::super::analyze_with_functions;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn subprocess_policy_requires_keywords_on_the_actual_call() {
    for (source, expected) in [
        (
            "subprocess.run(['check=True', 'timeout=5', '.check_returncode('])\n",
            Some("py-subprocess-run-unchecked"),
        ),
        (
            "subprocess.run(build(check=True, timeout=5))\n",
            Some("py-subprocess-run-unchecked"),
        ),
        (
            "subprocess.run(['timeout=5'], check=False)\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "result = subprocess.run(build(timeout=5), check=True)\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "record(subprocess.run(command, check=True), timeout=5)\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "result = subprocess.run(command, check=True, timeout=None)\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "subprocess.run(command).check_returncode()\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "subprocess.run (\n    command,\n    check=False,  # deliberate exit policy\n    timeout=5,\n)\n",
            None,
        ),
        (
            "subprocess.run(command); subprocess.run(command, check=True, timeout=5)\n",
            Some("py-subprocess-run-unchecked"),
        ),
        (
            "subprocess.run(command, check=True); subprocess.run(command)\n",
            Some("py-subprocess-no-timeout"),
        ),
        (
            "subprocess.run(command, check=True, timeout=5); subprocess.run(command)\n",
            None,
        ),
        ("example = \"subprocess.run(command, check=True)\"\n", None),
    ] {
        let sources = BTreeMap::from([("process.py".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let functions = crate::function_sources::extract(context.sources());
        let all = analyze_with_functions(&context, &functions, None);
        let selected = all
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "py-subprocess-run-unchecked" | "py-subprocess-no-timeout"
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            selected
                .iter()
                .map(|finding| (
                    finding.code.as_str(),
                    finding.path.as_str(),
                    finding.line,
                    finding.confidence.as_str(),
                ))
                .collect::<Vec<_>>(),
            expected
                .map(|code| (code, "process.py", 1, "medium"))
                .into_iter()
                .collect::<Vec<_>>(),
            "{source}",
        );
        for code in ["py-subprocess-run-unchecked", "py-subprocess-no-timeout"] {
            assert_eq!(
                analyze_with_functions(&context, &functions, Some(code)),
                selected
                    .iter()
                    .filter(|finding| finding.code == code)
                    .cloned()
                    .collect::<Vec<_>>(),
                "{code}: {source}",
            );
        }
    }
}

#[test]
fn unchecked_subprocess_does_not_consume_the_file_timeout_finding() {
    let sources = BTreeMap::from([(
            "process.py".to_owned(),
            "subprocess.run(command)\nresult = subprocess.run(command, check=False)\nother = subprocess.run(command, check=True)\n"
                .to_owned(),
        )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let timeout = "py-subprocess-no-timeout";
    let unchecked = "py-subprocess-run-unchecked";
    let all = analyze_with_functions(&context, &[], None);
    for (rule, line) in [(unchecked, 1), (timeout, 2)] {
        let selected = analyze_with_functions(&context, &[], Some(rule));
        assert_eq!(selected.len(), 1);
        assert_eq!(selected[0].line, line);
        assert!(all.contains(&selected[0]));
    }
    assert_eq!(
        all.iter()
            .filter(|finding| finding.code == timeout || finding.code == unchecked)
            .count(),
        2,
    );
}

#[test]
fn reports_dangling_tasks_and_discarded_unchecked_subprocesses() {
    let sources = BTreeMap::from([(
        "async_work.py".to_owned(),
        r#"async def run():
    asyncio.create_task(save())
    asyncio.ensure_future(cleanup())
    retained = asyncio.create_task(index())
    await asyncio.create_task(refresh())
    subprocess.run(["formatter"])
    subprocess.run(["checked"], check=True)
    result = subprocess.run(["inspected"])
    return subprocess.run(["returned"])
    asyncio.create_task(documented())  # noqa: RUF006
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "py-asyncio-dangling-task" | "py-subprocess-run-unchecked"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("py-asyncio-dangling-task".to_owned(), 2),
            ("py-asyncio-dangling-task".to_owned(), 3),
            ("py-subprocess-run-unchecked".to_owned(), 6),
        ]
    );
}

#[test]
fn accepts_tasks_retained_by_multiline_expressions_and_nested_sync_work() {
    let sources = BTreeMap::from([(
        "retained.py".to_owned(),
        r#"async def run(values):
    def blocking_request():
        return requests.get(url)
    tasks = []
    tasks.append(prepare(")]}", r")", "escaped\"}", f"{values}]",
        asyncio.create_task(save())
    ))
    pending = [
        asyncio.create_task(process(value))
        for value in values
    ]
    asyncio.create_task(discarded())
"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "py-asyncio-dangling-task" | "py-async-blocking-call"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![("py-asyncio-dangling-task".to_owned(), 12)]);
}
