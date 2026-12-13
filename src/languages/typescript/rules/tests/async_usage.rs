use super::super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;
use std::collections::BTreeMap;

#[test]
fn keeps_stream_backpressure_separate_from_finite_iteration_advice() {
    let sources = BTreeMap::from([(
        "src/stream.ts".to_owned(),
        "while (true) {\n\
               await sendFrame(connection);\n\
               for (const item of pending) {\n\
                 await save(item);\n\
               }\n\
             }\n\
             for await (const chunk of stream) {\n\
               await write(chunk);\n\
             }\n\
             for (const item of items) {\n\
               register(async () => {\n\
                 await deferred(item);\n\
               });\n\
             }\n"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-await-in-loop")
            .map(|finding| (finding.line, finding.related_files))
            .collect::<Vec<_>>(),
        [(4, vec![])]
    );
}

#[test]
fn distinguishes_imported_event_waits_from_unrelated_once_calls() {
    let sources = BTreeMap::from([
            ("src/events.js".to_owned(),
             "const { once: onEvent } = require('node:events');\nwhile (buffer.length < size) {\nawait onEvent(input, 'readable');\n}\n".to_owned()),
            ("src/events.ts".to_owned(),
             "import { once } from 'events';\nfor (const item of items) {\nawait once(item, 'ready');\nawait save(item);\n}\n".to_owned()),
            ("src/unrelated.ts".to_owned(),
             "const example = \"import { once } from 'events'\";\nfor (const item of items) {\nawait once(item);\n}\n".to_owned()),
        ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-await-in-loop")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [
            ("src/events.ts".to_owned(), 4),
            ("src/unrelated.ts".to_owned(), 3),
        ]
    );
}

#[test]
fn retains_loop_awaits_when_event_bindings_are_fake_shadowed_or_reassigned() {
    let sources = BTreeMap::from([
        (
            "src/shadowed.ts".to_owned(),
            "import { once } from 'node:events';\n\
                 async function process(once: (item: string) => Promise<void>) {\n\
                   for (const item of items) {\n\
                     await once(item);\n\
                   }\n\
                 }\n"
            .to_owned(),
        ),
        (
            "src/reassigned.ts".to_owned(),
            "import { once } from 'events';\n\
                 once = customAsyncWork;\n\
                 for (const item of items) {\n\
                   await once(item);\n\
                 }\n"
            .to_owned(),
        ),
        (
            "src/local.js".to_owned(),
            "const { once: onEvent } = require('events');\n\
                 async function process() {\n\
                   const onEvent = customAsyncWork;\n\
                   for (const item of items) {\n\
                     await onEvent(item);\n\
                   }\n\
                 }\n"
            .to_owned(),
        ),
        (
            "src/comment.js".to_owned(),
            "// import { once } from 'events'\n\
                 const work = customAsyncWork;\n\
                 for (const item of items) {\n\
                   await once(item);\n\
                 }\n"
            .to_owned(),
        ),
        (
            "src/literal.js".to_owned(),
            "const example = \"import { once } from 'events'\"\n\
                 const work = customAsyncWork;\n\
                 for (const item of items) {\n\
                   await once(item);\n\
                 }\n"
            .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "ts-await-in-loop")
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [
            ("src/comment.js".to_owned(), 4),
            ("src/literal.js".to_owned(), 4),
            ("src/local.js".to_owned(), 5),
            ("src/reassigned.ts".to_owned(), 4),
            ("src/shadowed.ts".to_owned(), 4),
        ]
    );
}

#[test]
fn accepts_intentional_waits_inside_loops() {
    let sources = BTreeMap::from([(
        "src/retry.ts".to_owned(),
        "for (const attempt of attempts) {\n\
  await sleep(100);\n\
  await this._wait(delay);\n\
  await new Promise((resolve) => setTimeout(resolve, delay));\n\
  await options.backoff(attempt);\n\
  await process(attempt);\n\
}\n"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "ts-await-in-loop")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![6]);
}

#[test]
fn reports_async_foreach_callbacks_across_lines() {
    let sources = BTreeMap::from([(
        "src/tasks.ts".to_owned(),
        "items.forEach(async (item) => save(item));\n\
items.forEach(\n\
  async function (item) { await save(item); }\n\
);\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "js-async-foreach")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        [1, 2]
    );
}

#[test]
fn accepts_awaitable_async_iteration_patterns_and_masked_examples() {
    let sources = BTreeMap::from([(
        "src/iteration.ts".to_owned(),
        "items.forEach((item) => save(item));\n\
for (const item of items) { await save(item); }\n\
await Promise.all(items.map(async (item) => save(item)));\n\
// items.forEach(async (item) => save(item));\n\
const example = 'items.forEach(async () => work())';\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(
        analyze(&context)
            .iter()
            .all(|finding| finding.code != "js-async-foreach")
    );
}
