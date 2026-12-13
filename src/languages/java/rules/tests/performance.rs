use super::*;

#[test]
fn reports_java_loop_performance_patterns() {
    let sources = BTreeMap::from([(
        "src/main/java/app/Scan.java".to_owned(),
        "class Scan {\n\
+  void scan(List<String> blocked, List<String> values) {\n\
+    String output = \"\";\n\
+    for (String value : values) {\n\
+      Pattern matcher = Pattern.compile(\"^[a-z]+$\");\n\
+      if (blocked.contains(value)) output += value;\n\
+    }\n\
+  }\n\
+}\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "java-pattern-compile-in-loop"
                        | "java-linear-membership-in-loop"
                        | "java-string-concat-in-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("java-string-concat-in-loop".to_owned(), 6),
            ("java-pattern-compile-in-loop".to_owned(), 5),
            ("java-linear-membership-in-loop".to_owned(), 6),
        ]
    );
}

#[test]
fn reports_simple_string_prepending_without_unrelated_rhs_matches() {
    let sources = BTreeMap::from([(
        "src/main/java/app/Padding.java".to_owned(),
        r#"class Padding {
  String padStart(String value, char pad, int length) {
    while (value.length() < length) {
      value = pad +
          /* preserve the growing suffix */ value;
    }
    return value;
  }
  void doubleUp(String value, int count) {
    for (int i = 0; i < count; i++) {
      value = value + value;
    }
  }
  void independent(List<String> items, char pad, Holder holder) {
    String value = "";
    for (String item : items) {
      value = pad + item;
      value = pad + holder.value;
      String perIteration = item;
      perIteration = pad + perIteration;
      // value = pad + value;
      String example = "value = pad + value;";
    }
    value = pad + value;
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-string-concat-in-loop")
            .map(|finding| (finding.path, finding.line, finding.confidence))
            .collect::<Vec<_>>(),
        vec![
            (
                "src/main/java/app/Padding.java".to_owned(),
                4,
                "high".to_owned()
            ),
            (
                "src/main/java/app/Padding.java".to_owned(),
                11,
                "high".to_owned()
            ),
        ]
    );
}

#[test]
fn accepts_java_loop_performance_safe_variants() {
    let sources = BTreeMap::from([(
        "src/main/java/app/SafeScan.java".to_owned(),
        "class SafeScan {\n\
+  String result = \"\";\n\
+  void scan(String pattern, Set<String> allowed, List<String> values) {\n\
+    Pattern stable = Pattern.compile(\"^[a-z]+$\");\n\
+    StringBuilder output = new StringBuilder();\n\
+    int result = 0;\n\
+    for (String value : values) {\n\
+      Pattern dynamic = Pattern.compile(pattern);\n\
+      String perIteration = \"\";\n\
+      perIteration += value;\n\
+      if (allowed.contains(value)) output.append(value);\n\
+      result += 1;\n\
+      // Pattern.compile(\"commented\");\n\
+      String example = \"Pattern.compile(\\\"literal\\\")\";\n\
+    }\n\
+  }\n\
+}\n"
            .replace("\n+", "\n"),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "java-pattern-compile-in-loop"
                    | "java-linear-membership-in-loop"
                    | "java-string-concat-in-loop"
            )
        })
        .collect::<Vec<_>>();
    assert!(selected.is_empty(), "unexpected findings: {selected:?}");
}
#[test]
fn reports_ignored_futures_and_indexed_linked_list_loops() {
    let sources = BTreeMap::from([(
        "src/main/java/app/AsyncWork.java".to_owned(),
        r#"class AsyncWork {
  void run(ExecutorService executor, LinkedList<String> queue) {
    executor.submit(this::work);
    CompletableFuture.runAsync(this::work);
    Future<?> retained = executor.submit(this::work);
    for (int index = 0; index < queue.size(); index++) {
      consume(queue.get(index));
    }
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| {
                matches!(
                    finding.code.as_str(),
                    "java-ignored-future" | "java-linked-list-indexed-loop"
                )
            })
            .map(|finding| (finding.code, finding.line))
            .collect::<Vec<_>>(),
        vec![
            ("java-ignored-future".to_owned(), 3),
            ("java-ignored-future".to_owned(), 4),
            ("java-linked-list-indexed-loop".to_owned(), 7),
        ]
    );
}

#[test]
fn accepts_observed_futures_and_reports_only_directly_discarded_results() {
    let sources = BTreeMap::from([(
        "src/main/java/app/AsyncWork.java".to_owned(),
        r#"class AsyncWork {
  void run(ExecutorService executor) {
    Future<?> retained =
        executor.submit(this::work);
    executor.submit(this::work).get();
    executor.submit(this::work);
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-ignored-future")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![6]
    );
}

#[test]
fn accepts_future_arguments_without_hiding_discarded_sibling_calls() {
    let sources = BTreeMap::from([(
        "src/main/java/app/AsyncWork.java".to_owned(),
        r#"class AsyncWork {
  void run(ScheduledExecutorService executor) {
    state.setScheduledTask(/* the result is retained by the owner */
        executor.schedule(this::work, 1, TimeUnit.SECONDS)
    );
    observe(
        executor.submit(this::work),
        callback);
    tasks.add(
        CompletableFuture.runAsync(this::work)
    );
    observe(callback,
        executor.submit(this::work) /* the second argument is the Future */);
    observe(
        executor.submit(this::work).get());
    if (ready)
        executor.submit(this::work);
    executor.schedule(this::work, 1, TimeUnit.SECONDS);
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-ignored-future")
            .map(|finding| (finding.line, finding.confidence))
            .collect::<Vec<_>>(),
        vec![(17, "high".to_owned()), (18, "high".to_owned())]
    );
}

#[test]
fn accepts_list_stream_future_results_but_keeps_consumer_discards() {
    let sources = BTreeMap::from([(
        "src/main/java/app/AsyncWork.java".to_owned(),
        r#"class AsyncWork {
  List<Future<?>> launch(List<Job> jobs, ExecutorService executor, CustomValues custom) {
    jobs.forEach(job ->
        executor.submit(job::run));
    jobs.stream().forEach(job ->
        executor.submit(job::run));
    jobs.stream().map(job -> {
        executor.submit(job::run);
        return completedFuture;
    }).toList();
    custom.stream().map(job ->
        executor.submit(job::run));
    other.jobs.stream().map(job ->
        executor.submit(job::run));
    executor.submit(this::work);
    return jobs.stream().map(job ->
        executor.submit(() -> {
            try { job.run(); } catch (Exception e) { log.error("failed", e); }
        })
    ).toList();
  }
  List<CompletableFuture<Void>> launchParallel(java.util.ArrayList<Job> jobs) {
    return jobs.parallelStream()
        .map((job) ->
            CompletableFuture.runAsync(job::run)
        ).toList();
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "java-ignored-future")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![4, 6, 8, 12, 14, 15]
    );
}

#[test]
fn accepts_submitted_future_tasks_retained_for_later_observation() {
    let sources = BTreeMap::from([(
        "src/main/java/app/AsyncWork.java".to_owned(),
        r#"class AsyncWork {
  Optional<FutureTask<Set<Location>>> run(ExecutorService executor) {
    FutureTask<Set<Location>> task = new FutureTask<>(this::work);
    tasks.add(task);
    executor.submit(task);
    return Optional.of(task);
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(
        analyze(&context)
            .into_iter()
            .all(|finding| finding.code != "java-ignored-future")
    );
}
