use super::*;

#[test]
fn distinguishes_lock_guards_from_copied_and_extracted_values() {
    let source = r#"use parking_lot::Mutex;
async fn copied() {
    let id = *self.id.lock();
    consume(id).await;
}
async fn extracted() {
    let mut examples =
        std::mem::take(&mut *finished.lock().unwrap());
    consume(&mut examples).await;
}
async fn retained() {
    let guard =
        self.values
            .lock();
    consume(&guard).await;
}
async fn standard() {
    let guard = values.lock().unwrap();
    consume(&guard).await;
}
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-sync-lock-across-await")
        .map(|finding| (finding.line, finding.confidence))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![(12, "high".to_owned()), (18, "high".to_owned())]
    );
}

#[test]
fn does_not_count_nested_future_awaits_as_guard_suspension() {
    let source = r#"use parking_lot::Mutex;
async fn spawn_tasks() {
    let mut tasks = self.tasks.lock();
    tasks.push(spawn(async move {
        work().await;
    }));
}
async fn retained() {
    let guard = self.values.lock();
    let task = async { work().await; };
    consume(&guard).await;
}
async fn nested_guard() {
    spawn(async move {
        let guard = self.values.lock();
        work(&guard).await;
    });
}
"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-sync-lock-across-await")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    assert_eq!(selected, vec![9, 15]);
}

#[test]
fn reports_nested_async_blocking_calls_once_and_keeps_filesystem_risks() {
    let source = r#"async fn work() {
    let nested = async {
        std::fs::read(path);
        std::fs::create_dir_all(path);
    };
    tokio::task::spawn_blocking(|| {
        std::fs::read(other_path);
    }).await;
    smol::unblock(|| std::fs::write(path, bytes)).await;
    let example = "std::thread::sleep(delay)";
    // std::fs::remove_file(path);
}"#;
    let selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-blocking-call-in-async")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        selected,
        vec![("src/lib.rs".to_owned(), 3), ("src/lib.rs".to_owned(), 4)]
    );
}

#[test]
fn resolves_imported_offloads_without_hiding_async_tasks_or_eager_arguments() {
    let source = r#"use deno_core::unsync::spawn_blocking;
use tokio::task::spawn_blocking as blocking;
async fn work() {
    spawn_blocking(move || {
        std::fs::read(path);
    });
    blocking(|| std::fs::write(path, bytes));
    tokio::task::spawn_blocking({
        std::fs::remove_file(path);
        || {}
    });
    spawn_blocking(|| async {
        std::fs::create_dir_all(path);
    });
    spawn_subcommand(async {
        std::fs::remove_dir_all(path);
    });
    let example = "spawn_blocking(|| std::fs::read(path))";
    // std::fs::read(path);
}"#;
    let mut selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-blocking-call-in-async")
        .map(|finding| (finding.path, finding.line, finding.confidence))
        .collect::<Vec<_>>();
    selected.sort();
    assert_eq!(
        selected,
        vec![
            ("src/lib.rs".to_owned(), 9, "high".to_owned()),
            ("src/lib.rs".to_owned(), 13, "high".to_owned()),
            ("src/lib.rs".to_owned(), 16, "high".to_owned()),
        ]
    );
}

#[test]
fn keeps_unknown_shadowed_and_out_of_scope_offload_names_reportable() {
    for source in [
        r#"use custom::spawn_blocking;
async fn work() { spawn_blocking(|| std::fs::read(path)); }"#,
        r#"use tokio::task::spawn_blocking;
async fn work(spawn_blocking: Callback) { spawn_blocking(|| std::fs::read(path)); }"#,
        r#"mod other { use tokio::task::spawn_blocking; }
async fn work() { spawn_blocking(|| std::fs::read(path)); }"#,
        r#"const EXAMPLE: &str = "use tokio::task::spawn_blocking;";
async fn work() { spawn_blocking(|| std::fs::read(path)); }"#,
    ] {
        let selected = findings(source)
            .into_iter()
            .filter(|finding| finding.code == "rust-blocking-call-in-async")
            .map(|finding| finding.line)
            .collect::<Vec<_>>();
        assert_eq!(selected, vec![2], "{source}");
    }
}

#[test]
fn excludes_nested_function_items_but_not_executing_closures_or_async_functions() {
    let source = r#"async fn compile() {
    struct Cleanup;
    impl Drop for Cleanup {
        fn drop(&mut self) {
            std::fs::remove_file(path);
        }
    }
    fn helper() { std::fs::read(path); }
    async fn nested() { std::fs::write(path, bytes); }
    let callback = || std::fs::create_dir_all(path);
    callback();
    std::fs::copy(from, to);
}"#;
    let mut selected = findings(source)
        .into_iter()
        .filter(|finding| finding.code == "rust-blocking-call-in-async")
        .map(|finding| finding.line)
        .collect::<Vec<_>>();
    selected.sort();
    assert_eq!(selected, vec![9, 10, 12]);
}
