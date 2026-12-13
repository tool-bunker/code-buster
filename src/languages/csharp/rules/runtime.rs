use super::{State, csharp_variable_declaration_before};
use regex::Regex;
use std::sync::LazyLock;

fn analyze_async_usage(state: &mut State<'_>, index: usize, line: &str, legacy_line: &str) {
    if legacy_line.contains("async void ")
        && !ASYNC_VOID_HANDLER.is_match(legacy_line)
        && !ASYNC_VOID_OVERRIDE.is_match(legacy_line)
    {
        state.add("cs-async-void", index, "async void method used", false);
    }
    if synchronously_waits(state, index, line) {
        state.add(
            "cs-sync-over-async",
            index,
            "synchronous wait on async work",
            false,
        );
    }
    if line.contains("Thread.Sleep(") {
        state.add("cs-thread-sleep", index, "Thread.Sleep used", false);
    }
}

pub(super) fn analyze_runtime(state: &mut State<'_>, index: usize, line: &str, legacy_line: &str) {
    if let Some(field) = READONLY_HTTP_CLIENT.captures(legacy_line) {
        state
            .readonly_http_client_fields
            .insert(field[1].to_owned());
    }
    if line.contains(" = new ") && line.contains("delegate") {
        state.add(
            "cs-explicit-delegate-new",
            index,
            "explicit delegate construction can use concise syntax",
            false,
        );
    }
    analyze_async_usage(state, index, line, legacy_line);
    if legacy_line.contains("DateTime.Now") {
        state.add(
            "cs-datetime-now",
            index,
            "local wall-clock time used",
            false,
        );
    }
    if line.contains("new HttpClient(") && !constructs_shared_http_client(state, line) {
        state.add(
            "cs-new-httpclient",
            index,
            "HttpClient constructed directly",
            false,
        );
    }
}

fn synchronously_waits(state: &State<'_>, index: usize, line: &str) -> bool {
    let code = line.split("//").next().unwrap_or("");
    if SYNC_EVENT_WAIT.is_match(code) {
        return false;
    }
    if let Some(capture) = TASK_GET_RESULT.captures(code) {
        return !guarded_completed_result(state, index, &capture[1]);
    }
    if code.contains(".GetAwaiter().GetResult()") {
        return true;
    }
    if TASK_WAIT_CALL
        .captures_iter(code)
        .any(|capture| csharp_task_variable(state, index, &capture[1]))
    {
        return true;
    }
    TASK_RESULT_MEMBER.captures_iter(code).any(|capture| {
        let matched = capture.get(0).unwrap();
        let suffix = &code[matched.end()..];
        (!suffix.trim_start().starts_with('=') || suffix.trim_start().starts_with("=="))
            && csharp_task_variable(state, index, &capture[1])
            && !guarded_completed_result(state, index, &capture[1])
    })
}

fn csharp_task_variable(state: &State<'_>, index: usize, target: &str) -> bool {
    csharp_variable_declaration_before(state, index, target).is_some_and(
        |(declaration, variable_type)| {
            let base = variable_type
                .split('<')
                .next()
                .and_then(|kind| kind.trim().rsplit('.').next());
            matches!(base, Some("Task" | "ValueTask"))
                || (base == Some("var")
                    && state.structural[declaration].contains("Async(")
                    && !state.structural[declaration].contains("await "))
        },
    )
}

fn guarded_completed_result(state: &State<'_>, index: usize, target: &str) -> bool {
    let guard = format!("{target}.IsCompleted");
    state.structural[index.saturating_sub(4)..=index]
        .iter()
        .any(|line| line.contains(&guard))
}

fn constructs_shared_http_client(state: &State<'_>, line: &str) -> bool {
    if static_http_client_member(line) {
        return true;
    }
    HTTP_CLIENT_ASSIGNMENT
        .captures(line)
        .is_some_and(|capture| state.readonly_http_client_fields.contains(&capture[1]))
}

fn static_http_client_member(line: &str) -> bool {
    let Some(equals) = line.find('=') else {
        return false;
    };
    line[..equals]
        .split_whitespace()
        .any(|word| word == "static")
        && HTTP_CLIENT_MEMBER.is_match(line)
}

static READONLY_HTTP_CLIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\breadonly\s+(?:System\.Net\.Http\.)?HttpClient\??\s+([A-Za-z_]\w*)\s*;").unwrap()
});

static ASYNC_VOID_HANDLER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\basync\s+void\s+[A-Za-z_]\w*\s*\(\s*object\??\s+[A-Za-z_]\w*\s*,\s*(?:[A-Za-z_]\w*\.)*(?:[A-Za-z_]\w*)?EventArgs(?:\s*<[^>()]+>)?\??\s+[A-Za-z_]\w*\s*\)").unwrap()
});

static ASYNC_VOID_OVERRIDE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\boverride\s+async\s+void\b").unwrap());

static SYNC_EVENT_WAIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:\b|\.)[A-Za-z_]\w*Event\.Wait\s*\(\s*\)").unwrap());

static TASK_WAIT_CALL: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\.Wait\s*\(").unwrap());

static TASK_RESULT_MEMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([A-Za-z_]\w*)\.Result\b").unwrap());

static TASK_GET_RESULT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b([A-Za-z_]\w*)\.GetAwaiter\s*\(\s*\)\.GetResult\s*\(\s*\)").unwrap()
});

static HTTP_CLIENT_ASSIGNMENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:this\.)?([A-Za-z_]\w*)\s*=\s*new\s+HttpClient\s*\(").unwrap()
});

static HTTP_CLIENT_MEMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:System\.Net\.Http\.)?HttpClient\??\s+[A-Za-z_]\w*\s*(?:\{[^}]*\}\s*)?=\s*new\s+HttpClient\s*\(").unwrap()
});
