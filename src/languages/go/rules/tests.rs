use super::*;

#[test]
fn reports_every_go_rule_in_registry_order() {
    let findings = analyze(&sources(&[(
        "main.go",
        r#"package main

func inspect(db *DB) {
    for {
        defer release()
    }
    ctx, cancel := context.WithCancel(context.Background())
    client := http.Client{}
    transport := &tls.Config{InsecureSkipVerify: true}
    response, err := client.Do(request)
    command := exec.Command("sh", "-c", input)
    rows, err := db.Query("select 1")
    for rows.Next() {}
    os.Chmod("data", 0777)
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.code.as_str(),
                finding.severity.as_str(),
                finding.line,
                finding.end_line,
                finding.message.as_str(),
                finding.confidence.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            (
                "go-defer-in-loop",
                "warn",
                5,
                0,
                "defer inside a loop accumulates until the surrounding function returns",
                "high",
            ),
            (
                "go-derived-context-cancel-not-called",
                "warn",
                7,
                0,
                "derived context cancel function `cancel` is never called",
                "high",
            ),
            (
                "go-http-client-no-timeout",
                "warn",
                8,
                0,
                "HTTP client has no timeout",
                "high",
            ),
            (
                "go-insecure-tls",
                "error",
                9,
                0,
                "TLS certificate verification is disabled",
                "high",
            ),
            (
                "go-response-body-not-closed",
                "warn",
                10,
                0,
                "HTTP response body is not closed in this function",
                "high",
            ),
            (
                "go-shell-command",
                "warn",
                11,
                0,
                "shell command execution with -c expands an injection boundary",
                "high",
            ),
            (
                "go-sql-rows-error-not-checked",
                "warn",
                13,
                0,
                "SQL row iteration does not check `rows.Err()`",
                "high",
            ),
            (
                "go-world-writable",
                "warn",
                14,
                0,
                "world-writable file permission used",
                "high",
            ),
        ]
    );
    assert_eq!(
        findings[3].code_flow,
        vec![CodeFlowStep {
            path: "main.go".to_owned(),
            line: 9,
            message: "TLS verification disabled here".to_owned(),
        }]
    );
    assert_eq!(
        findings[5].code_flow,
        vec![CodeFlowStep {
            path: "main.go".to_owned(),
            line: 11,
            message: "shell command execution sink".to_owned(),
        }]
    );
    assert_eq!(
        findings[3].to_json()["code_flow"][0]["message"],
        "TLS verification disabled here"
    );
}

#[test]
fn ignores_safe_forms_and_masked_source_patterns() {
    let findings = analyze(&sources(&[(
        "safe.go",
        r#"package main

func safe(db *DB) {
    for {
        defer release()
        continue
    }
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()
    client := http.Client{Timeout: time.Second}
    transport := &tls.Config{InsecureSkipVerify: false}
    response, err := http.Get(url)
    defer response.Body.Close()
    command := exec.Command("tool", "-c")
    rows, err := db.Query("select 1")
    for rows.Next() {}
    if err := rows.Err(); err != nil {}
    os.Chmod("data", 0644)
    // http.Client{}
    text := "InsecureSkipVerify: true"
}
"#,
    )]));

    assert!(findings.is_empty(), "{findings:#?}");
}

#[test]
fn distinguishes_nested_function_defers_from_loop_defers() {
    let findings = analyze(&sources(&[(
        "defer.go",
        r#"package main

func work(items []Item) {
    for _, item := range items {
        defer item.Close()
        func() {
            defer item.Close()
        }()
        if item.Done() {
            return
        }
    }
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("go-defer-in-loop", 5)]
    );
}

#[test]
fn reports_discarded_cancel_but_accepts_transfer() {
    let findings = analyze(&sources(&[(
        "context.go",
        r#"package main

func discarded() {
    ctx, _ := context.WithTimeout(context.Background(), time.Second)
}

func transferred() context.CancelFunc {
    ctx, cancel := context.WithCancel(context.Background())
    return cancel
}
"#,
    )]));

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "go-derived-context-cancel-not-called");
    assert_eq!(findings[0].line, 4);
    assert_eq!(
        findings[0].message,
        "derived context discards its cancel function"
    );
}

#[test]
fn understands_http_client_receivers_and_local_closing_helpers() {
    let findings = analyze(&sources(&[(
        "client.go",
        r#"package main

func closeResponse(response *http.Response) {
    response.Body.Close()
}

func safe(request *http.Request) {
    client := &http.Client{Timeout: time.Second}
    response, err := client.Do(request)
    closeResponse(response)
}

func unsafe(request *http.Request, service *Service) {
    response, err := service.Do(request)
    direct, err := http.Get("https://example.com")
}
"#,
    )]));

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "go-response-body-not-closed");
    assert_eq!(findings[0].line, 15);
}

#[test]
fn malformed_http_helper_call_preserves_response_finding() {
    let findings = analyze(&sources(&[(
        "malformed.go",
        r#"package main

func malformed(request *http.Request) {
    client := &http.Client{Timeout: time.Second}
    response, err := client.Do(request)
    closeResponse(response
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("go-response-body-not-closed", 5)]
    );
}

#[test]
fn requires_create_for_world_writable_open_file_permissions() {
    let findings = analyze(&sources(&[(
        "permissions.go",
        r#"package main

func files() {
    flags := os.O_WRONLY | os.O_CREATE
    os.OpenFile("created", flags, 0666)
    os.OpenFile("existing", os.O_WRONLY, 0666)
    os.WriteFile("written", data, 0666)
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("go-world-writable", 5), ("go-world-writable", 7)]
    );
}

#[test]
fn shell_detection_intentionally_includes_comments_and_strings() {
    let findings = analyze(&sources(&[(
        "shell.go",
        r#"package main

func commands() {
    // exec.Command("bash", "-c", input)
    text := `exec.CommandContext(ctx, "/bin/sh", "-c", input)`
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.code.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("go-shell-command", 4), ("go-shell-command", 5)]
    );
}

#[test]
fn reports_close_deferred_before_error_check() {
    let findings = analyze(&sources(&[(
        "open.go",
        r#"package main

func unsafe() error {
    file, err := os.Open("data")
    defer file.Close()
    if err != nil {
        return err
    }
    return nil
}

func safe() error {
    file, err := os.Open("data")
    if err != nil {
        return err
    }
    defer file.Close()
    return nil
}
"#,
    )]));

    assert_eq!(
        findings
            .iter()
            .filter(|finding| finding.code == "go-defer-close-before-error-check")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![5]
    );
}

#[test]
fn reports_waitgroup_add_in_goroutine_regexp_in_loop_secrets_and_math_rand() {
    let findings = analyze(&sources(&[(
        "service.go",
        r#"package main

import (
    "math/rand"
    "regexp"
    "sync"
)

func run(items []string) {
    apiSecret := "sk_live_9876543210abcdef"
    _ = apiSecret
    sessionToken := rand.Int63()
    _ = sessionToken
    var wg sync.WaitGroup
    for _, item := range items {
        rx := regexp.MustCompile(`^[a-z]+$`)
        _ = rx.MatchString(item)
        go func(v string) {
            wg.Add(1)
            defer wg.Done()
        }(item)
    }
    wg.Wait()
}
"#,
    )]));
    let codes = findings
        .iter()
        .map(|finding| (finding.code.as_str(), finding.line))
        .collect::<Vec<_>>();
    assert!(codes.contains(&("go-hardcoded-secret", 10)), "{codes:?}");
    assert!(codes.contains(&("go-math-rand-security", 12)), "{codes:?}");
    assert!(
        codes.contains(&("go-regexp-compile-in-loop", 16)),
        "{codes:?}"
    );
    assert!(
        codes.contains(&("go-waitgroup-add-in-goroutine", 19)),
        "{codes:?}"
    );
}

fn sources(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
    entries
        .iter()
        .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
        .collect()
}

#[test]
fn credential_checks_preserve_go_identifier_exclusions() {
    let sources = BTreeMap::from([(
        "config.go".to_owned(),
        r#"var apiSecretLabel = "synthetic-value-123"
var apiSecretUrl = "synthetic-value-123"
var templateSecretKey = "template-secret-key"
var apiSecret = "Example-value-123""#
            .to_owned(),
    )]);
    let lines = analyze(&sources)
        .into_iter()
        .filter(|f| f.code == "go-hardcoded-secret")
        .map(|f| f.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [1]);
}
