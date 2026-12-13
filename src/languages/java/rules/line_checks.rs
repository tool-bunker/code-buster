use super::finding;
use super::security::{JavaSecurityLine, has_java_command_execution, security_boundary_findings};
use super::syntax::{java_code_without_comments, mask_quoted_text};
use crate::findings::Finding;
use regex::Regex;
use std::collections::BTreeMap;
use std::sync::LazyLock;

#[derive(Clone, Copy)]
struct JavaLineFinding {
    code: &'static str,
    message: &'static str,
}

impl JavaLineFinding {
    fn emit(self, path: &str, line: usize) -> Finding {
        finding(self.code, path, line, self.message, "medium", Vec::new())
    }
}

pub(super) fn line_findings(sources: &BTreeMap<&str, &str>) -> (Vec<Finding>, Vec<Finding>) {
    let mut findings = Vec::new();
    let mut security_findings = Vec::new();
    for (path, source) in sources {
        let jdbc_source = JDBC_CONTEXT.is_match(source);
        let mut in_block_comment = false;
        let allow_console_output = is_java_test_or_command_line_source(path, source);
        let check_security = !(path.contains("/test/") && allow_console_output);
        let mut security_lines = Vec::new();
        let mut reported_object_input_stream = false;
        for (index, raw) in source.split('\n').enumerate() {
            let (without_comments, next_block_state) =
                java_code_without_comments(raw, in_block_comment);
            in_block_comment = next_block_state;
            let masked = mask_quoted_text(&without_comments);
            let line_number = index + 1;
            let candidates = classify_line_findings(
                raw,
                &without_comments,
                &masked,
                allow_console_output,
                jdbc_source,
                &mut reported_object_input_stream,
            );
            findings.extend(
                candidates
                    .into_iter()
                    .flatten()
                    .map(|candidate| candidate.emit(path, line_number)),
            );
            if check_security {
                security_lines.push(JavaSecurityLine {
                    command_execution: has_java_command_execution(&without_comments, &masked),
                    masked,
                });
            }
        }
        if check_security {
            security_boundary_findings(path, source, &security_lines, &mut security_findings);
        }
    }
    (findings, security_findings)
}

fn classify_line_findings(
    raw: &str,
    without_comments: &str,
    masked: &str,
    allow_console_output: bool,
    jdbc_source: bool,
    reported_object_input_stream: &mut bool,
) -> [Option<JavaLineFinding>; 7] {
    let object_input_stream =
        !*reported_object_input_stream && OBJECT_INPUT_STREAM_CONSTRUCTION.is_match(masked);
    *reported_object_input_stream |= object_input_stream;
    let print_stacktrace = !allow_console_output && PRINT_STACKTRACE.is_match(masked);
    let sensitive_random = raw.contains("new Random(") && SENSITIVE_RANDOM.is_match(raw);
    let sql_string_build = jdbc_source && has_sql_string_build(raw);
    let string_identity = has_string_identity_comparison(without_comments);
    let system_out = !allow_console_output && SYSTEM_OUT.is_match(masked);
    let thread_sleep = THREAD_SLEEP.is_match(masked);

    [
        object_input_stream.then_some(JavaLineFinding {
            code: "java-objectinputstream",
            message: "ObjectInputStream constructed",
        }),
        print_stacktrace.then_some(JavaLineFinding {
            code: "java-print-stacktrace",
            message: "printStackTrace used",
        }),
        sensitive_random.then_some(JavaLineFinding {
            code: "java-random-security",
            message: "java.util.Random appears used for sensitive value",
        }),
        sql_string_build.then_some(JavaLineFinding {
            code: "java-sql-string-build",
            message: "SQL appears concatenated",
        }),
        string_identity.then_some(JavaLineFinding {
            code: "java-string-equals",
            message: "string compared with ==/!=",
        }),
        system_out.then_some(JavaLineFinding {
            code: "java-system-out",
            message: "System.out/System.err logging used",
        }),
        thread_sleep.then_some(JavaLineFinding {
            code: "java-thread-sleep",
            message: "Thread.sleep used",
        }),
    ]
}

fn has_sql_string_build(line: &str) -> bool {
    SQL_STRING_BUILD.captures_iter(line).any(|capture| {
        let suffix = &line[capture.get(0).unwrap().end()..];
        suffix
            .chars()
            .next()
            .is_some_and(|character| character != '"' && !character.is_whitespace())
    })
}

fn has_string_identity_comparison(line: &str) -> bool {
    STRING_IDENTITY.find_iter(line).any(|candidate| {
        !inside_java_quote(line, candidate.start())
            && !is_boolean_string_method_comparison(line, candidate.start(), candidate.end())
    })
}

fn is_boolean_string_method_comparison(line: &str, start: usize, end: usize) -> bool {
    BOOLEAN_OPERAND.is_match(&line[..start]) && line[end..].trim_start().starts_with('.')
}

#[derive(Clone, Copy)]
enum JavaQuotePosition {
    Code,
    Quoted { delimiter: u8, escaped: bool },
}

impl JavaQuotePosition {
    fn advance(self, byte: u8) -> Self {
        match self {
            Self::Code if matches!(byte, b'"' | b'\'') => Self::Quoted {
                delimiter: byte,
                escaped: false,
            },
            Self::Code => Self::Code,
            Self::Quoted {
                delimiter,
                escaped: true,
            } => Self::Quoted {
                delimiter,
                escaped: false,
            },
            Self::Quoted {
                delimiter,
                escaped: false,
            } if byte == b'\\' => Self::Quoted {
                delimiter,
                escaped: true,
            },
            Self::Quoted {
                delimiter,
                escaped: false,
            } if byte == delimiter => Self::Code,
            quoted @ Self::Quoted { .. } => quoted,
        }
    }
}

fn inside_java_quote(line: &str, offset: usize) -> bool {
    let state = line.as_bytes()[..offset]
        .iter()
        .copied()
        .fold(JavaQuotePosition::Code, JavaQuotePosition::advance);
    matches!(state, JavaQuotePosition::Quoted { .. })
}

fn is_java_test_or_command_line_source(path: &str, source: &str) -> bool {
    let normalized = path.replace('\\', "/").to_ascii_lowercase();
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    JAVA_TEST_PATH.is_match(&normalized)
        || JAVA_CLI_PATH.is_match(&normalized)
        || file_name.contains("CommandLine")
        || file_name.contains("Console")
        || file_name.ends_with("Cli.java")
        || JAVA_MAIN_METHOD.is_match(source)
        || PRINT_TO_CONSOLE_METHOD.is_match(source)
}

static OBJECT_INPUT_STREAM_CONSTRUCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bnew\s+(?:java\s*\.\s*io\s*\.\s*)?ObjectInputStream\s*\(").unwrap()
});

static PRINT_STACKTRACE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b[a-z_$][\w$]*\.printStackTrace\s*\(").unwrap());

static SENSITIVE_RANDOM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:token|secret|password|passwd|api[_-]?key|nonce|salt)\w*\b|[a-z0-9](?:token|secret|password|passwd|nonce|salt|key)\b|\bkey\b|[_$]key\b|key[_$]",
    )
    .unwrap()
});

static SQL_STRING_BUILD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)"\s*(?:select\b[^"]*\bfrom\b|insert\s+into\b|update\b[^"]*\bset\b|delete\s+from\b)[^"]*"\s*\+\s*"#).unwrap()
});

static STRING_IDENTITY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:==|!=)\s*"(?:\\.|[^"\\])*"|"(?:\\.|[^"\\])*"\s*(?:==|!=)"#).unwrap()
});

static BOOLEAN_OPERAND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:true|false)\s*$").unwrap());

static SYSTEM_OUT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"System\.(?:out|err)\.println\s*\(").unwrap());

static THREAD_SLEEP: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"Thread\.sleep\s*\(").unwrap());

static JAVA_MAIN_METHOD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bpublic\s+static\s+void\s+main\s*\(\s*(?:final\s+)?String\s*(?:\[\s*\]\s*\w+|\w+\s*\[\s*\]|\.\.\.\s*\w+)",
    )
    .unwrap()
});

static PRINT_TO_CONSOLE_METHOD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bprintToConsole\s*\(").unwrap());

static JAVA_TEST_PATH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|/)(?:src/test|tests?)(/|$)").unwrap());

static JAVA_CLI_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(^|/)(?:cli|tools?|[^/]+-cli|[^/]*(?:-|_)tools?(?:[-_][^/]*)?)(/|$)").unwrap()
});

static JDBC_CONTEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^\s*import\s+java\.sql(?:\.|\s*;)|\b(?:Connection|PreparedStatement|CallableStatement|ResultSet|RowSet|DatabaseMetaData)\b|\b(?:executeQuery|executeUpdate|prepareStatement)\s*\(").unwrap()
});
