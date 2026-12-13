use super::{RustFile, finding};
use crate::findings::Finding;
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn analyze_shell_commands(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    for capture in SHELL_COMMAND.captures_iter(&file.comments_masked) {
        let (Some(matched), Some(shell)) = (capture.get(0), capture.get(1)) else {
            continue;
        };
        if file.excluded(matched.start()) {
            continue;
        }
        let stop = file.comments_masked[matched.end()..].find(';').map_or_else(
            || {
                matched
                    .end()
                    .saturating_add(600)
                    .min(file.comments_masked.len())
            },
            |offset| matched.end() + offset + 1,
        );
        let builder = &file.comments_masked[matched.start()..stop];
        let shell = shell.as_str().to_ascii_lowercase();
        let has_switch = match shell.as_str() {
            "sh" | "bash" | "zsh" => POSIX_COMMAND_SWITCH.is_match(builder),
            "cmd" | "cmd.exe" => CMD_COMMAND_SWITCH.is_match(builder),
            _ => POWERSHELL_COMMAND_SWITCH.is_match(builder),
        };
        if has_switch {
            findings.push(finding(
                "rust-command-shell",
                path,
                file.line_at(matched.start()),
                "shell interpreter executes a command string",
            ));
        }
    }
}

pub(super) fn analyze_ffi_panics(path: &str, file: &RustFile<'_>, findings: &mut Vec<Finding>) {
    for capture in FFI_FUNCTION.captures_iter(&file.comments_masked) {
        let (Some(function), Some(abi), Some(name)) =
            (capture.get(0), capture.get(1), capture.get(2))
        else {
            continue;
        };
        if file.excluded(function.start()) {
            continue;
        }
        let header = function.as_str();
        if !EXPORT_ATTRIBUTE.is_match(header) && !PUBLIC_EXTERN.is_match(header) {
            continue;
        }
        let Some(open) = file.masked[function.start()..]
            .find('{')
            .map(|offset| function.start() + offset)
        else {
            continue;
        };
        let Some(close) = file.matching(open, b'{', b'}') else {
            continue;
        };
        let body_start = open + 1;
        let body = &file.masked[body_start..close];
        let panic = PANIC_SITE.find_iter(body).find(|candidate| {
            !inside_catch_unwind(file, body_start, body_start + candidate.start())
        });
        let Some(panic) = panic else {
            continue;
        };
        findings.push(finding(
            "rust-panic-across-ffi-boundary",
            path,
            file.line_at(body_start + panic.start()),
            &format!(
                "exported {} ABI function {} contains an explicit panic path",
                abi.as_str(),
                name.as_str()
            ),
        ));
    }
}

fn inside_catch_unwind(file: &RustFile<'_>, body_start: usize, panic_offset: usize) -> bool {
    for matched in CATCH_UNWIND.find_iter(&file.masked[body_start..]) {
        let start = body_start + matched.start();
        if start >= panic_offset {
            break;
        }
        let Some(open) = file.masked[start..].find('(').map(|offset| start + offset) else {
            continue;
        };
        if open < panic_offset
            && file
                .matching(open, b'(', b')')
                .is_some_and(|close| close >= panic_offset)
        {
            return true;
        }
    }
    false
}

static SHELL_COMMAND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\bCommand::new\s*\(\s*["'](?:/bin/|/usr/bin/)?(sh|bash|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh(?:\.exe)?)["']\s*\)"#).unwrap()
});

static POSIX_COMMAND_SWITCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\.arg\s*\(\s*["']-c["']\s*\)"#).unwrap());

static CMD_COMMAND_SWITCH: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\.arg\s*\(\s*["']/[cC]["']\s*\)"#).unwrap());

static POWERSHELL_COMMAND_SWITCH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\.arg\s*\(\s*["']-(?:Command|EncodedCommand)["']\s*\)"#).unwrap()
});

static FFI_FUNCTION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?s)(?:(?:#\s*\[\s*(?:unsafe\s*\(\s*)?(?:no_mangle|export_name)[^\]]*\]\s*)+)?(?:pub(?:\([^)]*\))?\s+)?(?:unsafe\s+)?extern\s+"(C|system|cdecl|stdcall|fastcall)"\s+fn\s+([A-Za-z_]\w*)[^;{]*\{"#).unwrap()
});

static EXPORT_ATTRIBUTE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"#\s*\[\s*(?:unsafe\s*\(\s*)?(?:no_mangle|export_name)").unwrap());

static PUBLIC_EXTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bpub(?:\([^)]*\))?\s+(?:unsafe\s+)?extern\b").unwrap());

static PANIC_SITE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:panic|todo|unimplemented|unreachable|assert|assert_eq|assert_ne|debug_assert|debug_assert_eq|debug_assert_ne)!\s*\(|\.(?:unwrap|expect)\s*\(").unwrap()
});

static CATCH_UNWIND: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bcatch_unwind\s*\(").unwrap());
