use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use regex::Regex;

use super::ChangedLineRange;

pub(super) struct GitScope {
    pub(super) revision: String,
    pub(super) paths: BTreeSet<String>,
    pub(super) line_ranges: BTreeMap<String, Vec<ChangedLineRange>>,
}

pub(super) fn read(root: &Path, base: &str) -> Result<GitScope, String> {
    let revision = resolve_base(root, base)?;
    let names = git_diff(
        root,
        "listing changed files",
        &["--name-only", "-z", &revision, "--"],
    )?;
    let mut paths = BTreeSet::new();
    for path in git_paths(&names) {
        let path = path?;
        if root.join(path).is_file() {
            paths.insert(path.to_owned());
        }
    }

    let patch = git_diff(
        root,
        "reading changed lines",
        &[
            "--unified=0",
            "--inter-hunk-context=0",
            "--src-prefix=a/",
            "--dst-prefix=b/",
            "--submodule=short",
            &revision,
            "--",
        ],
    )?;
    let mut line_ranges = parse_diff_line_ranges(&String::from_utf8_lossy(&patch))?;

    if base == "HEAD" {
        let untracked = git_output(
            root,
            "listing untracked files",
            git(root).args(["ls-files", "--others", "--exclude-standard", "-z", "--"]),
        )?;
        for path in git_paths(&untracked) {
            let path = path?;
            if root.join(path).is_file() {
                paths.insert(path.to_owned());
                // Every line of an untracked file is new, independent of its encoding.
                line_ranges.insert(
                    path.to_owned(),
                    vec![ChangedLineRange {
                        start: 1,
                        end: usize::MAX,
                    }],
                );
            }
        }
    }
    Ok(GitScope {
        revision,
        paths,
        line_ranges,
    })
}

fn resolve_base(root: &Path, base: &str) -> Result<String, String> {
    if base.trim().is_empty() || base.starts_with('-') {
        return Err(format!(
            "invalid Git comparison base {base:?}; use a commit or branch name"
        ));
    }
    let purpose =
        format!("resolving comparison base {base:?}; verify the revision or fetch missing history");
    let output = git_output(
        root,
        &purpose,
        git(root).args([
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{base}^{{commit}}"),
        ]),
    )?;
    let revision = std::str::from_utf8(&output).unwrap_or_default().trim();
    if !matches!(revision.len(), 40 | 64) || !revision.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(format!(
            "Git returned an invalid commit ID for comparison base {base:?}"
        ));
    }
    Ok(revision.to_owned())
}

pub(crate) fn deleted_workflows(root: &Path, revision: &str) -> Result<Vec<u8>, String> {
    git_diff(
        root,
        "listing deleted workflows",
        &[
            "--name-only",
            "--no-renames",
            "--diff-filter=D",
            "-z",
            revision,
            "--",
            ".github/workflows/",
        ],
    )
}

fn git_diff(root: &Path, purpose: &str, args: &[&str]) -> Result<Vec<u8>, String> {
    git_output(
        root,
        purpose,
        git(root)
            .env_remove("GIT_DIFF_OPTS")
            .args([
                "diff",
                "--relative",
                "--no-color",
                "--no-ext-diff",
                "--no-textconv",
            ])
            .args(args),
    )
}

fn git(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("-C").arg(root);
    command
}

fn git_output(root: &Path, purpose: &str, command: &mut Command) -> Result<Vec<u8>, String> {
    let output = command.output().map_err(|error| {
        format!(
            "could not run Git for {purpose} at {}: {error}",
            root.display()
        )
    })?;
    if !output.status.success() {
        return Err(format!(
            "Git failed while {purpose} at {} ({}): {}",
            root.display(),
            output.status,
            String::from_utf8_lossy(&output.stderr).trim_end(),
        ));
    }
    Ok(output.stdout)
}

fn git_paths(output: &[u8]) -> impl Iterator<Item = Result<&str, String>> {
    output
        .split(|byte| *byte == 0)
        .filter(|path| !path.is_empty())
        .map(|path| {
            std::str::from_utf8(path).map_err(|_| {
                format!(
                    "Git scope path must be valid UTF-8: {:?}",
                    String::from_utf8_lossy(path)
                )
            })
        })
}

fn parse_diff_line_ranges(diff: &str) -> Result<BTreeMap<String, Vec<ChangedLineRange>>, String> {
    let mut ranges = BTreeMap::new();
    for file in diff.split("\ndiff --git ") {
        let mut lines = file.lines();
        let Some(header) = lines.find_map(|line| line.strip_prefix("+++ ")) else {
            continue;
        };
        if header == "/dev/null" {
            continue;
        }
        let path = patch_path(header)
            .ok_or_else(|| format!("could not read Git patch path {header:?}"))?;
        let file_ranges: Vec<_> = lines
            .filter(|line| line.starts_with("@@ "))
            .filter_map(parse_diff_hunk)
            .collect();
        if !file_ranges.is_empty() {
            ranges.insert(path.into_owned(), file_ranges);
        }
    }
    Ok(ranges)
}

fn patch_path(header: &str) -> Option<Cow<'_, str>> {
    // Git separates an unquoted path containing spaces from the rest of the header with a tab.
    let header = header.strip_suffix('\t').unwrap_or(header);
    if let Some(path) = header.strip_prefix("b/") {
        return Some(Cow::Borrowed(path));
    }
    let quoted = header
        .strip_prefix('"')?
        .strip_suffix('"')?
        .strip_prefix("b/")?;
    let mut path = Vec::with_capacity(quoted.len());
    let mut bytes = quoted.bytes();
    while let Some(byte) = bytes.next() {
        path.push(if byte == b'\\' {
            unquote_byte(&mut bytes)?
        } else {
            byte
        });
    }
    String::from_utf8(path).ok().map(Cow::Owned)
}

fn unquote_byte(bytes: &mut std::str::Bytes<'_>) -> Option<u8> {
    Some(match bytes.next()? {
        b'a' => 0x07,
        b'b' => 0x08,
        b't' => b'\t',
        b'n' => b'\n',
        b'v' => 0x0b,
        b'f' => 0x0c,
        b'r' => b'\r',
        byte @ (b'\\' | b'"') => byte,
        first @ b'0'..=b'3' => unquote_octal(first, bytes)?,
        _ => return None,
    })
}

fn unquote_octal(first: u8, bytes: &mut std::str::Bytes<'_>) -> Option<u8> {
    let second = bytes.next()?;
    let third = bytes.next()?;
    if !(b'0'..=b'7').contains(&second) || !(b'0'..=b'7').contains(&third) {
        return None;
    }
    Some((first - b'0') * 64 + (second - b'0') * 8 + (third - b'0'))
}

fn parse_diff_hunk(line: &str) -> Option<ChangedLineRange> {
    let captures = DIFF_HUNK.captures(line)?;
    let start = captures.get(1)?.as_str().parse::<usize>().ok()?;
    let count = captures
        .get(2)
        .map(|value| value.as_str().parse::<usize>())
        .transpose()
        .ok()?
        .unwrap_or(1);
    if count == 0 {
        return None;
    }
    Some(ChangedLineRange {
        start,
        end: start + count - 1,
    })
}

static DIFF_HUNK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
        .expect("Git diff hunk regex must compile")
});
