use std::fmt::Write as _;

const COMMANDS: &[(&str, &str)] = &[
    ("summary", "Analyze the repository and show its health."),
    ("review", "Review findings, changes, plans, or actions."),
    (
        "inspect",
        "Explain a file, relationship, or dependency path.",
    ),
    ("graph", "Render the repository dependency graph."),
    ("dead", "Find unreachable production files and exports."),
    ("duplication", "Find repeated source blocks."),
    (
        "quality",
        "Show scores, complexity, hotspots, or structure.",
    ),
    ("rules", "List rules or explain one rule."),
    (
        "baseline",
        "Create, update, migrate, prune, or inspect a baseline.",
    ),
    ("fix", "Preview or apply supported safe fixes."),
    ("init", "Create language-aware repository configuration."),
    ("doctor", "Diagnose setup and source discovery."),
    ("config", "Explain configuration or selected files."),
    ("update", "Update the installed Code Buster executable."),
    ("completions", "Generate shell completion data."),
    ("version", "Print version and runtime information."),
];

pub fn command_names() -> impl Iterator<Item = &'static str> {
    COMMANDS.iter().map(|&(name, _)| name)
}

pub fn usage(color: bool) -> String {
    let mut output = String::new();
    write_styled(&mut output, color, "1;36", "Code Buster");
    output.push_str("\nRepository-aware static analysis across languages and frameworks.\n");

    write_section(&mut output, color, "Usage");
    output.push_str("  cb [command] [options]\n");
    output.push_str("  cb                         Run the default summary\n");

    write_section(&mut output, color, "Commands");
    write_rows(&mut output, color, COMMANDS);

    write_section(&mut output, color, "Init profiles");
    write_rows(
        &mut output,
        color,
        &[("cb init", "Automatic detection with inactive examples.")],
    );
    for (label, description) in crate::config::starter_profile_help() {
        write_row(&mut output, color, label, description);
    }

    write_section(&mut output, color, "Change review");
    write_rows(
        &mut output,
        color,
        &[
            (
                "--pr",
                "Review the current branch from its pull-request merge base.",
            ),
            (
                "--changed",
                "Review staged, unstaged, and untracked changes from HEAD.",
            ),
            (
                "--changed-base <REV>",
                "Review changes from a Git revision.",
            ),
            ("--changed-lines", "Keep findings located on changed lines."),
        ],
    );

    write_section(&mut output, color, "Scope");
    write_rows(
        &mut output,
        color,
        &[
            (
                "-r, --root <PATH>",
                "Set the repository root. Default: current directory.",
            ),
            ("-l, --lang <LANG>", "Analyze one language."),
            (
                "--languages <A,B>",
                "Analyze a comma-separated language list.",
            ),
            ("--include <GLOB>", "Include matching paths. Repeatable."),
            ("--exclude <GLOB>", "Exclude matching paths. Repeatable."),
            ("--all", "Include all source classifications."),
            ("--include-tests", "Include test sources."),
            (
                "--include-examples",
                "Include example and benchmark sources.",
            ),
            ("--include-vendored", "Include vendored sources."),
        ],
    );

    write_section(&mut output, color, "Findings and output");
    write_rows(
        &mut output,
        color,
        &[
            ("--advisory", "Show advisory findings in detail."),
            ("--all-findings", "Show actionable and advisory findings."),
            ("--group <GROUP>", "Limit findings to one canonical group."),
            ("--only <RULE>", "Limit findings to one exact rule ID."),
            ("--inactive", "Include inactive rules when listing rules."),
            (
                "-n, --top <COUNT>",
                "Limit ranked output. Default: no limit.",
            ),
            (
                "--format <FORMAT>",
                "text, json, ndjson, markdown, sarif, junit, or mermaid.",
            ),
            ("--output <PATH>", "Write the report to a file."),
            (
                "--fail-on-issues",
                "Return a failing status when actionable findings exist.",
            ),
            ("--ci", "Fail on actionable findings or partial review."),
            (
                "--allow-empty",
                "Allow analysis with no selected source files.",
            ),
            ("--verbose", "Show scope and analysis-stage details."),
        ],
    );

    write_section(&mut output, color, "Focused views");
    write_rows(
        &mut output,
        color,
        &[
            ("--score", "Show per-file quality scores."),
            ("--complexity", "Show function and cognitive complexity."),
            ("--hotspots", "Show ranked maintenance hotspots."),
            ("--structure", "Show repository structure findings."),
            ("--related", "Show files related to an inspected target."),
            ("--why", "Explain why an inspected target is reachable."),
            (
                "--path",
                "Find a dependency path between inspected targets.",
            ),
            ("--files", "Show files selected by resolved configuration."),
        ],
    );

    write_section(&mut output, color, "Workflow");
    write_rows(
        &mut output,
        color,
        &[
            ("--baseline <PATH>", "Read or write a finding baseline."),
            (
                "--ingest-sarif <PATH>",
                "Import SARIF findings. Repeatable.",
            ),
            ("--profile", "Measure uncached rule-pack execution."),
            (
                "--[no-]cache",
                "Enable or disable the external analysis cache.",
            ),
            ("--cache-dir <PATH>", "Use a custom cache directory."),
            ("--force", "Allow an intentional replacement or update."),
            ("--dry-run", "Preview a write-capable command."),
            ("-h, --help", "Show this help."),
            ("--version", "Print version information."),
        ],
    );

    write_section(&mut output, color, "Examples");
    output.push_str(
        "  cb\n\
         \x20 cb review --pr --advisory\n\
         \x20 cb review --changed\n\
         \x20 cb quality --complexity\n\
         \x20 cb init rust\n\
         \x20 cb rules rust-unwrap\n",
    );

    write_section(&mut output, color, "Contribute");
    output.push_str(concat!(
        "  Found a false positive or have a feature idea?\n",
        "  Contributions are welcome, including AI-assisted changes.\n",
        "  ",
        env!("CARGO_PKG_REPOSITORY"),
        "/blob/main/CONTRIBUTING.md\n",
    ));
    output
}

pub const fn argument_usage() -> &'static str {
    "Usage: cb <command> [options]\nRun `cb --help` for commands, options, and examples."
}

fn write_section(output: &mut String, color: bool, title: &str) {
    output.push('\n');
    write_styled(output, color, "1;34", title);
    output.push('\n');
}

fn write_rows(output: &mut String, color: bool, rows: &[(&str, &str)]) {
    for (label, description) in rows {
        write_row(output, color, label, description);
    }
}

fn write_row(output: &mut String, color: bool, label: &str, description: &str) {
    const LABEL_WIDTH: usize = 29;
    output.push_str("  ");
    write_styled(output, color, "36", label);
    output.extend(std::iter::repeat_n(
        ' ',
        LABEL_WIDTH.saturating_sub(label.chars().count()),
    ));
    write_styled(output, color, "2", description);
    output.push('\n');
}

fn write_styled(output: &mut String, color: bool, ansi: &str, value: &str) {
    if color {
        let _ = write!(output, "\u{1b}[{ansi}m{value}\u{1b}[0m");
    } else {
        output.push_str(value);
    }
}

#[cfg(test)]
mod tests {
    use super::usage;

    #[test]
    fn help_color_is_explicit_and_preserves_content() {
        let plain = usage(false);
        let colored = usage(true);

        assert!(!plain.contains("\u{1b}["));
        assert!(colored.contains("\u{1b}[1;36mCode Buster\u{1b}[0m"));
        assert!(plain.contains("cb review --pr --advisory"));
        assert!(colored.contains("cb review --pr --advisory"));
    }
}
