use std::collections::BTreeMap;

use crate::findings::Finding;

fn findings(source: &str) -> Vec<Finding> {
    let sources = BTreeMap::from([("scan.sh".to_owned(), source.to_owned())]);
    super::super::analyze(&sources)
        .into_iter()
        .filter(|finding| finding.code == super::RULE)
        .collect()
}

#[test]
fn reports_only_updates_that_the_parent_later_reads() {
    let source = "#!/bin/bash\nlast=initial\nprintf '%s\\n' one two | while read -r line; do\n  last=\"$line\"\n  unused=changed\ndone\nprintf '%s\\n' \"$last\"\n";
    let result = findings(source);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].line, 3);
    assert_eq!(result[0].path, "scan.sh");
    assert_eq!(result[0].confidence, "high");
    assert_eq!(
        result[0]
            .code_flow
            .iter()
            .map(|step| step.line)
            .collect::<Vec<_>>(),
        [4, 7]
    );
}

#[test]
fn recognizes_counter_updates_and_semicolon_separated_loops() {
    for update in [
        "count=$((count + 1))",
        "((count++))",
        "let count+=1",
        "if ready; then ((count+=1)); fi",
    ] {
        let source = format!(
            "#!/bin/bash\ncount=0; producer | while read -r line; do {update}; done; printf '%s' \"${{count}}\"\n"
        );
        let result = findings(&source);
        assert_eq!(result.len(), 1, "{update}");
        assert_eq!(result[0].line, 2);
    }
}

#[test]
fn retains_line_locations_across_pipeline_continuations_and_crlf() {
    for newline in ["\n", "\r\n"] {
        let source = [
            "#!/bin/bash",
            "producer |",
            "  while read -r line; do",
            "    last=\"$line\"",
            "  done",
            "printf '%s' \"$last\"",
        ]
        .join(newline);
        let result = findings(&source);
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].line, 3);
        assert_eq!(result[0].code_flow[1].line, 6);
    }
}

#[test]
fn carries_stderr_pipeline_targets_but_not_boolean_or_across_lines() {
    let source = "#!/bin/bash\nproducer |&\nwhile read line; do\n  last=$line\ndone\nprintf '%s' \"$last\"\n";
    let result = findings(source);
    assert_eq!(result.len(), 1);
    assert_eq!(result[0].line, 3);
    assert_eq!(result[0].code_flow[1].line, 6);
    assert!(findings(&source.replace("|&", "||")).is_empty());
}

#[test]
fn groups_independent_changed_bindings_with_both_evidence_locations() {
    let source = "#!/bin/sh\nproducer | while read line; do\n  count=changed\n  last=changed\ndone\nprintf '%s %s' \"$count\" \"$last\"\n";
    let result = findings(source);
    assert_eq!(result.len(), 1);
    assert_eq!(
        result[0]
            .code_flow
            .iter()
            .map(|step| step.line)
            .collect::<Vec<_>>(),
        [3, 6, 4, 6]
    );
}

#[test]
fn preserves_reads_before_overwrites_and_sorts_evidence_by_binding() {
    let source = "#!/bin/bash\nproducer | while read line; do\n kept=$line\n copied=$line\n replaced=$line\ndone\ncopied=\"$(printf '%s' \"$copied\")\"\nread -r replaced\nunset -f kept\nprintf '%s %s' \"$kept\" \"$replaced\"\n";
    let result = findings(source);
    assert_eq!(result.len(), 1);
    assert_eq!(
        result[0]
            .code_flow
            .iter()
            .map(|step| step.line)
            .collect::<Vec<_>>(),
        [4, 7, 3, 10]
    );
}

#[test]
fn excludes_redirected_loops_unused_updates_and_literal_variable_names() {
    for source in [
        "#!/bin/bash\nwhile read -r line; do\n last=$line\ndone < <(producer)\nprintf '%s' \"$last\"\n",
        "#!/bin/sh\nwhile read line; do\n last=$line\ndone < input\nprintf '%s' \"$last\"\n",
        "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\nprintf '%s' '$last'\n",
        "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\nprintf '%s' \"\\$last\"\n",
        "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\nprintf '%s' last\n",
        "#!/bin/bash\nproducer || while read line; do\n last=$line\ndone\nprintf '%s' \"$last\"\n",
    ] {
        assert!(findings(source).is_empty(), "{source}");
    }
}

#[test]
fn respects_shell_dialects_and_lastpipe_configuration() {
    let body = "producer | while read line; do\n last=$line\ndone\nprintf '%s' \"$last\"\n";
    for shell in ["zsh", "ksh", "mksh", "yash"] {
        assert!(
            findings(&format!("#!/bin/{shell}\n{body}")).is_empty(),
            "{shell}"
        );
    }
    assert!(findings(&format!("#!/usr/bin/env -S bash -O lastpipe\n{body}")).is_empty());
    for config in [
        "shopt -s lastpipe",
        "shopt -q lastpipe",
        "shopt -s \"$option\"",
        "shopt -s 'lastpipe'",
        "shopt -s last\"pipe\"",
        "builtin shopt -s lastpipe",
        "if true; then shopt -s lastpipe; fi",
    ] {
        assert!(
            findings(&format!("#!/bin/bash\n{config}\n{body}")).is_empty(),
            "{config}"
        );
    }
    assert_eq!(
        findings(&format!("#!/bin/bash\nshopt -u lastpipe\n{body}")).len(),
        1
    );
    assert_eq!(
        findings(&format!("#!/bin/bash\nshopt -s extglob\n{body}")).len(),
        1
    );
}

#[test]
fn respects_tab_separated_lastpipe_configuration_and_job_control() {
    let body = "producer | while read line; do\n last=$line\ndone\nprintf '%s' \"$last\"\n";
    for config in [
        "shopt\t-s lastpipe",
        "builtin\tshopt\t-s\tlastpipe",
        "command\tshopt\t-q\tlastpipe",
        "set +m; shopt\t-s lastpipe",
        "set -m; shopt\t-s lastpipe",
        "shopt\t-s \"$option\"",
    ] {
        assert!(
            findings(&format!("#!/bin/bash\n{config}\n{body}")).is_empty(),
            "{config}"
        );
    }
    for config in ["shopt\t-u\tlastpipe", "shopt\t-s\textglob"] {
        assert_eq!(
            findings(&format!("#!/bin/bash\n{config}\n{body}")).len(),
            1,
            "{config}"
        );
    }
    for shell in ["zsh", "ksh"] {
        assert!(findings(&format!("#!/bin/{shell}\nshopt\t-s lastpipe\n{body}")).is_empty());
    }
}

#[test]
fn excludes_opaque_subshell_reads_without_hiding_later_parent_reads() {
    let body = "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\n";
    for group in [
        "(last=reset; printf '%s' \"$last\")",
        "(printf '%s' \"$last\")",
        "(\nlast=reset\nprintf '%s' \"$last\"\n)",
        "(\nlast=reset; printf '%s' \"$last\"\n)",
        "(last=reset; (printf '%s' \"$last\"))",
    ] {
        assert!(findings(&format!("{body}{group}\n")).is_empty(), "{group}");
        for separator in ["\n", "; "] {
            let source = format!("{body}{group}{separator}printf '%s' \"$last\"\n");
            let result = findings(&source);
            assert_eq!(result.len(), 1, "{source}");
            assert_eq!(result[0].path, "scan.sh");
            assert_eq!(result[0].line, 2);
            assert_eq!(result[0].confidence, "high");
            assert_eq!(
                result[0].code_flow[1].line,
                5 + group.bytes().filter(|byte| *byte == b'\n').count()
                    + usize::from(separator == "\n"),
                "{source}"
            );
        }
    }
    assert_eq!(findings(&format!("{body}((last=$last + 1))\n")).len(), 1);
}

#[test]
fn excludes_multiline_subshell_writes_from_pipeline_loop_updates() {
    let source = "#!/bin/bash\nproducer | while read line; do\n (\n  last=$line\n )\ndone\nprintf '%s' \"$last\"\n";
    assert!(findings(source).is_empty());
}

#[test]
fn stops_at_parent_overwrites_and_function_boundaries() {
    for replacement in [
        "last=fresh",
        "local last=fresh",
        "read -r last",
        "IFS= read -r last",
        "unset last",
    ] {
        let source = format!(
            "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\n{replacement}\nprintf '%s' \"$last\"\n"
        );
        assert!(findings(&source).is_empty(), "{replacement}");
    }
    for boundary in ["}", "later() {", "return", "exit 0"] {
        let source = format!(
            "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\n{boundary}\nprintf '%s' \"$last\"\n"
        );
        assert!(findings(&source).is_empty(), "{boundary}");
    }
}

#[test]
fn nested_loops_do_not_donate_subshell_reads_as_parent_uses() {
    let source = "#!/bin/bash\nproducer | while read line; do while check; do\n last=$line\ndone\nprintf '%s' \"$last\"\ndone\n";
    assert!(findings(source).is_empty());
    assert_eq!(
        findings(&format!("{source}printf '%s' \"$last\"\n")).len(),
        1
    );
}

#[test]
fn does_not_treat_nested_functions_or_subshell_writes_as_loop_updates() {
    for body in ["    (last=changed)", "    deferred() { last=changed; }"] {
        let source = format!(
            "#!/bin/bash\nproducer | while read line; do\n{body}\ndone\nprintf '%s' \"$last\"\n"
        );
        assert!(findings(&source).is_empty(), "{body}");
    }
}

#[test]
fn masks_examples_and_resolves_quoted_command_substitution_reads() {
    let examples = "#!/bin/bash\n# producer | while read line; do last=x; done; echo \"$last\"\ncat <<'SCRIPT'\nproducer | while read line; do last=x; done; echo \"$last\"\nSCRIPT\nprintf '%s' 'producer | while read line; do last=x; done; echo \"$last\"'\n";
    assert!(findings(examples).is_empty());
    let body = "#!/bin/bash\nproducer | while read line; do\n last=\"π🍜\"\ndone\n";
    assert_eq!(
        findings(&format!("{body}printf '%s' \"$(printf '%s' \"$last\")\"\n")).len(),
        1
    );
    assert!(findings(&format!("{body}printf '%s' \"$(printf '%s' '$last')\"\n")).is_empty());
    for command in [
        "printf '%s' \"$(printf '%s' \"${missing:-$last}\")\"",
        "printf '%s' `hostname` \"${last}\"",
    ] {
        let result = findings(&format!("{body}{command}\n"));
        assert_eq!(result.len(), 1, "{command}");
        assert_eq!(result[0].code_flow[1].line, 5);
    }
    assert!(findings(&format!("{body}printf '%s' `hostname` '$last'\n")).is_empty());
}

#[test]
fn abstains_on_escaped_lastpipe_option_arguments() {
    let body = "producer | while read line; do\n last=$line\ndone\nprintf '%s' \"$last\"\n";
    for config in [
        "shopt -s last\\pipe",
        "shopt -s last\\p\\ipe",
        "builtin\tshopt\t-s\tlast\\pipe",
        "set +m; shopt -s last\\pipe",
        "set -m; shopt -s last\\pipe",
    ] {
        assert!(
            findings(&format!("#!/bin/bash\n{config}\n{body}")).is_empty(),
            "{config}"
        );
    }
    for config in ["shopt -u lastpipe", "shopt -s extglob"] {
        assert_eq!(
            findings(&format!("#!/bin/bash\n{config}\n{body}")).len(),
            1,
            "{config}"
        );
    }
}

#[test]
fn respects_quote_scopes_inside_backtick_substitution_reads() {
    let body = "#!/bin/bash\nproducer | while read line; do\n last=$line\ndone\n";
    for command in [
        "printf '%s' `printf '%s' '$last'`",
        "printf '%s' \"`printf '%s' '$last'`\"",
        "printf '%s' 'literal `printf %s $last`'",
    ] {
        assert!(
            findings(&format!("{body}{command}\n")).is_empty(),
            "{command}"
        );
        let result = findings(&format!("{body}{command}\nprintf '%s' \"$last\"\n"));
        assert_eq!(result.len(), 1, "{command}");
        assert_eq!(result[0].code_flow[1].line, 6, "{command}");
    }
    for command in [
        "printf '%s' `printf '%s' \"$last\"`",
        "printf '%s' \"`printf '%s' \"$last\"`\"",
        "printf '%s' `printf '%s' \"${last}\"`",
        "printf '%s' `printf '%s' \"$(printf '%s' \"$last\")\"`",
    ] {
        let result = findings(&format!("{body}{command}\n"));
        assert_eq!(result.len(), 1, "{command}");
        assert_eq!(result[0].path, "scan.sh");
        assert_eq!(result[0].line, 2);
        assert_eq!(result[0].confidence, "high");
        assert_eq!(result[0].code_flow[1].line, 5);
    }
}
