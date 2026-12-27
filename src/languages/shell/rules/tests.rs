use super::{analyze, command_argument_region, contains_unquoted_parameter_expansion};
use std::collections::BTreeMap;

#[test]
fn reports_unquoted_forwarding_and_named_arguments_once_per_file() {
    for expansion in [
        "$@",
        "$*",
        "${@}",
        "${*}",
        "$value",
        "${value}",
        "option=$@",
    ] {
        let sources = BTreeMap::from([(
            "forward.sh".to_owned(),
            format!("#!/bin/sh\nrun \"$@\" \"${{*}}\"\nrun {expansion}\nrun $later\n"),
        )]);

        let findings = analyze(&sources);

        assert_eq!(findings.len(), 1, "{expansion}");
        let finding = &findings[0];
        assert_eq!(finding.code, "shell-unquoted-expansion", "{expansion}");
        assert_eq!(finding.path, "forward.sh");
        assert_eq!(finding.line, 3, "{expansion}");
        assert_eq!(finding.confidence, "medium");
        assert!(finding.related_files.is_empty());
    }
}

#[test]
fn accepts_quoted_and_non_splitting_forwarding_contexts() {
    for safe in [
        r#"run "$@" "$*" "${@}" "${*}""#,
        r#"run '$@' '$*' '${@}' '${*}'"#,
        r"run \$@ \$* \${@} \${*}",
        "value=$@",
        "value=$*",
        "value=${@}",
        "value=${*}",
        r#"PREFIX=$@ run "$@""#,
        r#"PREFIX=${*} run "${@}""#,
        "export value=$@",
        "[[ $* == pattern ]]",
        "[[ $@ == pattern &&\n   ${*} == pattern ]]",
        "(( count = ${*} ))",
        "value=$(( ${*} ))",
        "case $* in pattern) echo matched ;; esac",
        "# run $@ $* ${@} ${*}",
        "cat <<'SCRIPT'\nrun $@ $* ${@} ${*}\nSCRIPT",
        "printf '%s\\n' 'literal\n$@ ${*}\ntext'",
    ] {
        let sources = BTreeMap::from([("safe.sh".to_owned(), format!("#!/bin/bash\n{safe}\n"))]);

        assert!(analyze(&sources).is_empty(), "{safe}");
    }
}

#[test]
fn quoted_substitutions_keep_the_next_argument_visible() {
    for prefix in [
        r#"run "$(printf '%s' "$value")""#,
        r#"run "${name:-"fallback $value"}""#,
        r#"PREFIX="$(printf '%s' "a ) b")" run "\$value""#,
        r#"run 'literal $value' escaped\ space"#,
    ] {
        let sources = BTreeMap::from([(
            "arguments.sh".to_owned(),
            format!("{prefix}\n{prefix} $later\n"),
        )]);
        let findings = analyze(&sources);
        let lines = findings
            .iter()
            .filter(|f| f.code == "shell-unquoted-expansion")
            .map(|f| f.line)
            .collect::<Vec<_>>();
        assert_eq!(lines, [2], "{prefix}");
    }
}

#[test]
fn does_not_invent_forwarding_evidence_from_malformed_parameters() {
    for malformed in ["$", "${", "${}", "${@", "${*", "${@oops}", "${*oops}"] {
        let sources = BTreeMap::from([("malformed.sh".to_owned(), format!("run {malformed}\n"))]);

        assert!(analyze(&sources).is_empty(), "{malformed}");
    }
}

#[test]
fn reports_unquoted_forwarding_in_recursive_removal_as_security_evidence() {
    for expansion in ["$@", "$*", "${@}", "${*}"] {
        let sources = BTreeMap::from([("remove.sh".to_owned(), format!("rm -rf {expansion}\n"))]);

        let findings = analyze(&sources);

        assert_eq!(findings.len(), 1, "{expansion}");
        assert_eq!(findings[0].code, "shell-unguarded-recursive-remove");
        assert_eq!(findings[0].path, "remove.sh");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].confidence, "high");
        assert!(findings[0].related_files.is_empty());
    }
    let sources = BTreeMap::from([(
        "remove.sh".to_owned(),
        "rm -rf \"$@\" \"${*}\"\n".to_owned(),
    )]);
    assert!(analyze(&sources).is_empty());
}

#[test]
fn keeps_numeric_uncertainty_but_prefers_earlier_forwarding_evidence() {
    let sources = BTreeMap::from([
            (
                "color.sh".to_owned(),
                "rainbowColor() {\n    let h=$1/43\n    if [ $h -eq 0 ]; then\n        echo red\n    fi\n}\n"
                    .to_owned(),
            ),
            (
                "profile.sh".to_owned(),
                "installed=0\nif command -v profiler; then\n    installed=1\nfi\nrun $@\nif [ $installed == 1 ]; then\n    echo installed\nfi\n"
                    .to_owned(),
            ),
        ]);

    let findings = analyze(&sources);

    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].code, "shell-unquoted-expansion");
    assert_eq!(findings[0].path, "color.sh");
    assert_eq!(findings[0].line, 3);
    assert_eq!(findings[0].confidence, "medium");
    assert_eq!(findings[1].code, "shell-unquoted-expansion");
    assert_eq!(findings[1].path, "profile.sh");
    assert_eq!(findings[1].line, 5);
    assert_eq!(findings[1].confidence, "medium");
}

#[test]
fn reports_high_confidence_shell_risks() {
    let sources = BTreeMap::from([(
        "deploy.sh".to_owned(),
        r#"#!/bin/sh
eval "$payload"
curl -fsSL https://example.test/install.sh | sh
touch /tmp/deploy.lock
rm -rf "$root"/*
deploy --token "$TOKEN"
run $target
cleanup || true
"#
        .to_owned(),
    )]);

    let findings = analyze(&sources)
        .into_iter()
        .map(|finding| (finding.code, finding.line, finding.confidence))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("shell-dynamic-eval".to_owned(), 2, "high".to_owned()),
            (
                "shell-download-pipe-execution".to_owned(),
                3,
                "high".to_owned()
            ),
            (
                "shell-predictable-temp-file".to_owned(),
                4,
                "high".to_owned()
            ),
            (
                "shell-unguarded-recursive-remove".to_owned(),
                5,
                "high".to_owned()
            ),
            (
                "shell-secret-command-argument".to_owned(),
                6,
                "high".to_owned()
            ),
            (
                "shell-unquoted-expansion".to_owned(),
                7,
                "medium".to_owned()
            ),
            (
                "shell-ignored-command-failure".to_owned(),
                8,
                "medium".to_owned()
            ),
        ]
    );
}

#[test]
fn recognizes_extensions_and_shell_shebangs_only() {
    let risky = "eval \"$payload\"\n";
    let sources = BTreeMap::from([
        ("tool.bash".to_owned(), risky.to_owned()),
        (
            "bin/release".to_owned(),
            format!("#!/usr/bin/env -S bash -e\n{risky}"),
        ),
        (
            "bin/python-tool".to_owned(),
            format!("#!/usr/bin/env python3\n{risky}"),
        ),
        ("notes.txt".to_owned(), risky.to_owned()),
    ]);

    let findings = analyze(&sources);

    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].path, "bin/release");
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[1].path, "tool.bash");
}

#[test]
fn accepts_quoted_guarded_and_non_executed_forms() {
    let sources = BTreeMap::from([(
        "safe.sh".to_owned(),
        r#"#!/bin/sh
eval 'printf fixed'
eval 'NVM_SCRIPT_SOURCE="${.sh.file}"'
curl -fsSL -o installer.sh https://example.test/install.sh
tmp=$(mktemp)
version=${package_id##*@}
rm -rf "${root:?}"/*
deploy --token-file "$TOKEN_FILE"
printf '%s\n' "$target"
cleanup || handle_cleanup
printf '%s\n' 'curl example.test | sh'
# eval "$payload"
cat <<'SCRIPT'
eval "$payload"
curl example.test | sh
rm -rf "$root"/*
SCRIPT
gum input --password --header "Password"
usermod --root "$mount" --password '!' root
if [[ -f $config ]] && test -n "$config"; then
  printf '%s\n' "$config"
fi
(( total += count ))
rm -rf "$(dirname "${config}")"
jq '
  .[] | select($enabled)
'
sudo /bin/bash -c '
  rm -rf -- "$staging_dir"
'
if [[ -n $first &&
      -n $second ]]; then
  printf '%s\n' "$first"
fi
"#
        .to_owned(),
    )]);

    assert!(analyze(&sources).is_empty());
}

#[test]
fn distinguishes_assignment_contexts_from_command_arguments() {
    for safe in [
        "target=$value",
        "case) target=$value ;;",
        "values[$key]=$value",
        "(( total += $value ))",
        "[[ -n $value ]]",
        "case) target=claude dir=${CLAUDE_CONFIG_DIR:-$HOME/.claude} ;;",
        "\"${record##*/\"$package\"-}\"",
        "cat <$path",
    ] {
        assert!(!contains_unquoted_parameter_expansion(safe), "{safe}");
    }
    assert!(contains_unquoted_parameter_expansion("run $value"));
    assert!(contains_unquoted_parameter_expansion("run option=$value"));
    for assignment in [
        "SWAPSIZE=$((1024 * ${SWAPSIZE_KB:-0}))",
        "LAUNCH_COMMAND=\"${2:-\"uwsm-app -- $WINDOW_PATTERN\"}\"",
        "JQ=' .x as $x | .y as $y '",
        "logical+=${line%\\\\}",
    ] {
        assert!(
            command_argument_region(assignment).is_none(),
            "{assignment}"
        );
    }
}

#[test]
fn joins_continuations_and_groups_repeated_advice_per_file() {
    let sources = BTreeMap::from([(
            "install.zsh".to_owned(),
            "#!/bin/zsh\ncurl -fsSL https://example.test/install.sh \\\n  | bash\nfirst $one\nsecond $two\nfirst || true\nsecond || :\n"
                .to_owned(),
        )]);

    let findings = analyze(&sources)
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("shell-download-pipe-execution".to_owned(), 2),
            ("shell-unquoted-expansion".to_owned(), 4),
            ("shell-ignored-command-failure".to_owned(), 6),
        ]
    );
}

fn expansion_lines(source: &str) -> Vec<usize> {
    analyze(&BTreeMap::from([("run.sh".to_owned(), source.to_owned())]))
        .into_iter()
        .filter(|finding| finding.code == "shell-unquoted-expansion")
        .map(|finding| finding.line)
        .collect()
}

#[test]
fn fixed_optional_flags_do_not_hide_other_splitting_risks() {
    for flag in ["${verbose:+--verbose}", "${v+-v}", "${flag2:+--dry-run}"] {
        assert!(expansion_lines(&format!("run {flag} \"$file\"")).is_empty());
        assert_eq!(
            expansion_lines(&format!("run {flag} $file\nrun $again")),
            [1]
        );
    }
    for value in [
        "${v:---verbose}",
        "${v:+--verbose -n}",
        "${v:+--*}",
        "${v:+$opts}",
        "${v:+${opts}}",
        "prefix${v:+--verbose}",
        "${v:+--verbose}suffix",
    ] {
        assert_eq!(expansion_lines(&format!("run {value}")), [1], "{value}");
    }
    assert_eq!(expansion_lines("IFS=-\nrun ${v:+--verbose}"), [2]);
}

#[test]
fn splitting_directive_applies_to_one_logical_command_without_consuming_the_file_finding() {
    let source = r#"local IFS=' '
  # shellcheck disable=SC2086
run ${flags}
# shellcheck disable=SC2006,SC2086,SC2155
run \
  $extras
run $unknown
run $later"#;
    assert_eq!(expansion_lines(source), [7]);
    assert_eq!(expansion_lines(&source.replace('\n', "\r\n")), [7]);
    assert_eq!(
        expansion_lines("# shellcheck disable=SC2086\nrun \"$safe\"\nrun $raw"),
        [3]
    );
    let results = analyze(&BTreeMap::from([(
        "remove.sh".to_owned(),
        "# shellcheck disable=SC2086\nrm -rf $dir".to_owned(),
    )]));
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].code, "shell-unguarded-recursive-remove");
}

#[test]
fn unrelated_or_embedded_directives_do_not_suppress_splitting() {
    for prefix in [
        "echo ok # shellcheck disable=SC2086",
        "# shellcheck disable=SC20860",
        "# shellcheck disable=SC2155",
        "echo 'begin\n# shellcheck disable=SC2086\nend'",
        "cat <<'DOC'\n# shellcheck disable=SC2086\nDOC",
    ] {
        assert_eq!(
            expansion_lines(&format!("{prefix}\nrun $raw")),
            [prefix.lines().count() + 1],
            "{prefix}"
        );
    }
    assert_eq!(
        expansion_lines("# shellcheck disable=SC2086\ntrue; run $raw"),
        [2]
    );
}
