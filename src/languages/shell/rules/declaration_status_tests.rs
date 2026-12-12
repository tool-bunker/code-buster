use super::analyze;
use std::collections::BTreeMap;

#[test]
fn reports_declarations_that_mask_substitution_status() {
    for statement in [
        "local value=\"$(load_value)\"",
        "export value=$(load_value --flag)",
        "readonly value=`load_value`",
        "declare -r value=\"$(load_value)\"",
        "typeset first=fixed second=\"$(load_value)\"",
        "builtin local value=$(load_value)",
        "command export value=$(load_value)",
        "if local value=$(load_value); then :; fi",
        "load() { local value=$(load_value); }",
        "printf '%s' 'π🍜'; local value=\"$(load_value)\"",
        r"printf '%s' \\; local value=$(load_value)",
        r"printf '%s' \;local text; local value=$(load_value)",
        "load(){\tlocal value=$(load_value); }",
    ] {
        let sources = BTreeMap::from([(
            "deploy.sh".to_owned(),
            format!("#!/bin/bash\n{statement}\n"),
        )]);
        let findings = analyze(&sources)
            .into_iter()
            .filter(|finding| finding.code == "shell-declaration-masks-status")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1, "{statement}");
        assert_eq!(findings[0].path, "deploy.sh");
        assert_eq!(findings[0].line, 2, "{statement}");
        assert_eq!(findings[0].confidence, "high");
    }
}

#[test]
fn preserves_safe_assignments_and_nonexecuted_declaration_examples() {
    for statement in [
        "local value; value=$(load_value) || return",
        "value=$(load_value) || exit; export value",
        "local value=fixed",
        "local value=\"$existing\"",
        "local value=$((count + 1))",
        "local value='$(load_value)'",
        "local value=\"\\$(load_value)\"",
        "local value=\\`literal\\`",
        "local value; printf '%s' \"$(load_value)\"",
        "local value; other=$(load_value)",
        "local -p value=$(load_value)",
        "declare -f value=$(load_value)",
        "export -f value=$(load_value)",
        "printf '%s' 'local value=$(load_value)'",
        "printf '%s' \"local value=\\$(load_value)\"",
        "# local value=$(load_value)",
        "cat <<'SCRIPT'\nlocal value=$(load_value)\nSCRIPT",
        "printf '%s' 'literal\nlocal value=$(load_value)\ntext'",
        "printf '%s' \\;local value=$(load_value)",
        r"printf '%s' \\\;local value=$(load_value)",
        "printf '%s' prefix{local value=$(load_value)",
        "printf '%s' {local value=$(load_value)",
        "printf '%s' {export value=$(load_value)",
        "local value=\"$(unterminated\"",
        "local value=`unterminated\\`",
    ] {
        let sources =
            BTreeMap::from([("safe.sh".to_owned(), format!("#!/bin/bash\n{statement}\n"))]);
        assert!(
            analyze(&sources)
                .iter()
                .all(|finding| finding.code != "shell-declaration-masks-status"),
            "{statement}"
        );
    }
}

#[test]
fn groups_masked_statuses_and_retains_multiline_command_locations() {
    for newline in ["\n", "\r\n"] {
        let source = [
            "#!/bin/bash",
            "load() {",
            "  local first=\"$(",
            "    load_value",
            "  )\"",
            "  export second=\\",
            "    $(load_other)",
            "}",
        ]
        .join(newline);
        let sources = BTreeMap::from([("multiline.bash".to_owned(), source)]);
        let findings = analyze(&sources)
            .into_iter()
            .filter(|finding| finding.code == "shell-declaration-masks-status")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
    }
}

#[test]
fn distinguishes_parameter_expansion_data_from_executed_declarations() {
    for (statement, expected) in [
        ("x=${missing:-text; export y=$(printf data)}", 0),
        ("x=${missing:-${other:-text; export y=$(printf data)}}", 0),
        ("x=${missing:-text; readonly y=$(printf data)}", 0),
        ("x=${missing:-text}; export y=$(printf data)", 1),
        (
            "x=${missing:-text; export y=$(printf data)}; export z=$(load)",
            1,
        ),
        ("export x=${missing:-$(load)}", 1),
    ] {
        let sources = BTreeMap::from([(
            "parameter.bash".to_owned(),
            format!("#!/bin/bash\n{statement}\n"),
        )]);
        let findings = analyze(&sources)
            .into_iter()
            .filter(|finding| finding.code == "shell-declaration-masks-status")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), expected, "{statement}");
        for finding in findings {
            assert_eq!(finding.path, "parameter.bash");
            assert_eq!(finding.line, 2);
            assert_eq!(finding.confidence, "high");
        }
    }
}

#[test]
fn recognizes_substitutions_after_parameter_expansion_fallback_text() {
    for (statement, expected) in [
        ("export value=${unset:-fallback $(load_value)}", 1),
        ("export value=${unset:-${other:-fallback $(load_value)}}", 1),
        ("export value=${unset:-\"fallback $(load_value)\"}", 1),
        ("export value=\"${unset:-fallback $(load_value)}\"", 1),
        ("export value=${unset:-fallback `load_value`}", 1),
        ("export value=$(( $(load_value) + 1 ))", 1),
        (
            "export value=${unset:-fallback '$literal $(load_value)'}",
            0,
        ),
        ("export value=${unset:-fallback \\$(load_value)}", 0),
        ("export value=${unset:-fallback text}", 0),
        ("value=${unset:-fallback $(load_value)}; export value", 0),
    ] {
        let sources = BTreeMap::from([(
            "fallback.bash".to_owned(),
            format!("#!/bin/bash\n{statement}\n"),
        )]);
        let findings = analyze(&sources)
            .into_iter()
            .filter(|finding| finding.code == "shell-declaration-masks-status")
            .collect::<Vec<_>>();
        assert_eq!(findings.len(), expected, "{statement}");
        for finding in findings {
            assert_eq!(finding.path, "fallback.bash");
            assert_eq!(finding.line, 2);
            assert_eq!(finding.confidence, "high");
        }
    }
}

#[test]
fn preserves_removal_offsets_after_quoted_unicode() {
    let sources = BTreeMap::from([(
        "remove.sh".to_owned(),
        "printf '%s' 'π🍜'; rm -rf \"$root\"/*\n".to_owned(),
    )]);
    let findings = analyze(&sources);
    assert!(findings.iter().any(|finding| {
        finding.code == "shell-unguarded-recursive-remove" && finding.line == 1
    }));
}
