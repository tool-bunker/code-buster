use super::*;

#[test]
fn accepts_role_based_naming_outliers() {
    let sources = sources(&[
        ("lib/services/audit_service.dart", ""),
        ("lib/services/cache_service.dart", ""),
        ("lib/services/mail_service.dart", ""),
        ("lib/services/order_service.dart", ""),
        ("lib/services/user_service.dart", ""),
        ("lib/services/rules.dart", ""),
    ]);
    let context = unchanged(&sources);
    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn accepts_compound_separator_name_among_single_word_peers() {
    let sources = sources(&[
        ("src/commands/cache.rs", ""),
        ("src/commands/config.rs", ""),
        ("src/commands/fix.rs", ""),
        ("src/commands/graph.rs", ""),
        ("src/commands/rules.rs", ""),
        ("src/commands/repository_view.rs", ""),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn accepts_standard_java_metadata_file_names() {
    let sources = sources(&[
        ("src/main/java/example/Alpha.java", ""),
        ("src/main/java/example/Bravo.java", ""),
        ("src/main/java/example/Charlie.java", ""),
        ("src/main/java/example/Delta.java", ""),
        ("src/main/java/example/Echo.java", ""),
        ("src/main/java/example/package-info.java", ""),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn accepts_compound_pascal_name_among_pascal_peers() {
    let sources = sources(&[
        ("src/Parser.cs", ""),
        ("src/Lexer.cs", ""),
        ("src/Token.cs", ""),
        ("src/Syntax.cs", ""),
        ("src/Trivia.cs", ""),
        ("src/Parser_Async.cs", ""),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn accepts_single_word_names_in_lowercase_naming_families() {
    let sources = sources(&[
        ("src/errorMap.ts", ""),
        ("src/issueCode.ts", ""),
        ("src/objectUtil.ts", ""),
        ("src/parseInput.ts", ""),
        ("src/typeAlias.ts", ""),
        ("src/util.ts", ""),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn accepts_pascal_case_files_named_after_their_exported_symbol() {
    let sources = sources(&[
        ("src/errors/abortError.ts", ""),
        ("src/errors/apiError.ts", ""),
        ("src/errors/httpError.ts", ""),
        ("src/errors/queryError.ts", ""),
        ("src/errors/stateError.ts", ""),
        (
            "src/errors/HandledError.ts",
            "export class HandledError extends Error {}",
        ),
        ("src/react/apiContext.tsx", ""),
        ("src/react/buildHooks.tsx", ""),
        ("src/react/createApi.tsx", ""),
        ("src/react/moduleName.tsx", ""),
        ("src/react/useQuery.tsx", ""),
        (
            "src/react/ApiProvider.tsx",
            "export function ApiProvider() { return null; }",
        ),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}

#[test]
fn peer_naming_accepts_imported_component_tests_but_reports_unrelated_outliers() {
    let mut sources = sources(&[
        ("src/selection/inspectorChoices.test.ts", ""),
        ("src/selection/inspectorChoices.ts", ""),
        ("src/selection/inspectorState.ts", ""),
        ("src/selection/selectionActions.ts", ""),
        ("src/selection/selectionEvents.ts", ""),
        (
            "src/selection/SelectionInspector.svelte",
            "<div>Selection</div>",
        ),
        (
            "src/selection/SelectionInspector.component.test.ts",
            "import SelectionInspector from './SelectionInspector.svelte';",
        ),
        ("src/selection/UnrelatedInspector.component.test.ts", ""),
    ]);
    for name in [
        "auditView",
        "cacheView",
        "detailView",
        "eventView",
        "filterView",
    ] {
        sources.insert(format!("src/selection/{name}.svelte"), String::new());
        sources.insert(
            format!("src/selection/{name}.component.test.ts"),
            format!("import Component from './{name}.svelte';"),
        );
    }
    let context = unchanged(&sources);
    let findings = inconsistent_peer_file_naming(&context);

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "inconsistent-peer-file-naming");
    assert_eq!(
        findings[0].path,
        "src/selection/UnrelatedInspector.component.test.ts"
    );
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[0].confidence, "high");
    assert_eq!(
        findings[0].related_files,
        [
            "src/selection/inspectorChoices.test.ts",
            "src/selection/inspectorChoices.ts",
            "src/selection/inspectorState.ts",
        ]
    );
}

#[test]
fn peer_naming_requires_a_real_matching_component_test_import() {
    for (test_name, test_source, counterpart, counterpart_source) in [
        (
            "SelectionInspector.component.test.ts",
            "import SelectionInspector from './SelectionInspector.svelte';",
            "OtherInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "import SelectionInspector from './selectionInspector.svelte';",
            "selectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "import OtherInspector from './OtherInspector.svelte';",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "const componentName = 'SelectionInspector';",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "/*\nimport SelectionInspector from './SelectionInspector.svelte';\n*/",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "const example = `\nimport SelectionInspector from './SelectionInspector.svelte';\n`;",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.test.ts",
            "import { SelectionInspector } from './SelectionInspector.ts';",
            "SelectionInspector.ts",
            "export class SelectionInspector {}",
        ),
        (
            "SelectionInspector.component.ts",
            "import SelectionInspector from './SelectionInspector.svelte';",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.test.tsx",
            "import SelectionInspector from './SelectionInspector.tsx';",
            "OtherInspector.svelte",
            "",
        ),
        (
            "Selection_inspector.component.test.ts",
            "import SelectionInspector from './SelectionInspector.svelte';",
            "SelectionInspector.svelte",
            "",
        ),
    ] {
        let mut sources = sources(&[
            ("src/inspectorChoices.test.ts", ""),
            ("src/inspectorChoices.ts", ""),
            ("src/inspectorState.ts", ""),
            ("src/selectionActions.ts", ""),
            ("src/selectionEvents.ts", ""),
        ]);
        let test_path = format!("src/{test_name}");
        sources.insert(test_path.clone(), test_source.to_owned());
        sources.insert(format!("src/{counterpart}"), counterpart_source.to_owned());
        let context = unchanged(&sources);
        let findings = inconsistent_peer_file_naming(&context);

        assert_eq!(findings.len(), 1, "{test_name}: {test_source}");
        assert_eq!(findings[0].path, test_path);
        assert_eq!(findings[0].confidence, "high");
    }
}

#[test]
fn peer_naming_accepts_proven_test_contracts_across_styles_and_source_roles() {
    for (test_name, test_source, counterpart, counterpart_source) in [
        (
            "SelectionInspector.test.ts",
            "import SelectionInspector from './SelectionInspector.svelte';",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.component.spec.js",
            "import SelectionInspector from './SelectionInspector.svelte';",
            "SelectionInspector.svelte",
            "",
        ),
        (
            "SelectionInspector.test.tsx",
            "import SelectionInspector from './SelectionInspector.tsx';",
            "SelectionInspector.tsx",
            "export default function SelectionInspector() { return null; }",
        ),
        (
            "SelectionInspector.spec.jsx",
            "import SelectionInspector from './SelectionInspector.jsx';",
            "SelectionInspector.jsx",
            "export default function SelectionInspector() { return null; }",
        ),
        (
            "SelectionInspector.spec.ts",
            "import {\n  SelectionInspector,\n} from './SelectionInspector.ts';",
            "SelectionInspector.ts",
            "export class SelectionInspector {}",
        ),
        (
            "selection_inspector.test.ts",
            "import { selection_inspector } from './selection_inspector.ts';",
            "selection_inspector.ts",
            "export function selection_inspector() {}",
        ),
    ] {
        let mut sources = sources(&[
            ("src/inspectorChoices.test.ts", ""),
            ("src/inspectorChoices.ts", ""),
            ("src/inspectorState.ts", ""),
            ("src/selectionActions.ts", ""),
            ("src/selectionEvents.ts", ""),
        ]);
        sources.insert(format!("src/{test_name}"), test_source.to_owned());
        sources.insert(format!("src/{counterpart}"), counterpart_source.to_owned());
        let context = unchanged(&sources);

        assert!(
            inconsistent_peer_file_naming(&context).is_empty(),
            "{test_name}: {test_source}"
        );
    }
}

#[test]
fn peer_naming_recognizes_feature_component_tests_without_hiding_unrelated_outliers() {
    for (test_name, import, counterpart, exempt) in [
        (
            "FeatureGeometry.component.test.ts",
            "../components/ActualPanel.svelte",
            "src/components/ActualPanel.svelte",
            true,
        ),
        (
            "FeatureChoices.component.test.ts",
            "./ActualPanel.svelte",
            "src/views/ActualPanel.svelte",
            true,
        ),
        (
            "UnrelatedFeature.test.ts",
            "../components/ActualPanel.svelte",
            "src/components/ActualPanel.svelte",
            false,
        ),
        (
            "FeatureGeometry.component.test.ts",
            "./actualPanel.svelte",
            "src/views/actualPanel.svelte",
            false,
        ),
        (
            "FeatureGeometry.component.test.ts",
            "@/components/ActualPanel.svelte",
            "src/components/ActualPanel.svelte",
            false,
        ),
        (
            "FeatureGeometry.component.test.ts",
            "../../../src/components/ActualPanel.svelte",
            "src/components/ActualPanel.svelte",
            false,
        ),
    ] {
        let mut sources = sources(&[
            ("src/views/inspectorChoices.test.ts", ""),
            ("src/views/inspectorChoices.ts", ""),
            ("src/views/inspectorState.ts", ""),
            ("src/views/selectionActions.ts", ""),
            ("src/views/selectionEvents.ts", ""),
        ]);
        let test_path = format!("src/views/{test_name}");
        sources.insert(test_path.clone(), format!("import Panel from '{import}';"));
        sources.insert(counterpart.to_owned(), "<div>Panel</div>".to_owned());
        let context = unchanged(&sources);
        let reported = inconsistent_peer_file_naming(&context)
            .into_iter()
            .map(|finding| finding.path)
            .collect::<Vec<_>>();
        let expected = if exempt { Vec::new() } else { vec![test_path] };
        assert_eq!(reported, expected, "{test_name}: {import}");
    }
}

#[test]
fn compares_peer_file_names_within_the_same_role() {
    let sources = sources(&[
        (
            "src/services/AccountService.ts",
            "export class AccountService {}",
        ),
        (
            "src/services/CacheService.ts",
            "export class CacheService {}",
        ),
        ("src/services/MailService.ts", "export class MailService {}"),
        (
            "src/services/OrderService.ts",
            "export class OrderService {}",
        ),
        ("src/services/UserService.ts", "export class UserService {}"),
        (
            "src/services/chromiumLocalStorage.ts",
            "export const storage = {};",
        ),
        ("src/utils/parseInput.ts", ""),
        ("src/utils/readConfig.ts", ""),
        ("src/utils/resolvePath.ts", ""),
        ("src/utils/writeOutput.ts", ""),
        ("src/utils/formatValue.ts", ""),
        ("src/utils/cloud-drafts.ts", ""),
    ]);
    let context = unchanged(&sources);

    assert_eq!(
        inconsistent_peer_file_naming(&context)
            .into_iter()
            .map(|finding| finding.path)
            .collect::<Vec<_>>(),
        ["src/utils/cloud-drafts.ts"]
    );
}

#[test]
fn separates_native_headers_and_localized_java_resources_from_source_peers() {
    let sources = sources(&[
        ("native/Alpha.c", ""),
        ("native/Bravo.c", ""),
        ("native/Charlie.c", ""),
        ("native/Delta.c", ""),
        ("native/Echo.c", ""),
        ("native/shared_api.h", ""),
        ("resources/Message_de.java", ""),
        ("resources/Message_fr.java", ""),
        ("resources/Message_sv.java", ""),
        ("resources/Message_es.java", ""),
        ("resources/Message_it.java", ""),
        ("resources/Message.java", ""),
    ]);
    let context = unchanged(&sources);

    assert!(inconsistent_peer_file_naming(&context).is_empty());
}
#[test]
fn separates_importable_python_helpers_from_executable_script_peers() {
    let sources = sources(&[
        ("scripts/shared_helpers.py", "def helper(): pass"),
        ("scripts/check-one.py", "from shared_helpers import helper"),
        ("scripts/check-two.py", "import shared_helpers as helpers"),
        ("scripts/check-three.py", ""),
        ("scripts/check-four.py", ""),
        ("scripts/check-five.py", ""),
        ("other/lone_outlier.py", ""),
        ("other/check-one.py", ""),
        ("other/check-two.py", ""),
        ("other/check-three.py", ""),
        ("other/check-four.py", ""),
        ("other/check-five.py", ""),
    ]);
    let context = unchanged(&sources);
    let findings = inconsistent_peer_file_naming(&context);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "inconsistent-peer-file-naming");
    assert_eq!(findings[0].path, "other/lone_outlier.py");
    assert_eq!(findings[0].line, 1);
    assert_eq!(findings[0].confidence, "high");
    assert_eq!(findings[0].related_files.len(), 3);
}
