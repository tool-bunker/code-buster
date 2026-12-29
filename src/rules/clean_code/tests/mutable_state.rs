use super::*;

#[test]
fn accepts_hidden_final_and_constructor_state() {
    let sources = sources(&[
        (
            "lib/account.dart",
            "class Account {\n  int balance = 0;\n  final String id = 'stable';\n  int _cached = 0;\n  bool operator ==(Object other) => identical(this, other);\n}\nclass _Scanner {\n  int offset = 0;\n}",
        ),
        (
            "src/User.java",
            "public class User {\n public String name;\n public String displayName;\n public final String id = \"stable\";\n private static class Hidden {\n  public String leaked;\n }\n}\nclass MutablePair {\n public Object left;\n public Object right;\n}\npublic class ServerOptions {\n public String host;\n public int port;\n}\npublic class CliAction {\n @Argument(required = true)\n @SuppressWarnings(\"compatibility\")\n public String input;\n}",
        ),
        (
            "src/session.ts",
            "class Session {\n token: string = '';\n readonly id: string = '';\n private secret: string = '';\n constructor(\n   kind: string,\n   options: { message?: string } = {}\n ) {}\n}",
        ),
        (
            "src/Signals.cs",
            "public partial class Signals\n{\n public int Mutable;\n public int AlsoMutable;\n public int Derived => Mutable;\n public event Action Changed;\n public static bool operator ==(Signals left, Signals right) => true;\n private class Hidden\n {\n  public int Leaked;\n }\n}\ninternal struct Native\n{\n public IntPtr Handle;\n}",
        ),
        (
            "src/imports.js",
            "/** A class of analyzer dependencies. */\nconst first = require('./first'),\n  CodePath = require('./code-path');",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = public_mutable_state(&context, &CleanFiles::default());

    assert_eq!(
        findings
            .iter()
            .map(|finding| finding.message.as_str())
            .collect::<Vec<_>>(),
        vec![
            "public mutable field `balance` exposes writable state",
            "public mutable field `Mutable` exposes writable state",
            "public mutable field `name` exposes writable state",
            "public mutable field `token` exposes writable state",
        ]
    );
}

#[test]
fn ignores_comment_delimiters_when_tracking_script_class_scope() {
    let sources = sources(&[(
        "src/factory.ts",
        "abstract class Base {\n\
  // Historical syntax: {)\n\
}\n\
const factory = <T extends typeof Base>(\n\
  value: T,\n\
  params: Options = {\n\
    message: value.name,\n\
  }\n\
) => build(value, params);\n",
    )]);
    let context = unchanged(&sources);

    assert!(public_mutable_state(&context, &CleanFiles::default()).is_empty());
}

#[test]
fn reports_only_exported_script_state_and_excludes_behavior_aliases_and_enum_members() {
    let sources = sources(&[(
        "src/models.ts",
        "import { dependency } from './dependency';\n\
class InternalPath {\n\
  parent: object;\n\
}\n\
export class PublicStatus {\n\
  value: string = '';\n\
}\n\
export class MethodAliases {\n\
  min = this.gte;\n\
  gte() {}\n\
}\n\
export enum Kind {\n\
  First = 'first',\n\
  Second = 'second'\n\
}\n",
    )]);
    let context = unchanged(&sources);

    assert_eq!(
        public_mutable_state(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| finding.message)
            .collect::<Vec<_>>(),
        ["public mutable field `value` exposes writable state"]
    );
}

#[test]
fn accepts_decorator_managed_reactive_script_state() {
    let sources = sources(&[(
        "src/component.ts",
        "export class CounterElement extends HTMLElement {\n\
  @property({ type: Number })\n\
  count = 0\n\
  @state()\n\
  privateStatus = 'idle'\n\
}\n",
    )]);
    let context = unchanged(&sources);

    assert!(public_mutable_state(&context, &CleanFiles::default()).is_empty());
}

#[test]
fn accepts_conventional_error_contract_fields_but_not_domain_state() {
    let sources = sources(&[(
        "src/errors.ts",
        "export interface SerializedError {}\n\
export class TaskAbortError implements SerializedError {\n\
  name = 'TaskAbortError';\n\
  message: string;\n\
  code?: string;\n\
}\n\
export class Account {\n\
  name = '';\n\
}\n",
    )]);
    let context = unchanged(&sources);

    assert_eq!(
        public_mutable_state(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| finding.message)
            .collect::<Vec<_>>(),
        ["public mutable field `name` exposes writable state"]
    );
}

#[test]
fn accepts_frozen_script_instances_and_ignores_generic_type_arguments() {
    let sources = sources(&[
        (
            "src/frozen.js",
            "class FileContext {\n\
  cwd;\n\
  constructor() {\n\
    Object.freeze(this);\n\
  }\n\
}\n\
exports.FileContext = FileContext;\n",
        ),
        (
            "src/source-code.ts",
            "export class SourceCode implements TextSourceCode<{\n\
  LangOptions: LanguageOptions;\n\
  RootNode: Node;\n\
}> {\n\
  mutable: string;\n\
}\n",
        ),
    ]);
    let context = unchanged(&sources);

    assert_eq!(
        public_mutable_state(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| finding.message)
            .collect::<Vec<_>>(),
        ["public mutable field `mutable` exposes writable state"]
    );
}

#[test]
fn tracks_nested_and_split_generic_headers_before_script_class_fields() {
    let sources = sources(&[
        (
            "src/split.ts",
            "export class PublicBox<\n  T\n>\n{\n  value: T;\n}\n",
        ),
        (
            "src/nested.ts",
            "export class NestedBox<\n  T extends Box<Item> & {\n    headerOnly: string;\n  }\n>\n{\n  actual: T;\n}\n",
        ),
        (
            "src/function-type.ts",
            "export class FunctionBox<\n  T extends Box<\n    () => {\n      readonly signatureOnly: string;\n    }\n  >\n>\n{\n  actual: number;\n}\n",
        ),
        (
            "src/header-only.ts",
            "export class HeaderOnly<\n  T extends Box<Item> & {\n    headerOnly: string;\n  }\n>\n{\n  readonly value: T;\n}\n",
        ),
        (
            "src/internal.ts",
            "export {};\nclass InternalBox<\n  T\n>\n{\n  value: T;\n}\n",
        ),
    ]);
    let context = unchanged(&sources);

    assert_eq!(
        public_mutable_state(&context, &CleanFiles::default())
            .into_iter()
            .map(|finding| (finding.path, finding.line))
            .collect::<Vec<_>>(),
        [
            ("src/function-type.ts".to_owned(), 9),
            ("src/nested.ts".to_owned(), 7),
            ("src/split.ts".to_owned(), 5),
        ]
    );
}

#[test]
fn closes_factory_defined_script_classes_before_module_expressions() {
    let sources = sources(&[(
        "src/error.ts",
        "export class CommandError extends Schema.TaggedError<CommandError>()(\n\
  'CommandError',\n\
  { message: Schema.String },\n\
) {}\n\
const platformName = (platform: string) => platform;\n\
const predicate = () =>\n\
  true;\n",
    )]);
    let context = unchanged(&sources);

    assert!(public_mutable_state(&context, &CleanFiles::default()).is_empty());
}

#[test]
fn distinguishes_callable_contracts_from_exported_mutable_state() {
    let sources = sources(&[
        (
            "src/api.d.ts",
            "export declare class FormData {\n  keys: () => Iterator<string>;\n  values: () => Iterator<string>;\n}\nexport declare class Cursor {\n  position: number;\n  end: number;\n}",
        ),
        (
            "src/internal.ts",
            "import { api } from './api';\nclass Cursor {\n  position: number;\n}",
        ),
        (
            "src/public.ts",
            "export class Cursor {\n  position = 0;\n  end = 0;\n}",
        ),
    ]);
    let context = unchanged(&sources);
    let findings = public_mutable_state(&context, &CleanFiles::default());
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.confidence.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![("src/api.d.ts", 6, "high"), ("src/public.ts", 2, "high")]
    );
}
