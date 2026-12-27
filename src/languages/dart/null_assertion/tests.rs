use crate::languages::dart::test_helpers::Fixture;

use super::*;

#[test]
fn reports_unsafe_assertions_but_accepts_whole_match_access() {
    let fixture = Fixture::new([(
        "lib/matches.dart",
        "String unsafe(String? value) => value!;\nString whole(Match match) => match.group(0)!;\nString optionalWhole(Match? match) => match?.group(0)!;\nString capture(Match match) => match.group(1)!;\nbool check(String? value) => value != null;\nbool absent(String? value) => value == null || !value.isEmpty;",
    )]);

    assert_eq!(lines(&fixture), vec![1, 4]);
}

#[test]
fn accepts_map_lookups_while_iterating_matching_keys() {
    let fixture = Fixture::new([(
        "lib/null_assertions.dart",
        "String unsafe(Map<String, String> values, String key) => values[key]!;\nList<int> safe(Map<String, String> values) {\n  final output = <int>[];\n  for (final key in values.keys.toList()..sort()) {\n    output.add(values[key]!.length);\n  }\n  return <int>[\n    for (final key in values.keys) values[key]!.length,\n  ];\n}",
    )]);

    assert_eq!(lines(&fixture), vec![1]);
}

#[test]
fn accepts_matching_presence_guards_only() {
    let fixture = Fixture::new([(
        "lib/config.dart",
        "String? guarded(Map<String, String> values, String key, String other) {\n  if (!values.containsKey(key)) return null;\n  final String found = values[key]!;\n  if (values.containsKey(other)) return found + values[key]!;\n  return found + values[other]!;\n}",
    )]);

    assert_eq!(lines(&fixture), vec![5]);
}

#[test]
fn recognizes_local_flow_guards_and_getter_conditions() {
    let fixture = Fixture::new([(
        "lib/null_assertions.dart",
        "class Gesture {\n  (int, int)? _start;\n  bool _cancelled = false;\n\n  bool get active => _start != null && !_cancelled;\n\n  int preview() {\n    if (!active) return 0;\n    return _start!.$1;\n  }\n\n  int unsafePreview() => _start!.$1;\n}\n\nString guardedBranch(String? item, bool erase) {\n  if (item == null && !erase) return 'none';\n  final behavior = erase ? 'erase' : item!.toUpperCase();\n  if (behavior == 'paint' && !erase) return item!;\n  return behavior;\n}\n\nvoid immediateGuard(Holder holder) {\n  if (holder.value != null) consume(holder.value!);\n}\n\nString incompleteGuard(String? value, bool enabled) {\n  if (value == null && enabled) return 'none';\n  return value!;\n}\n\nString invalidatedGuard(String? value) {\n  if (value == null) return 'none';\n  value = null;\n  return value!;\n}",
    )]);

    assert_eq!(lines(&fixture), vec![12, 28, 34]);
}

#[test]
fn accepts_multiline_property_short_circuit_guards() {
    let source = "void visit(Field field) {\n  if (!field.isStatic &&\n      field.getter != null &&\n      (field.getter!.isAbstract || !field.getter!.isOriginDeclaration)) {\n    use(field);\n  }\n}";
    let assertion = source.find("field.getter!").unwrap() + "field.getter".len();
    assert!(lexically_proven_non_null(source, assertion, "field.getter"));
    let fixture = Fixture::new([("lib/guard.dart", source)]);
    assert!(lines(&fixture).is_empty());
}

#[test]
fn applies_getter_guards_across_repeated_conditions() {
    let source = "class Field {\n  Element element;\n  bool get isSerializable =>\n      element.getter != null && element.getter!.isAbstract;\n  void validate() {\n    if (isSerializable && element.getter!.returnType.isFunction) return;\n    if (isSerializable &&\n        element.getter!.returnType.isRecord) return;\n  }\n}";
    let fixture = Fixture::new([("lib/field.dart", source)]);
    assert!(lines(&fixture).is_empty());
}

#[test]
fn uses_short_circuit_conditions_for_right_hand_assertions() {
    let fixture = Fixture::new([(
        "lib/short_circuit.dart",
        "bool safe(String? value) => value != null && value!.isNotEmpty;\nbool safeMulti(Holder guard) {\n  final bool exits = guard.value != null &&\n      use(guard.value!);\n  return exits;\n}\nbool unsafe(String? value, bool enabled) => enabled && value!.isNotEmpty;",
    )]);

    assert_eq!(lines(&fixture), vec![7]);
}

#[test]
fn accepts_multiline_short_circuit_in_nested_calls() {
    let source = "void analyze(IfStatement guard) {\n  final bool thenExits = alwaysExits(guard.thenStatement);\n  final bool elseExits =\n      guard.elseStatement != null &&\n      alwaysExits(guard.elseStatement!);\n}";
    let fixture = Fixture::new([("lib/analyzer.dart", source)]);

    assert!(lines(&fixture).is_empty());
}

#[test]
fn accepts_multiline_ternary_and_interpolation_guards() {
    let fixture = Fixture::new([(
        "lib/ternaries.dart",
        r#"String render(String? value, String? other) {
  final direct = value != null
      ? value!.length
      : 0;
  final inverse = value == null
      ? 0
      : value!.length;
  final nested = value == null
      ? other == null
          ? 0
          : other!.length
      : value!.length;
  final text =
      '${value != null ? value!.length : 0} ${other != null ? other!.length : 0}';
  if (other == null) return text;
  return '$text ${other!.length}';
}
int unsafe(String? value) => value!.length;"#,
    )]);

    assert_eq!(lines(&fixture), vec![18]);
}

#[test]
fn handles_interpolation_guards_without_crossing_argument_boundaries() {
    let fixture = Fixture::new([(
        "lib/interpolation.dart",
        "bool safe(File? workspace) {\n  return workspace != null &&\n      File('${workspace!.path}.requested').existsSync();\n}\n\nvoid unsafe(File? workspace) {\n  assert(\n    workspace == null || workspace.path.isEmpty,\n    'invalid ${workspace!.path}',\n  );\n}",
    )]);

    assert_eq!(lines(&fixture), vec![9]);
}

#[test]
fn finds_the_start_of_nested_postfix_chains() {
    let source = "préfixe?.items[index](argument).name";

    assert_eq!(postfix_operand_start(source, source.len()), 0);
    assert!(source.is_char_boundary(postfix_operand_start(source, source.len())));
}

fn lines(fixture: &Fixture) -> Vec<usize> {
    analyze(&fixture.context())
        .into_iter()
        .map(|finding| finding.line)
        .collect()
}
