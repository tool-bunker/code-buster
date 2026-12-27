use crate::languages::dart::test_helpers::Fixture;

use super::*;

#[test]
fn finds_json_cast_and_serialization_contract_risks() {
    let fixture = Fixture::new([(
        "lib/model.dart",
        "class Model {\n  Model(this.id, this.name);\n  final int id;\n  final String name;\n  factory Model.fromJson(Map<String, dynamic> json) =>\n      Model(json['id'] as int, json['title'] as String);\n  Map<String, Object?> toJson() => {'id': id, 'name': name};\n}",
    )]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-json-cast-without-validation".to_owned(), 6),
            ("dart-json-cast-without-validation".to_owned(), 6),
            ("dart-json-serialization-asymmetry".to_owned(), 1),
        ]
    );
}

#[test]
fn honors_type_guards_and_corrupt_input_fallbacks() {
    let fixture = Fixture::new([(
        "lib/cache.dart",
        "class Cache {\n  int _valueFromJson(Map<String, Object?> json) => json['value'] as int;\n  Object? guarded(Map<String, dynamic> json) {\n    if (json['name'] is String) return json['name'] as String;\n    return json['items'] is List ? json['items'] as List<dynamic> : null;\n  }\n  int? decode(Map<String, Object?> json) {\n    try { return _valueFromJson(json); } on Object { return null; }\n  }\n}",
    )]);

    assert!(findings_for(&fixture, "dart-json-cast-without-validation").is_empty());
}
#[test]
fn recognizes_fallback_protected_decoder_tearoffs() {
    let fixture = Fixture::new([(
        "lib/cache.dart",
        "class Cache {\n  List<String> _itemsFromJson(Map<String, Object?> json) =>\n      ((json['items'] as List<Object?>?) ?? const <Object?>[])\n          .whereType<String>()\n          .toList(growable: false);\n  List<String>? safe(List<Map<String, Object?>> values) {\n    try { return values.expand(_itemsFromJson).toList(); } on Object { return null; }\n  }\n}",
    )]);

    assert!(findings_for(&fixture, "dart-json-cast-without-validation").is_empty());
}

#[test]
fn reports_decoders_used_outside_a_fallback() {
    let fixture = Fixture::new([(
        "lib/cache.dart",
        "class Cache {\n  int _valueFromJson(Map<String, Object?> json) => json['value'] as int;\n  int? safe(Map<String, Object?> json) {\n    try { return _valueFromJson(json); } on Object { return null; }\n  }\n  int unsafe(Map<String, Object?> json) => _valueFromJson(json);\n}",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-json-cast-without-validation")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

#[test]
fn scopes_serialization_to_exact_methods_and_validated_readers() {
    let fixture = Fixture::new([
        (
            "lib/product.dart",
            "class Product {\n  Product(this.id);\n  final String id;\n  factory Product.fromJson(Map<String, Object?> json) => Product(json['id'] as String);\n  static String _toJsonString(Object? value) => '$value';\n}",
        ),
        (
            "lib/model.dart",
            "class Model {\n  Model(this.id, this.count);\n  final String id;\n  final int count;\n  factory Model.fromJson(Map<String, Object?> json) {\n    final reader = Reader(json);\n    int requiredInt(String key) => json[key] as int;\n    return Model(reader.string('id'), requiredInt('count'));\n  }\n  Map<String, Object?> toJson() => {'id': id, 'count': count};\n}",
        ),
    ]);

    assert!(findings_for(&fixture, "dart-json-serialization-asymmetry").is_empty());
}

#[test]
fn reports_json_casts_through_dynamic_keys() {
    let fixture = Fixture::new([(
        "lib/reader.dart",
        "int requiredInt(Map<String, Object?> json, String key) => json[key] as int;",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-json-cast-without-validation")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![1]
    );
}

#[test]
fn reports_public_dynamic_copy_and_persistence_contracts() {
    let fixture = Fixture::new([(
        "lib/contracts.dart",
        "enum Mode { ready }\nclass Contract {\n  Contract(this.id, this.name);\n  final int id;\n  final String name;\n  late final String token;\n  Mode mode = Mode.ready;\n  Contract copyWith({int? id}) => Contract(id ?? this.id, name);\n  factory Contract.fromJson(Map<String, Object?> json) => Contract(json['id'] as int, json['name'] as String);\n  Map<String, dynamic> expose() => {'id': id};\n  Map<String, Object?> toJson() => {'id': id, 'name': name, 'token': token, 'mode': mode.name};\n  String imageUrl() => 'https://example.test/image.png';\n}",
    )]);

    assert_eq!(
        code_lines(&fixture),
        vec![
            ("dart-copy-with-missing-field".to_owned(), 8),
            ("dart-enum-name-persistence".to_owned(), 11),
            ("dart-json-cast-without-validation".to_owned(), 9),
            ("dart-json-cast-without-validation".to_owned(), 9),
            ("dart-json-serialization-asymmetry".to_owned(), 2),
            ("dart-late-final-persistence".to_owned(), 2),
            ("dart-map-string-dynamic-boundary".to_owned(), 10),
        ]
    );
}

#[test]
fn accepts_preserved_copy_fields_and_explicit_restoration() {
    let fixture = Fixture::new([(
        "lib/contracts.dart",
        "class Contract {\n  Contract(this.id, this.name);\n  final int id;\n  final String name;\n  late final String token;\n  String mode = 'ready';\n  Contract copyWith({int? id, String? name, String? token, String? mode}) {\n    final result = Contract(id ?? this.id, name ?? this.name);\n    result.token = token ?? this.token;\n    result.mode = mode ?? this.mode;\n    return result;\n  }\n  factory Contract.fromJson(Map<String, Object?> json) {\n    final result = Contract(json['id'] as int, json['name'] as String);\n    result.token = json['token'] as String;\n    return result;\n  }\n  Map<String, Object?> toJson() => {'id': id, 'name': name, 'token': token};\n}",
    )]);

    let codes = code_lines(&fixture);
    assert!(!codes.iter().any(|(code, _)| matches!(
        code.as_str(),
        "dart-copy-with-missing-field"
            | "dart-json-serialization-asymmetry"
            | "dart-late-final-persistence"
    )));
}

#[test]
fn distinguishes_fresh_and_unrelated_cascades() {
    let safe = Fixture::new([(
        "lib/render_context.dart",
        "class RenderContext {\n  int listDepth = 0;\n  bool ordered = false;\n  int recursion = 0;\n  RenderContext copyWith({int? listDepth, bool? ordered}) => RenderContext()\n    ..listDepth = listDepth ?? this.listDepth\n    ..ordered = ordered ?? this.ordered\n    ..recursion = recursion;\n}",
    )]);
    assert!(findings_for(&safe, "dart-copy-with-missing-field").is_empty());

    let unsafe_fixture = Fixture::new([(
        "lib/model.dart",
        "class Holder { int recursion = 0; }\nclass Model {\n  int count = 0;\n  int recursion = 0;\n  final Holder other = Holder();\n  Model copyWith({int? count}) {\n    other..recursion = recursion;\n    return Model()..count = count ?? this.count;\n  }\n}",
    )]);
    let finding = findings_for(&unsafe_fixture, "dart-copy-with-missing-field")
        .into_iter()
        .next()
        .unwrap();
    assert!(finding.message.contains("other, recursion"));
}

#[test]
fn incomplete_models_do_not_abort_or_hide_valid_cast_findings() {
    let fixture = Fixture::new([(
        "lib/incomplete.dart",
        "class Valid {\n  Object read(Map<String, Object?> data) => data['id'] as int;\n}\nclass Incomplete {\n  Object? read(Map<String, Object?> data) {\n    if (data['name'] is String) return data['name'] as String;\n",
    )]);

    assert_eq!(
        findings_for(&fixture, "dart-json-cast-without-validation")
            .into_iter()
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![2]
    );
}

fn findings_for(fixture: &Fixture, code: &str) -> Vec<Finding> {
    analyze(&fixture.context())
        .into_iter()
        .filter(|finding| finding.code == code)
        .collect()
}

fn code_lines(fixture: &Fixture) -> Vec<(String, usize)> {
    let mut findings = analyze(&fixture.context())
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    findings.sort();
    findings
}
