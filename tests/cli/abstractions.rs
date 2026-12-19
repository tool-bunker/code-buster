use super::*;

fn advisories(root: &TempDirectory, code: &str) -> Vec<Value> {
    let report = review(root, &["--only", code, "--no-cache", "--fail-on-issues"]);
    assert_eq!(report["actionableFindingCount"], 0);
    report["findings"].as_array().unwrap().clone()
}

#[test]
fn two_operations_match_by_name_and_arity_across_files() {
    let root = TempDirectory::new("two-operations");
    let rule = "oop-single-use-abstraction";
    root.write(
        "src/Contract.cs",
        b"interface INormalize {\n string Clean(string text);\n string Format(string text);\n}\n",
    );
    let source = r#"class Normalize : INormalize {
  public string Format(string text) => text.ToLower();
  public string Clean(string text) => text.Trim();
}
class Usage {
  public Normalize Get() => new Normalize();
}
"#;
    root.write("src/Demo.cs", source.as_bytes());
    let findings = advisories(&root, rule);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0]["path"], "src/Contract.cs");
    assert!(
        findings[0]["message"]
            .as_str()
            .unwrap()
            .contains("two small operations")
    );
    for variant in [
        source.replace("Clean(string text)", "Clean(string text, int limit)"),
        source.replace("text.Trim()", "text == null ? text : text.Trim()"),
        source.replace("public Normalize", "public INormalize"),
        source.replace(
            "public string Format",
            "private int count;\n  public string Format",
        ),
        format!("{source}class Other {{\n public Normalize Get() => new Normalize();\n}}"),
    ] {
        root.write("src/Demo.cs", variant.as_bytes());
        assert!(advisories(&root, rule).is_empty(), "{variant}");
    }
}

#[test]
fn short_forwarders_must_delegate_every_operation() {
    let root = TempDirectory::new("short-forwarders");
    let rule = "oop-middle-man-delegation";
    let source = r#"class Proxy {
  private readonly Client _client;
  public Proxy(Client client) { _client = client; }
  public Result Load(Id id) => _client.Load(id);
  public Result Save(Id id) => _client.Save(id);
  public Result Delete(Id id) => _client.Delete(id);
}
"#;
    root.write("src/Proxy.cs", source.as_bytes());
    assert_eq!(advisories(&root, rule).len(), 1);
    let four = source.replace(
        "public Proxy(",
        "public Result List(Id id) => _client.List(id);\n  public Proxy(",
    );
    root.write("src/Proxy.cs", four.as_bytes());
    assert_eq!(advisories(&root, rule).len(), 1);
    for variant in [
        source.replace("_client.Load(id)", "_client.Load(id.Normalize())"),
        source.replace("public Result Save", "private Result Save"),
        source.replace("class Proxy {", "class Proxy : IProxy {"),
        source.replace("public Proxy(", "private int count;\n  public Proxy("),
        source.replace(
            "public Proxy(",
            "public bool Ready() => true;\n  public Proxy(",
        ),
    ] {
        root.write("src/Proxy.cs", variant.as_bytes());
        assert!(advisories(&root, rule).is_empty(), "{variant}");
    }
}

#[test]
fn dart_recognizes_small_contracts_and_forwarders() {
    let root = TempDirectory::new("dart-small-abstractions");
    root.write(
        "lib/demo.dart",
        br#"abstract class Formatter {
  String clean(String value);
  String format(String value);
}
class Simple implements Formatter {
  String clean(String value) => value.trim();
  String format(String value) => value.toLowerCase();
}
final formatter = Simple();
class OrderAccess {
  OrderAccess(this._repository);
  final OrderRepository _repository;
  Order load(String id) => _repository.load(id);
  Order save(String id) => _repository.save(id);
  Order remove(String id) => _repository.remove(id);
}
"#,
    );
    for rule in ["oop-single-use-abstraction", "oop-middle-man-delegation"] {
        assert_eq!(advisories(&root, rule).len(), 1, "{rule}");
    }
}

#[test]
fn record_factories_require_private_direct_construction_and_one_use() {
    let root = TempDirectory::new("record-factories");
    let rule = "single-product-factory";
    let rust = "struct Packet { value: u32 }\nfn make_packet(value: u32) -> Packet { Packet { value } }\nfn send() { consume(make_packet(1)); }\n";
    let go = "package demo\ntype Entry struct { value int }\nfunc newEntry(value int) *Entry { return &Entry{value: value} }\nfunc Run() { consume(newEntry(1)) }\n";
    root.write("src/lib.rs", rust.as_bytes());
    root.write("demo.go", go.as_bytes());
    let findings = advisories(&root, rule);
    assert_eq!(findings.len(), 2, "{findings:?}");
    for (rs, gs) in [
        (
            rust.replace("fn make", "pub fn make"),
            go.replace("newEntry", "NewEntry"),
        ),
        (
            rust.replace("{ value }", "{ value: value + 1 }"),
            go.replace("value: value", "other: value"),
        ),
        (
            format!("{rust}const F: fn(u32) -> Packet = make_packet;"),
            format!("{go}var callback = newEntry"),
        ),
        (
            rust.replace("consume(", "make_packet(2); consume("),
            go.replace("consume(", "newEntry(2); consume("),
        ),
    ] {
        root.write("src/lib.rs", rs.as_bytes());
        root.write("demo.go", gs.as_bytes());
        assert!(advisories(&root, rule).is_empty(), "{rs} {gs}");
    }
}

#[test]
fn go_factory_registered_by_a_sibling_file_is_reused() {
    let root = TempDirectory::new("go-factory-callback");
    let rule = "single-product-factory";
    root.write(
        "pkg/demo.go",
        br#"package demo
type Entry struct { value int }
func createEntry(value int) *Entry { return &Entry{value: value} }
func Run() { consume(createEntry(1)) }
"#,
    );
    root.write(
        "pkg/wiring.go",
        b"package demo\n// createEntry is used locally\n",
    );
    assert_eq!(advisories(&root, rule).len(), 1);
    root.write(
        "pkg/wiring.go",
        b"package demo\nvar factory = createEntry\n",
    );
    assert!(advisories(&root, rule).is_empty());
}
