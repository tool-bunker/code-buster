use std::collections::BTreeMap;

use super::analyze;
use crate::source_analysis_context::SourceAnalysisContext;

#[test]
fn reviews_mutable_referents_instead_of_any_const_or_rvalue_in_the_signature() {
    let source = [
        "void mixed(const Input& input, Output& output);",
        "void nested(std::vector<std::pair<int, int>>& output);",
        "void pointee(const int*& output);",
        "void readonly(int const& value, int* const& pointer);",
        "void move(int&& input, int& output);",
        "void nested_const(std::vector<const Item*>& output);",
        "void internal_ref(std::tuple<int&>& output);",
        "void multiline(",
        "  const Input& input,",
        "  Output& output,",
        "  int&& moved);",
        "void (*callback)(Item& output);",
        "int bits = (left & right);",
        "void read(const int& value);",
        "void append(std::vector<std::uint8_t>& output) { output.push_back(1); }",
    ]
    .join("\n");
    let sources = BTreeMap::from([("main.cpp".to_owned(), source)]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let reviews = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-non-const-ref-param")
        .collect::<Vec<_>>();

    assert_eq!(reviews.len(), 1);
    assert_eq!(reviews[0].path, "main.cpp");
    assert_eq!(reviews[0].line, 1);
    assert_eq!(reviews[0].confidence, "medium");
    assert_eq!(
        reviews[0].related_files,
        [
            "main.cpp:2",
            "main.cpp:3",
            "main.cpp:5",
            "main.cpp:6",
            "main.cpp:7",
            "main.cpp:10",
            "main.cpp:15",
        ]
    );
}

#[test]
fn reports_every_cpp_rule_with_stable_contracts() {
    let sources = BTreeMap::from([(
        "main.cpp".to_owned(),
        "using namespace std;\n\
#define BUFFER_SIZE 4096\n\
class Interface {\n\
 public:\n\
  virtual void draw();\n\
};\n\
void mutate(int& value) {\n\
  int converted = (int)value;\n\
  void* memory = malloc(16);\n\
  strcpy((char*)memory, input);\n\
  memset(&value, 0, sizeof(value));\n\
  auto random = rand();\n\
  auto immutable = const_cast<int*>(source);\n\
  auto raw = reinterpret_cast<char*>(memory);\n\
  Widget* widget = new Widget();\n\
  delete widget;\n\
  if (memory == NULL) goto cleanup;\n\
cleanup: free(memory);\n\
}"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let mut findings = analyze(&context);
    findings.sort_by(|left, right| {
        left.code
            .cmp(&right.code)
            .then_with(|| left.line.cmp(&right.line))
    });
    assert!(findings.iter().all(|finding| {
        finding.path == "main.cpp" && finding.end_line == 0 && finding.confidence == "medium"
    }));
    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.code.as_str(),
                finding.line,
                finding.severity.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("cpp-cast", 8, "info"),
            ("cpp-cast", 10, "info"),
            ("cpp-const-cast", 13, "warn"),
            ("cpp-goto", 17, "warn"),
            ("cpp-macro-constant", 2, "info"),
            ("cpp-malloc-free", 9, "warn"),
            ("cpp-malloc-free", 18, "warn"),
            ("cpp-manual-delete", 16, "warn"),
            ("cpp-memset-zero", 11, "info"),
            ("cpp-non-const-ref-param", 7, "info"),
            ("cpp-null", 17, "info"),
            ("cpp-rand", 12, "info"),
            ("cpp-raw-owning-new", 15, "warn"),
            ("cpp-reinterpret-cast", 14, "warn"),
            ("cpp-unsafe-c-string", 10, "warn"),
            ("cpp-using-namespace-std", 1, "info"),
            ("cpp-virtual-no-destructor", 3, "warn"),
        ]
    );
}

#[test]
fn reports_only_matching_whole_object_zeroing_with_original_lines() {
    let source = r###"void initialize() {
  State first;
  memset(&first, 0, sizeof(first));
  State second;
  std::memset(
      &second, /* complete object */
      0,
      sizeof(
          second));
  State third;
  ::memset(&third, 0, sizeof(third));
}"###;
    let sources = BTreeMap::from([("initialize.cpp".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-memset-zero")
        .collect::<Vec<_>>();

    assert_eq!(
        findings
            .iter()
            .map(|finding| (
                finding.path.as_str(),
                finding.line,
                finding.confidence.as_str(),
            ))
            .collect::<Vec<_>>(),
        vec![
            ("initialize.cpp", 3, "medium"),
            ("initialize.cpp", 5, "medium"),
            ("initialize.cpp", 11, "medium"),
        ]
    );
    assert!(
        findings
            .iter()
            .all(|finding| finding.related_files.is_empty())
    );
}

#[test]
fn ignores_runtime_ranges_mismatches_and_non_code_zeroing() {
    let source = r###"auto* packet = Allocate(words);
std::memset(packet, 0, words * sizeof(uint32_t));
packet[0] = header;
memset(buffer, 0, sizeof(buffer));
memset(buffer + offset, 0, count);
memset(&buffer[0], 0, sizeof(buffer));
memset(&state + offset, 0, sizeof(state));
memset(&state, 0, sizeof(other));
memset(&state, 0, sizeof(State));
memset(&state, 0, sizeof(state) - 1);
memset(&state, 0, byte_count);
memset(&state, 1, sizeof(state));
memset(&state, 0, sizeof(&state));
custom::memset(&state, 0, sizeof(state));
writer.memset(&state, 0, sizeof(state));
writer->memset(&state, 0, sizeof(state));
// memset(&state, 0, sizeof(state));
// continued comment \
  memset(&state, 0, sizeof(state));
/* std::memset(
  &state, 0, sizeof(state)); */
const char* quoted = "memset(&state, 0, sizeof(state));";
const char* continued = "example \
  memset(&state, 0, sizeof(state));";
const char* raw = R"example("quoted"
  memset(&state, 0, sizeof(state));
)example";
"###;
    let sources = BTreeMap::from([("buffers.cpp".to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(
        analyze(&context)
            .iter()
            .all(|finding| finding.code != "cpp-memset-zero")
    );
}

#[test]
fn excludes_c_only_sources_and_ambiguous_headers() {
    let sources = BTreeMap::from([
        ("legacy.c".to_owned(), "void* value = malloc(4);".to_owned()),
        ("legacy.h".to_owned(), "#define BUFFER_SIZE 4096".to_owned()),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert!(analyze(&context).is_empty());
}

#[test]
fn applies_source_pattern_exclusions_after_lexical_masking() {
    let sources = BTreeMap::from([(
        "main.mm".to_owned(),
        "- (void)setValue:(int)value;\n\
int primitive = (int)value;\n\
void read(const int& value);\n\
void move(int&& value);\n\
auto seeded = rand(seed);\n\
object.strcpy(dst, src);\n\
pointer->sprintf(dst, \"%s\", src);\n\
std::sprintf(dst, \"%s\", src);\n\
gets(buffer);\n\
reader.gets(buffer);\n\
gets(buffer, size);\n\
const char* text = \"goto NULL malloc(\";\n\
// delete value\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("cpp-cast".to_owned(), 2),
            ("cpp-unsafe-c-string".to_owned(), 8),
            ("cpp-unsafe-c-string".to_owned(), 9),
        ]
    );
}

#[test]
fn reports_only_literal_object_like_macros_not_used_as_conditionals() {
    let sources = BTreeMap::from([(
        "constants.hpp".to_owned(),
        "#define FUNCTION(value) 1\n\
#define PARENTHESIZED (1)\n\
#define EMPTY // no value\n\
#define FEATURE 1\n\
#define VALUE 42\n\
#define NAME \"code-buster\"\n\
#define EXPRESSION value\n\
#define TRUTH true\n\
#ifdef FEATURE\n\
#endif\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-macro-constant")
        .collect::<Vec<_>>();

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].line, 5);
    assert_eq!(findings[0].message, "3 macro constants used in this file");
    assert_eq!(
        findings[0].related_files,
        ["constants.hpp:6", "constants.hpp:8"]
    );
}

#[test]
fn recognizes_qt_parenting_transfers_custom_types_and_emscripten_regions() {
    let sources = BTreeMap::from([
        (
            "adapter.hpp".to_owned(),
            "class Adapter : public QObject {\n\
  Q_OBJECT\n\
};\n\
class DerivedAdapter : public Adapter {};\n\
class Unknown {};\n"
                .to_owned(),
        ),
        (
            "window.cpp".to_owned(),
            "Adapter* adapter = new Adapter(parent);\n\
DerivedAdapter* derived = new DerivedAdapter(this);\n\
Unknown* unknown = new Unknown(parent);\n\
QLabel* label = new QLabel();\n\
setWidget(label);\n\
Widget* widget = new Widget();\n\
EM_JS(void, makeWidget, (), { Widget* hidden = new Widget(); });\n\
EM_ASM({\n\
  Widget* embedded = new Widget();\n\
});\n\
Widget* visible = new Widget();\n\
new (storage) Widget();\n"
                .to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-raw-owning-new")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("window.cpp".to_owned(), 3),
            ("window.cpp".to_owned(), 6),
            ("window.cpp".to_owned(), 11),
        ]
    );
}

#[test]
fn inherits_virtual_destructor_safety_and_scans_complete_class_bodies() {
    let mut long_body = String::from("class Large {\npublic:\n  virtual void run();\n");
    for index in 0..90 {
        long_body.push_str(&format!("  int field{index};\n"));
    }
    long_body.push_str("  virtual ~Large();\n};\n");
    let sources = BTreeMap::from([
        (
            "interfaces.hpp".to_owned(),
            "class Safe {\n\
 public:\n\
  virtual void run();\n\
  virtual ~Safe();\n\
};\n\
class Child : public Safe {\n\
 public:\n\
  virtual void child();\n\
};\n\
class External : public std::streambuf {\n\
 public:\n\
  virtual void read();\n\
};\n\
class Bad {\n\
 public:\n\
  virtual void fail();\n\
};\n"
                .to_owned(),
        ),
        ("large.hpp".to_owned(), long_body),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-virtual-no-destructor")
        .map(|finding| (finding.path, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(findings, vec![("interfaces.hpp".to_owned(), 14)]);
}

#[test]
fn excludes_ambiguous_headers_when_c_and_cpp_sources_are_mixed() {
    let sources = BTreeMap::from([
        ("legacy.c".to_owned(), "void* value = malloc(4);".to_owned()),
        ("shared.h".to_owned(), "void* value = malloc(4);".to_owned()),
        (
            "modern.cpp".to_owned(),
            "void* value = malloc(4);".to_owned(),
        ),
    ]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "cpp-malloc-free")
        .map(|finding| finding.path)
        .collect::<Vec<_>>();

    assert_eq!(findings, vec!["modern.cpp"]);
}

#[test]
fn skips_incomplete_pattern_captures_without_changing_valid_findings() {
    let sources = BTreeMap::from([(
        "malformed.cpp".to_owned(),
        "int missing_cast = (int\n\
strcpy\n\
gets(buffer\n\
int value = (int)input;\n\
strcpy(output, input);\n\
gets(buffer);\n"
            .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    let findings = analyze(&context)
        .into_iter()
        .map(|finding| (finding.code, finding.line, finding.message))
        .collect::<Vec<_>>();

    assert_eq!(
        findings,
        vec![
            ("cpp-cast".to_owned(), 4, "C-style cast used".to_owned(),),
            (
                "cpp-unsafe-c-string".to_owned(),
                5,
                "unsafe C string/buffer API used".to_owned(),
            ),
            (
                "cpp-unsafe-c-string".to_owned(),
                6,
                "unsafe C string/buffer API used".to_owned(),
            ),
        ]
    );
}
#[test]
fn reports_std_endl_only_inside_loops() {
    let sources = BTreeMap::from([(
        "stream.cpp".to_owned(),
        r#"void print(const std::vector<int>& values) {
    std::cout << "start" << std::endl;
    for (int value : values) {
        std::cout << value << std::endl;
    }
    while (ready()) {
        std::cout << next() << '\n';
    }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);

    assert_eq!(
        analyze(&context)
            .into_iter()
            .filter(|finding| finding.code == "cpp-endl-in-loop")
            .map(|finding| finding.line)
            .collect::<Vec<_>>(),
        vec![4]
    );
}

#[test]
fn reports_c_and_cpp_format_strings_command_execution_and_secrets_while_preserving_c_dialect_boundaries()
 {
    let sources = BTreeMap::from([(
        "legacy.c".to_owned(),
        "void run(char* dst, const char* input) {\n\
                   strcpy(dst, input);\n\
                   printf(input);\n\
                   printf(\"%s\", input);\n\
                   system(input);\n\
                   system(\"ls -la\");\n\
                   const char* api_secret = \"sk_live_9876543210abcdef\";\n\
                 }\n"
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let findings = analyze(&context)
        .into_iter()
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();
    assert_eq!(
        findings,
        vec![
            ("cpp-unsafe-c-string".to_owned(), 2),
            ("c-format-string-nonliteral".to_owned(), 3),
            ("cpp-command-execution".to_owned(), 5),
            ("cpp-hardcoded-secret".to_owned(), 7),
        ]
    );
}

#[test]
fn credential_checks_preserve_cpp_identifier_exclusions() {
    let sources = BTreeMap::from([(
        "config.cpp".to_owned(),
        r#"const char* apiSecretLabel = "synthetic-value-123";
const char* apiSecretUrl = "synthetic-value-123";
const char* templateSecretKey = "template-secret-key";
const char* apiSecret = "Example-value-123";"#
            .to_owned(),
    )]);
    let lines = analyze(&SourceAnalysisContext::unchanged(&sources))
        .into_iter()
        .filter(|f| f.code == "cpp-hardcoded-secret")
        .map(|f| f.line)
        .collect::<Vec<_>>();
    assert_eq!(lines, [2, 3]);
}
