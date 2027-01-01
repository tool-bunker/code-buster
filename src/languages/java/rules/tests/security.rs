use super::*;

#[test]
fn reports_java_command_execution_insecure_tls_and_xxe_without_hardened_false_positives() {
    let sources = BTreeMap::from([(
        "src/main/java/app/SecurityBoundary.java".to_owned(),
        r#"import javax.net.ssl.*;
import javax.xml.parsers.*;

class SecurityBoundary {
  void exec(String userCmd) throws Exception {
    Runtime.getRuntime().exec("git status");
    Runtime.getRuntime().exec(userCmd);
    new ProcessBuilder("sh", "-c", userCmd).start();
  }

  void tls(HttpsURLConnection conn) {
    conn.setHostnameVerifier((host, session) -> true);
    X509TrustManager manager = new X509TrustManager() {
      public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String auth) {}
      public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String auth) {}
      public java.security.cert.X509Certificate[] getAcceptedIssuers() { return null; }
    };
  }

  void unhardenedXml() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }

  void hardenedXml() throws Exception {
    DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
}"#
        .to_owned(),
    )]);
    let context = SourceAnalysisContext::unchanged(&sources);
    let selected = analyze(&context)
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.code.as_str(),
                "java-command-execution" | "java-insecure-tls" | "java-xxe"
            )
        })
        .map(|finding| (finding.code, finding.line))
        .collect::<Vec<_>>();

    assert_eq!(
        selected,
        vec![
            ("java-command-execution".to_owned(), 7),
            ("java-command-execution".to_owned(), 8),
            ("java-insecure-tls".to_owned(), 12),
            ("java-insecure-tls".to_owned(), 14),
            ("java-xxe".to_owned(), 21),
        ]
    );
}

fn java_xxe_lines(source: &str) -> Vec<usize> {
    let path = "src/main/java/app/XmlBoundary.java";
    let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
    let context = SourceAnalysisContext::unchanged(&sources);
    analyze(&context)
        .into_iter()
        .filter(|finding| finding.code == "java-xxe")
        .map(|finding| {
            assert_eq!(finding.path, path);
            assert_eq!(finding.confidence, "medium");
            assert!(finding.related_files.is_empty());
            finding.line
        })
        .collect()
}

#[test]
fn java_xxe_requires_settings_on_the_same_local_before_use_or_rebinding() {
    let source = r#"import javax.xml.parsers.DocumentBuilderFactory;
class XmlBoundary {
  DocumentBuilderFactory fieldFactory = DocumentBuilderFactory.newInstance();
  void neighboringFactory(DocumentBuilderFactory other) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    other.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void afterUse() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.newDocumentBuilder(); factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void afterRebinding(DocumentBuilderFactory replacement) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory = replacement;
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void anotherMethod() {
    var factory = DocumentBuilderFactory.newInstance();
  }
  void configure(DocumentBuilderFactory factory) throws Exception {
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void escapesBeforeConfiguration() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    configure(factory);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
  }
  void conditional(boolean enabled) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    if (enabled) factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
  void conditionalOverride() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    if (factory.isNamespaceAware()) factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }
  DocumentBuilderFactory conditionalReturn(boolean ready) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    if (ready) return factory;
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
    return factory;
  }
  void configurationRead() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.isNamespaceAware();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", false);
    factory.newDocumentBuilder();
  }
  void safeLocals() throws Exception {
    var other = DocumentBuilderFactory.newInstance(); other.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    final var factory =
        javax.xml.parsers.DocumentBuilderFactory
            .newDefaultInstance();
    factory.setFeature(
        "http://apache.org/xml/features/disallow-doctype-decl", /* blocking */ true);
    factory.setNamespaceAware(true);
    boolean namespaced = factory.isNamespaceAware();
    other.newDocumentBuilder();
    var builder = factory.newDocumentBuilder();
  }
}"#;
    assert_eq!(
        java_xxe_lines(source),
        [3, 5, 10, 14, 20, 26, 31, 36, 42, 50]
    );
}

#[test]
fn java_xxe_ignores_comments_strings_and_text_blocks() {
    let source = r#"import javax.xml.parsers.DocumentBuilderFactory;
class XmlBoundary {
  void parse() throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    // factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    /* factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true); */
    String message = "factory.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);";
    String example = """
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        var pretend = DocumentBuilderFactory.newInstance();
        """;
    factory.newDocumentBuilder();
  }
  void safe() throws Exception {
    // var pretend = DocumentBuilderFactory.newInstance();
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature(/* block DOCTYPE */ "http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.newDocumentBuilder();
  }
}"#;
    assert_eq!(java_xxe_lines(source), [4]);
}

#[test]
fn java_xxe_requires_factory_specific_settings_and_safe_values() {
    let source = r#"import javax.xml.XMLConstants;
import javax.xml.parsers.*;
import javax.xml.stream.XMLInputFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.validation.SchemaFactory;
class XmlBoundary {
  void overriddenDom(boolean enabled) throws Exception {
    var factory = DocumentBuilderFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", enabled);
    factory.newDocumentBuilder();
  }
  void sax() throws Exception {
    var factory = SAXParserFactory.newInstance();
    factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", Boolean.TRUE);
    factory.newSAXParser();
  }
  XMLInputFactory partialStax() {
    var factory = XMLInputFactory.newFactory();
    factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    return factory;
  }
  XMLInputFactory stax() {
    var factory = XMLInputFactory.newDefaultFactory();
    factory.setProperty(XMLInputFactory.SUPPORT_DTD, false);
    factory.setProperty("javax.xml.stream.isSupportingExternalEntities", Boolean.FALSE);
    return factory;
  }
  void wrongTransformerValue() throws Exception {
    var factory = TransformerFactory.newInstance();
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "file");
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
    factory.newTransformer();
  }
  void transformer() throws Exception {
    var factory = TransformerFactory.newInstance();
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
    factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
    factory.newTransformer();
  }
  void unrelatedSchemaSetting() throws Exception {
    var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
    factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
    factory.newSchema();
  }
  void schema() throws Exception {
    var factory = SchemaFactory.newInstance(XMLConstants.W3C_XML_SCHEMA_NS_URI);
    factory.setProperty(javax.xml.XMLConstants.ACCESS_EXTERNAL_DTD, "");
    factory.setProperty(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
    factory.newSchema();
  }
}"#;
    assert_eq!(java_xxe_lines(source), [8, 19, 30, 42]);
}

#[test]
fn java_xxe_tracks_final_fields_only_through_unambiguous_construction() {
    let source = r#"final class Reader<T> {
  final XMLInputFactory parser = XMLInputFactory.newInstance();
  final T value;
  Reader(T value) {
    this.value = value;
    parser.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
    parser.setProperty(XMLInputFactory.SUPPORT_DTD, false);
  }
  void parse() {
    parser.createXMLStreamReader(input);
  }
}"#;
    assert!(java_xxe_lines(source).is_empty());
    assert!(java_xxe_lines(&source.replace("final XMLInput", "private final XMLInput")).is_empty());
    for changed in [
        source.replace("final XMLInput", "XMLInput"),
        source.replace("SUPPORT_DTD, false", "SUPPORT_DTD, true"),
        source.replace(
            "this.value = value;",
            "parser.createXMLStreamReader(input);",
        ),
        source.replace("this.value = value;", "if (skip) return;"),
        source.replace("Reader(T value)", "Reader(T value, XMLInputFactory parser)"),
        source.replace("void parse()", "Reader() {} void parse()"),
        source.replace(
            "void parse()",
            "void reset() { this.parser.setProperty(key, true); } void parse()",
        ),
        source.replace("Reader(T value)", "void configure(T value)"),
    ] {
        assert_eq!(java_xxe_lines(&changed), [2], "{changed}");
    }
}
