use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;
use std::sync::OnceLock;

use crate::generated_code_risks::LineFacts;
use crate::generic_rules::{mask_generic_rule_strings, mask_rust_test_regions};

#[derive(Default)]
struct FileLexicalFacts {
    rust_line_starts: OnceLock<Vec<usize>>,
    rust: OnceLock<(String, BTreeSet<usize>)>,
    masked: OnceLock<Vec<String>>,
    comments: OnceLock<Vec<LineFacts>>,
}

pub struct SourceAnalysisContext<'a> {
    pub(crate) file_cache: Option<crate::analysis_cache::FileCache>,
    raw_sources: &'a BTreeMap<String, String>,
    pub(crate) raw_base_sources: &'a BTreeMap<String, String>,
    sources: Cow<'a, BTreeMap<String, String>>,
    lexical_facts: BTreeMap<String, FileLexicalFacts>,
    base_sources: BTreeMap<String, String>,
    changed_paths: &'a BTreeSet<String>,
    auxiliary_files: &'a BTreeMap<String, String>,
    changed_base: bool,
}

impl<'a> SourceAnalysisContext<'a> {
    #[cfg(test)]
    pub fn new(
        sources: &'a BTreeMap<String, String>,
        base_sources: &'a BTreeMap<String, String>,
        changed_paths: &'a BTreeSet<String>,
        changed_base: bool,
    ) -> Self {
        static EMPTY_AUXILIARY: LazyLock<BTreeMap<String, String>> = LazyLock::new(BTreeMap::new);
        Self::with_auxiliary(
            sources,
            base_sources,
            changed_paths,
            changed_base,
            &EMPTY_AUXILIARY,
        )
    }

    #[cfg(test)]
    pub fn unchanged(sources: &'a BTreeMap<String, String>) -> Self {
        static EMPTY_SOURCES: LazyLock<BTreeMap<String, String>> = LazyLock::new(BTreeMap::new);
        static EMPTY_PATHS: LazyLock<BTreeSet<String>> = LazyLock::new(BTreeSet::new);
        Self::new(sources, &EMPTY_SOURCES, &EMPTY_PATHS, false)
    }

    /// Standalone commands run on the original source, including test regions.
    pub(crate) fn unmasked(sources: &'a BTreeMap<String, String>) -> Self {
        static EMPTY_SOURCES: LazyLock<BTreeMap<String, String>> = LazyLock::new(BTreeMap::new);
        static EMPTY_PATHS: LazyLock<BTreeSet<String>> = LazyLock::new(BTreeSet::new);
        Self {
            file_cache: None,
            raw_sources: sources,
            raw_base_sources: &EMPTY_SOURCES,
            sources: Cow::Borrowed(sources),
            lexical_facts: sources
                .keys()
                .map(|path| (path.clone(), FileLexicalFacts::default()))
                .collect(),
            base_sources: BTreeMap::new(),
            changed_paths: &EMPTY_PATHS,
            auxiliary_files: &EMPTY_SOURCES,
            changed_base: false,
        }
    }

    #[cfg(test)]
    pub fn with_auxiliary(
        sources: &'a BTreeMap<String, String>,
        base_sources: &'a BTreeMap<String, String>,
        changed_paths: &'a BTreeSet<String>,
        changed_base: bool,
        auxiliary_files: &'a BTreeMap<String, String>,
    ) -> Self {
        Self::with_graph_sources(
            sources,
            base_sources,
            changed_paths,
            changed_base,
            auxiliary_files,
            BTreeMap::new(),
        )
    }

    pub fn with_graph_sources(
        sources: &'a BTreeMap<String, String>,
        base_sources: &'a BTreeMap<String, String>,
        changed_paths: &'a BTreeSet<String>,
        changed_base: bool,
        auxiliary_files: &'a BTreeMap<String, String>,
        mut rust_sources: crate::dependency_graph::RustGraphSources,
    ) -> Self {
        let raw_sources = sources;
        let mut sources = BTreeMap::new();
        let mut lexical_facts = BTreeMap::new();
        for (path, source) in raw_sources {
            let mut facts = FileLexicalFacts::default();
            let filtered = if path.ends_with(".rs") {
                let (mask, tests) = match rust_sources.remove(path) {
                    Some(rust) => (rust.code, rust.test_lines),
                    None => crate::rust_rules::function_lexical_facts(source),
                };
                if tests.is_empty() {
                    facts.rust = OnceLock::from((mask, tests));
                    source.clone()
                } else {
                    // Removing whole test lines can change lexical state. Re-scan on demand.
                    crate::rust_rules::blank_test_lines(source, &tests)
                }
            } else {
                mask_test_regions(path, source).into_owned()
            };
            sources.insert(path.clone(), filtered);
            lexical_facts.insert(path.clone(), facts);
        }
        let raw_base_sources = base_sources;
        let base_sources = base_sources
            .iter()
            .map(|(path, source)| (path.clone(), mask_test_regions(path, source).into_owned()))
            .collect::<BTreeMap<_, _>>();
        Self {
            file_cache: None,
            raw_sources,
            raw_base_sources,
            sources: Cow::Owned(sources),
            lexical_facts,
            base_sources,
            changed_paths,
            auxiliary_files,
            changed_base,
        }
    }

    pub fn sources(&self) -> &BTreeMap<String, String> {
        &self.sources
    }

    pub fn raw_sources(&self) -> &BTreeMap<String, String> {
        self.raw_sources
    }

    // Use the same test-filtered source as the rule packs, never the raw input.
    pub(crate) fn rust_facts(&self, path: &str) -> &(String, BTreeSet<usize>) {
        self.lexical_facts[path]
            .rust
            .get_or_init(|| crate::rust_rules::function_lexical_facts(&self.sources[path]))
    }

    pub(crate) fn rust_line_starts(&self, path: &str) -> &[usize] {
        self.lexical_facts[path].rust_line_starts.get_or_init(|| {
            std::iter::once(0)
                .chain(self.sources[path].match_indices('\n').map(|(i, _)| i + 1))
                .collect()
        })
    }

    // Rust extraction starts at a physical line boundary. Only borrow the
    // file mask when the function is an exact slice of this analysis input.
    pub(crate) fn rust_function_mask(
        &self,
        function: &crate::function_sources::FunctionSource,
    ) -> Cow<'_, str> {
        let path = function.path.as_str();
        if let Some(source) = self.sources.get(path)
            && let Some(line) = function.line.checked_sub(1)
            && let Some(&start) = self.rust_line_starts(path).get(line)
            && let Some(text) = source.get(start..start + function.source.len())
            && text == function.source
        {
            return Cow::Borrowed(&self.rust_facts(path).0[start..start + text.len()]);
        }
        Cow::Owned(crate::rust_rules::source_lexical_mask(&function.source))
    }

    pub fn masked_lines(&self, path: &str) -> &[String] {
        let Some(facts) = self.lexical_facts.get(path) else {
            return &[];
        };
        facts.masked.get_or_init(|| {
            if path.ends_with(".rs") {
                self.rust_facts(path)
                    .0
                    .split('\n')
                    .map(str::to_owned)
                    .collect()
            } else {
                mask_generic_rule_strings(&self.sources[path], path)
            }
        })
    }

    pub(crate) fn comment_cache(&self, path: &str) -> &OnceLock<Vec<LineFacts>> {
        &self.lexical_facts[path].comments
    }

    pub fn base_sources(&self) -> &BTreeMap<String, String> {
        &self.base_sources
    }

    pub fn changed_paths(&self) -> &BTreeSet<String> {
        self.changed_paths
    }

    pub fn auxiliary_files(&self) -> &BTreeMap<String, String> {
        self.auxiliary_files
    }

    pub fn has_changed_base(&self) -> bool {
        self.changed_base
    }
}

pub(crate) fn mask_test_regions<'a>(path: &str, source: &'a str) -> Cow<'a, str> {
    if path.ends_with(".rs") {
        return Cow::Owned(mask_rust_test_regions(path, source));
    }
    if !path.ends_with(".py") || !source.contains("_TEST") {
        return Cow::Borrowed(source);
    }

    let lexical_lines = mask_generic_rule_strings(source, path);
    let mut masked = Vec::with_capacity(lexical_lines.len());
    let mut delimiter_depth = 0_i32;
    let mut masking = false;

    for (line, lexical) in source.split('\n').zip(lexical_lines) {
        if !masking {
            masking = is_python_embedded_test_assignment(&lexical);
        }
        if !masking {
            masked.push(Cow::Borrowed(line));
            continue;
        }

        let (opens, closes) = python_delimiter_counts(&lexical);
        delimiter_depth += opens - closes;
        masked.push(Cow::Owned(" ".repeat(line.chars().count())));
        if delimiter_depth <= 0 && !lexical.trim_end().ends_with('\\') {
            delimiter_depth = 0;
            masking = false;
        }
    }

    Cow::Owned(masked.join("\n"))
}

fn is_python_embedded_test_assignment(line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.len() == line.len() {
        return false;
    }
    let name_length = trimmed
        .find(|character: char| {
            !(character.is_ascii_uppercase() || character == '_' || character.is_ascii_digit())
        })
        .unwrap_or(trimmed.len());
    let (name, tail) = trimmed.split_at(name_length);
    name.starts_with('_')
        && (name.ends_with("_TEST") || name.ends_with("_TESTS"))
        && tail.trim_start().starts_with('=')
}

fn python_delimiter_counts(line: &str) -> (i32, i32) {
    line.chars()
        .fold((0, 0), |(opens, closes), character| match character {
            '(' | '[' | '{' => (opens + 1, closes),
            ')' | ']' | '}' => (opens, closes + 1),
            _ => (opens, closes),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removes_rust_test_regions_from_rule_sources() {
        let source = "fn production() {}\n\
#[cfg(test)]\n\
mod tests {\n\
    #[test]\n\
    fn fixture() { let sample = \"TODO: fixture\"; }\n\
}\n\
fn after() {}\n";
        let sources = BTreeMap::from([("src/lib.rs".to_owned(), source.to_owned())]);
        let empty_sources = BTreeMap::new();
        let empty_paths = BTreeSet::new();
        let context = SourceAnalysisContext::with_auxiliary(
            &sources,
            &empty_sources,
            &empty_paths,
            false,
            &empty_sources,
        );
        let analyzed = &context.sources()["src/lib.rs"];
        assert_eq!(context.raw_sources()["src/lib.rs"], source);

        assert!(analyzed.contains("fn production() {}"));
        assert!(analyzed.contains("fn after() {}"));
        assert!(!analyzed.contains("TODO: fixture"));
        assert_eq!(analyzed.lines().count(), source.lines().count());
        let masked = context.masked_lines("src/lib.rs").join("\n");
        assert!(masked.contains("fn production() {}"));
        assert!(masked.contains("fn after() {}"));
        assert!(!masked.contains("fn fixture()"));
    }

    #[test]
    fn graph_masks_are_reused_only_for_unchanged_rule_sources() {
        let production = "fn live() { show(\"é\"); }\r\n";
        // Removing the test line also removes the start of the block comment.
        let mixed = "#[test]\r\nfn sample() {} /*\r\nfn live() {}\r\n*/\r\n";
        let sources = BTreeMap::from([
            ("live.rs".to_owned(), production.to_owned()),
            ("mixed.rs".to_owned(), mixed.to_owned()),
        ]);
        let masks = sources
            .iter()
            .map(|(path, source)| {
                (
                    path.clone(),
                    crate::rust_rules::RustProductionSource::new(source),
                )
            })
            .collect::<BTreeMap<_, _>>();
        let original = masks["live.rs"].code.as_ptr();
        let empty = BTreeMap::new();
        let paths = BTreeSet::new();
        let fresh = SourceAnalysisContext::with_graph_sources(
            &sources, &empty, &paths, false, &empty, masks,
        );
        let cached = SourceAnalysisContext::unchanged(&sources);
        assert_eq!(fresh.rust_facts("live.rs").0.as_ptr(), original);
        assert!(fresh.rust_facts("mixed.rs").0.contains("fn live"));
        assert_eq!(fresh.sources(), cached.sources());
        for path in sources.keys() {
            assert_eq!(fresh.rust_facts(path), cached.rust_facts(path));
        }
    }

    #[test]
    fn rust_masks_follow_the_context_and_preserve_byte_offsets() {
        let path = "lib.rs";
        let source = "#[test]\r\nfn sample() { show(\"é\"); }\r\nfn live() { show(\"中\"); }\r\n";
        let sources = BTreeMap::from([(path.to_owned(), source.to_owned())]);
        let filtered = SourceAnalysisContext::unchanged(&sources);
        let raw = SourceAnalysisContext::unmasked(&sources);
        assert!(filtered.rust_facts(path).1.is_empty());
        assert_eq!(raw.rust_facts(path).1, BTreeSet::from([0, 1]));
        for context in [&filtered, &raw] {
            let masked = context.masked_lines(path).join("\n");
            assert_eq!(masked, context.rust_facts(path).0);
            assert_eq!(masked.len(), source.len());
            assert_eq!(masked.find("fn live"), source.find("fn live"));
            assert!(!masked.contains('中'));
            assert!(masked.ends_with("\r\n"));
            let functions = crate::function_sources::extract_in_context(context);
            assert_eq!(
                functions,
                crate::function_sources::extract(context.sources())
            );
            assert_eq!(functions.len(), 1);
            assert_eq!(functions[0].line, 3);
            let mut function = functions[0].clone();
            let mask = context.rust_function_mask(&function);
            assert!(matches!(mask, Cow::Borrowed(_)));
            assert_eq!(
                mask,
                crate::rust_rules::source_lexical_mask(&function.source)
            );

            // A transformed function can have the same location and byte length.
            function.source = function.source.replace("show", "hide");
            assert_eq!(
                context.rust_function_mask(&function),
                crate::rust_rules::source_lexical_mask(&function.source)
            );
        }
    }

    #[test]
    fn removes_embedded_python_test_fixtures_from_rule_sources() {
        let source = r#"PRODUCTION_LIMIT = 123456789
class Extractor:
    _TESTS = [{
        'timestamp': 1690403700,
        'description': '''fixture
with delimiters [ignored]''',
    }]
    _TEST = {'timestamp': 1569445289}
    _WEBPAGE_TESTS = [{'timestamp': 1701156004}]
    _TEST_TIMEOUT = 987654321
    def extract(self):
        return 234567891
"#;
        let sources = BTreeMap::from([("extractor.py".to_owned(), source.to_owned())]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let analyzed = &context.sources()["extractor.py"];

        assert_eq!(context.raw_sources()["extractor.py"], source);
        assert!(analyzed.contains("PRODUCTION_LIMIT = 123456789"));
        assert!(analyzed.contains("_TEST_TIMEOUT = 987654321"));
        assert!(analyzed.contains("return 234567891"));
        assert!(!analyzed.contains("1690403700"));
        assert!(!analyzed.contains("1569445289"));
        assert!(!analyzed.contains("1701156004"));
        assert_eq!(analyzed.lines().count(), source.lines().count());
    }

    #[test]
    fn masked_lines_keep_distinct_context_sources_for_the_same_path() {
        let first_sources =
            BTreeMap::from([("src/main.ts".to_owned(), "first_call();\n".to_owned())]);
        let second_sources =
            BTreeMap::from([("src/main.ts".to_owned(), "second_call();\n".to_owned())]);
        let first = SourceAnalysisContext::unchanged(&first_sources);
        let second = SourceAnalysisContext::unchanged(&second_sources);

        assert_eq!(first.masked_lines("src/main.ts"), ["first_call();", ""]);
        assert_eq!(second.masked_lines("src/main.ts"), ["second_call();", ""]);
        assert_eq!(first.masked_lines("src/main.ts"), ["first_call();", ""]);
    }

    #[test]
    fn preserves_cooked_multiline_escape_widths_crlf_and_final_empty_line() {
        let body = "é\\\"still";
        let source = format!("text = \"\"\"{body}\r\n中 end\"\"\"\r\nafter = 12345678\r\n");
        let sources = BTreeMap::from([
            ("source.py".to_owned(), source.clone()),
            ("source.dart".to_owned(), source),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let expected = vec![
            format!("text = {}", " ".repeat(3 + body.len() + 1)),
            format!("{}\r", " ".repeat("中 end\"\"\"".len())),
            "after = 12345678\r".to_owned(),
            String::new(),
        ];
        assert_eq!(context.masked_lines("source.py"), expected);
        assert_eq!(context.masked_lines("source.dart"), expected);
    }

    #[test]
    fn concurrent_mask_requests_keep_file_sources_and_multiline_state_separate() {
        let sources = BTreeMap::from([
            (
                "first.py".to_owned(),
                "first_call()\ntext = '''hidden\nstill hidden'''\nafter_first()\n".to_owned(),
            ),
            (
                "second.py".to_owned(),
                "second_call()\ntext = \"\"\"other hidden\nalso hidden\"\"\"\nafter_second()\n"
                    .to_owned(),
            ),
        ]);
        let context = SourceAnalysisContext::unchanged(&sources);
        let expected = [
            (
                "first.py",
                vec![
                    "first_call()".to_owned(),
                    format!("text = {}", " ".repeat(9)),
                    " ".repeat(15),
                    "after_first()".to_owned(),
                    String::new(),
                ],
            ),
            (
                "second.py",
                vec![
                    "second_call()".to_owned(),
                    format!("text = {}", " ".repeat(15)),
                    " ".repeat(14),
                    "after_second()".to_owned(),
                    String::new(),
                ],
            ),
        ];
        let barrier = std::sync::Barrier::new(8);

        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    barrier.wait();
                    for (path, lines) in &expected {
                        assert_eq!(context.masked_lines(path), lines);
                    }
                    assert!(context.masked_lines("missing.py").is_empty());
                });
            }
        });
    }
}
