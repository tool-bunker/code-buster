use std::borrow::Cow;
use std::collections::BTreeMap;
use std::path::Path;

use serde::Serialize;
use tokei::{CodeStats, Config, LanguageType};

use crate::analysis_cache::metric_digest;
use crate::model::analysis::{PreparedPreview, SourceFile};
use crate::source_analysis_context::mask_test_regions;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct SourceMetrics<'a> {
    schema_version: u32,
    code_lines: usize,
    file_code_lines: BTreeMap<&'a str, usize>,
}

pub(super) fn measure(prepared: &PreparedPreview) -> Result<SourceMetrics<'_>, String> {
    let config = Config::default();
    let mut file_code_lines = BTreeMap::new();
    let cache_path = prepared.metrics_cache_path.as_deref();
    let cached: BTreeMap<String, (usize, String)> = cache_path
        .and_then(|path| std::fs::read(path).ok())
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .unwrap_or_default();
    let mut next = BTreeMap::new();
    let mut changed = false;
    for file in &prepared.files {
        let source = prepared
            .sources
            .get(&file.path)
            .ok_or_else(|| format!("cannot measure selected source file: {}", file.path))?;
        let lines = if let Some((lines, digest)) = cached.get(&file.path)
            && metric_digest(file, source, *lines) == *digest
        {
            next.insert(file.path.as_str(), (*lines, digest.clone()));
            *lines
        } else {
            let lines = measure_file(file, source, &config)?;
            if cache_path.is_some() {
                next.insert(
                    file.path.as_str(),
                    (lines, metric_digest(file, source, lines)),
                );
                changed = true;
            }
            lines
        };
        file_code_lines.insert(file.path.as_str(), lines);
    }
    // Keep a single bounded snapshot. Concurrent writers can evict entries,
    // but readers always validate each selected file against its own source.
    if let Some(path) = cache_path
        && (changed || cached.len() != next.len())
    {
        let _ = store_metrics(path, &next);
    }
    Ok(SourceMetrics {
        schema_version: 1,
        code_lines: file_code_lines.values().sum(),
        file_code_lines,
    })
}

fn store_metrics(path: &Path, entries: &BTreeMap<&str, (usize, String)>) -> std::io::Result<()> {
    let Some(directory) = path.parent() else {
        return Ok(());
    };
    std::fs::create_dir_all(directory)?;
    let mut temporary = tempfile::NamedTempFile::new_in(directory)?;
    std::io::Write::write_all(&mut temporary, &serde_json::to_vec(entries)?)?;
    temporary.persist(path)?;
    Ok(())
}

fn measure_file(file: &SourceFile, source: &str, config: &Config) -> Result<usize, String> {
    let source = mask_test_regions(&file.path, source);
    match crate::languages::canonical_name(&file.language) {
        Some("wren") => return Ok(crate::languages::wren::code_lines(source.as_ref())),
        Some("nim") => return Ok(crate::languages::nim::code_lines(source.as_ref())),
        _ => {}
    }
    let language = counting_language(file)
        .ok_or_else(|| format!("cannot measure source language: {}", file.language))?;
    let source = if language == LanguageType::Rust {
        compact_rust_metric_suffix(source)
    } else {
        source
    };
    let stats = language.parse_from_str(source.as_ref(), config);
    // Rust's embedded blobs are documentation examples, not production code.
    // String literals remain code; in Python that includes runtime docstrings.
    Ok(if language == LanguageType::Rust {
        stats.code
    } else {
        code_lines_with_embedded(&stats)
    })
}

fn code_lines_with_embedded(stats: &CodeStats) -> usize {
    stats.code
        + stats
            .blobs
            .values()
            .map(code_lines_with_embedded)
            .sum::<usize>()
}

fn compact_rust_metric_suffix(mut source: Cow<'_, str>) -> Cow<'_, str> {
    let end = source
        .trim_end_matches([' ', '\t', '\n', '\r', '\u{b}', '\u{c}'])
        .len();
    let suffix = &source[end..];
    let newlines = suffix.bytes().filter(|byte| *byte == b'\n').count();
    let final_line = usize::from(!suffix.is_empty() && !source.ends_with('\n'));
    if suffix.len() <= newlines + final_line {
        return source;
    }

    // Tokei repeatedly scans blank test padding. Keep line topology even inside
    // unfinished literals; trimming the suffix away could change code counts.
    let buffer = source.to_mut();
    buffer.truncate(end);
    buffer.extend(std::iter::repeat_n('\n', newlines));
    if final_line != 0 {
        buffer.push(' ');
    }
    source
}

fn counting_language(file: &SourceFile) -> Option<LanguageType> {
    if let Some(extension) = Path::new(&file.path)
        .extension()
        .and_then(|ext| ext.to_str())
    {
        if let Some(language) = LanguageType::from_file_extension(extension) {
            return Some(language);
        }
        if let Some((language, _)) = LanguageType::list().iter().find(|(_, extensions)| {
            extensions
                .iter()
                .any(|candidate| candidate.eq_ignore_ascii_case(extension))
        }) {
            return Some(*language);
        }
    }
    // Keep discovery's selected language for extensionless shell and extensions
    // Tokei does not know (for example .nims and CB's existing Go .mod selection).
    let canonical = crate::languages::canonical_name(&file.language)?;
    let name = match canonical {
        "cpp" => "C++",
        "csharp" => "C#",
        language => language,
    };
    LanguageType::list()
        .iter()
        .map(|(language, _)| *language)
        .find(|language| language.name().eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::prepare;
    use crate::options::PreviewOptions;
    use serde_json::json;
    use std::fs;

    fn metrics_for(files: &[(&str, &str)]) -> serde_json::Value {
        let root = tempfile::tempdir().unwrap();
        fs::write(
            root.path().join("code-buster.toml"),
            "languages = [\"auto\"]\n",
        )
        .unwrap();
        for (path, source) in files {
            let path = root.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, source).unwrap();
        }
        let options = PreviewOptions {
            root: root.path().to_path_buf(),
            ..PreviewOptions::default()
        };
        let prepared = prepare(&options).unwrap();
        serde_json::to_value(measure(&prepared).unwrap()).unwrap()
    }

    #[test]
    fn measures_selected_sources_including_empty_and_comment_only_files() {
        let metrics = metrics_for(&[
            ("src/main.rs", "// comment\nfn main() {}\n\n"),
            ("src/empty.py", ""),
            (
                "src/comments.js",
                "/* explanatory comment\n * no code */\n// comment\n",
            ),
            ("README.md", "This is not a selected source file.\n"),
            ("tests/fixture.rs", "fn excluded_fixture() {}\n"),
        ]);
        assert_eq!(
            metrics,
            json!({
                "schemaVersion": 1,
                "codeLines": 1,
                "fileCodeLines": {
                    "src/main.rs": 1,
                    "src/empty.py": 0,
                    "src/comments.js": 0,
                },
            })
        );
    }

    #[test]
    fn excludes_canonical_inline_tests_and_rust_doc_examples() {
        let metrics = metrics_for(&[(
            "src/lib.rs",
            "/// Example:\n/// ```rust\n/// let example = 1;\n/// ```\npub fn production() {}\n#[cfg(test)]\nmod tests {\n    #[test]\n    fn fixture() { let sample = 1; }\n}\n",
        )]);
        assert_eq!(metrics["fileCodeLines"]["src/lib.rs"], 1);
        assert_eq!(metrics["codeLines"], 1);
    }

    #[test]
    fn preserves_rust_trailing_lines_and_unfinished_literal_counts() {
        let metrics = metrics_for(&[
            ("src/complete.rs", "fn code() {}\r\n  \t\r\n \t\r\n"),
            ("src/blank.rs", "  \t\r\n \t"),
            (
                "src/unfinished.rs",
                "const TEXT: &str = \"open\n   \t \r\n \t",
            ),
            (
                "src/unfinished_raw.rs",
                "const TEXT: &str = r###\"open\n   \t \r\n \t\r\n",
            ),
            ("src/non_ascii.rs", "fn code() {}\n\u{a0}   \r\n"),
        ]);

        assert_eq!(
            metrics["fileCodeLines"],
            json!({
                "src/complete.rs": 1,
                "src/blank.rs": 0,
                "src/unfinished.rs": 3,
                "src/unfinished_raw.rs": 3,
                "src/non_ascii.rs": 2,
            })
        );
        assert_eq!(metrics["codeLines"], 9);
    }

    #[test]
    fn preserves_python_string_literals_and_excludes_embedded_test_data() {
        let metrics = metrics_for(&[(
            "src/main.py",
            "\"\"\"Module documentation.\nStill a runtime string.\n\"\"\"\nQUERY = \"\"\"\nSELECT 1\n\"\"\"\nclass Extractor:\n    _TESTS = [{\n        'value': 123,\n    }]\n    def production(self):\n        \"\"\"Method documentation.\"\"\"\n        return QUERY\n",
        )]);
        assert_eq!(metrics["fileCodeLines"]["src/main.py"], 10);
        assert_eq!(metrics["codeLines"], 10);
    }

    #[test]
    fn assigned_multiline_python_strings_are_measured_source() {
        let metrics = metrics_for(&[("query.py", "QUERY = \"\"\"\nSELECT 1\n\"\"\"\n")]);
        assert_eq!(metrics["fileCodeLines"]["query.py"], 3);
        assert_eq!(metrics["codeLines"], 3);
    }

    #[test]
    fn includes_embedded_html_and_svelte_script_and_style_code() {
        let source = "<script>\n// comment\nconst value = 1;\n</script>\n<style>\n/* comment */\nh1 { color: red; }\n</style>\n<h1>Hello</h1>\n";
        for language in [LanguageType::Html, LanguageType::Svelte] {
            let config = Config::default();
            let stats = language.parse_from_str(source, &config);
            assert!(code_lines_with_embedded(&stats) > stats.code);
            assert_eq!(code_lines_with_embedded(&stats), 7);
        }
        let metrics = metrics_for(&[("src/view.html", source), ("src/view.svelte", source)]);
        assert_eq!(metrics["fileCodeLines"]["src/view.html"], 7);
        assert_eq!(metrics["fileCodeLines"]["src/view.svelte"], 7);
        assert_eq!(metrics["codeLines"], 14);
    }

    #[test]
    fn measures_discovery_languages_without_a_direct_counter_extension() {
        let metrics = metrics_for(&[
            ("src/script.nims", "# comment\nlet value = 1\n"),
            ("go.mod", "// comment\nmodule example.org/example\n"),
            ("scripts/run", "#!/bin/sh\n# comment\necho ready\n"),
            (
                "src/main.wren",
                "// comment\nvar value = \"not // a comment\"\n",
            ),
        ]);
        assert_eq!(metrics["fileCodeLines"]["src/script.nims"], 1);
        assert_eq!(metrics["fileCodeLines"]["go.mod"], 1);
        assert_eq!(metrics["fileCodeLines"]["scripts/run"], 1);
        assert_eq!(metrics["fileCodeLines"]["src/main.wren"], 1);
        assert_eq!(metrics["codeLines"], 4);
    }

    #[test]
    fn excludes_nested_nim_comment_blocks_without_erasing_literals() {
        let metrics = metrics_for(&[(
            "src/main.nim",
            "##[\ndocumentation\n#[ nested comment ]#\n]##\necho \"#[ literal ]#\"\n",
        )]);
        assert_eq!(metrics["fileCodeLines"]["src/main.nim"], 1);
        assert_eq!(metrics["codeLines"], 1);
    }
}
