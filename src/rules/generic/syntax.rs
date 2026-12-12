use std::ops::Range;

use crate::languages::functions::mask_javascript_strings_and_comments;

fn generic_syntax_sources(
    path: &str,
    source: &str,
    numbers_enabled: bool,
    collections_enabled: bool,
) -> (Option<String>, Option<String>) {
    if !numbers_enabled && !collections_enabled {
        return (None, None);
    }
    let extension = Path::new(path).extension().and_then(|value| value.to_str());
    let mut styles = Vec::new();
    let mut collections = Vec::new();
    if extension.is_some_and(|ext| ext.eq_ignore_ascii_case("svelte")) {
        for block in SVELTE_RAW_TEXT.captures_iter(source) {
            if let Some(style) = block.name("style") {
                styles.push(style.range());
            } else if let Some(script) = block.name("script").filter(|_| collections_enabled) {
                non_runtime_collections(script.as_str(), script.start(), true, &mut collections);
            }
        }
    } else if collections_enabled {
        match extension {
            Some("ts" | "tsx" | "mts" | "cts") => {
                non_runtime_collections(source, 0, true, &mut collections);
            }
            Some("js" | "jsx" | "mjs" | "cjs") => {
                non_runtime_collections(source, 0, false, &mut collections);
            }
            _ => {}
        }
    }
    let style_free = mask_source_ranges(source, styles);
    let collections = mask_source_ranges(style_free.as_deref().unwrap_or(source), collections);
    (style_free, collections)
}

fn non_runtime_collections(
    source: &str,
    offset: usize,
    typescript: bool,
    ranges: &mut Vec<Range<usize>>,
) {
    let imports = source.contains("import");
    let tables = typescript && source.contains("const") && source.contains('[');
    if !(imports || tables) || source.matches(',').nth(11).is_none() {
        return;
    }
    let active = mask_javascript_strings_and_comments(source);
    if imports {
        ranges.extend(
            NAMED_IMPORT
                .captures_iter(&active)
                .filter_map(|import| import.name("list"))
                .map(|specifiers| offset + specifiers.start()..offset + specifiers.end()),
        );
    }
    if tables {
        ranges.extend(static_number_table_ranges(source, &active, offset));
    }
}

fn static_number_table_ranges<'a>(
    source: &'a str,
    active: &'a str,
    offset: usize,
) -> impl Iterator<Item = Range<usize>> + 'a {
    CONST_NUMBER_TABLE.captures_iter(active).filter_map(move |table| {
        let declaration = table.get(0)?;
        let values = table.name("values")?;
        let prefix = active[..declaration.start()]
            .rsplit(['\n', ';'])
            .next()
            .unwrap_or_default()
            .trim();
        let suffix = active[declaration.end()..].trim_start();
        (matches!(prefix, "" | "export")
            && (suffix.starts_with(';') || suffix.is_empty())
            && is_static_number_table(&source[values.range()]))
        .then_some(offset + values.start() - 1..offset + values.end() + 1)
    })
}

fn is_static_number_table(values: &str) -> bool {
    let uncommented = (values.contains("/*") || values.contains("//"))
        .then(|| crate::languages::typescript::rules::without_comments(values));
    let values = uncommented.as_deref().unwrap_or(values);
    let values = values.trim_end();
    let values = values.strip_suffix(',').unwrap_or(values);
    values.split(',').all(|value| {
        if let Some((numerator, denominator)) = value.split_once('/') {
            STATIC_DECIMAL.is_match(numerator.trim()) && STATIC_DECIMAL.is_match(denominator.trim())
        } else {
            STATIC_DECIMAL.is_match(value.trim())
        }
    })
}

fn mask_source_ranges(source: &str, ranges: Vec<Range<usize>>) -> Option<String> {
    if ranges.is_empty() {
        return None;
    }
    let mut bytes = source.as_bytes().to_vec();
    for range in ranges {
        for byte in &mut bytes[range] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    }
    Some(String::from_utf8(bytes).expect("syntax masking preserves UTF-8 bytes"))
}

// Match raw-text elements before quotes, comments or simple template expressions inside them.
static SVELTE_RAW_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?isx)
        <!-- .*? -->
        | <script (?:\s+ (?: "[^"]*" | '[^']*' | [^"'<>] )* )? > (?P<script>.*?) </script\s*>
        | <style  (?:\s+ (?: "[^"]*" | '[^']*' | [^"'<>] )* )? > (?P<style>.*?)  </style\s*>
        | </? [a-z][\w:.-]* (?: "[^"]*" | '[^']*' | [^"'<>] )* >
        | \{ (?: [^{}"'\x60] | "(?:\\.|[^"\\])*" | '(?:\\.|[^'\\])*' | `(?:\\.|[^`\\])*` )* \}
        "#,
    )
    .unwrap()
});
static NAMED_IMPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?mx)(?:^|;)\s*import\b\s*(?:type\s+)?(?:[$_\p{XID_Start}][$\p{XID_Continue}]*\s*,\s*)?
        (?P<list>\{[^{};\[\]]*\})\s*from\b",
    )
    .unwrap()
});
static CONST_NUMBER_TABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"\bconst\s+[$_\p{XID_Start}][$\p{XID_Continue}]*\s*=\s*\[(?P<values>[^\[\];]*)\]\s*as\s+const\b",
    )
    .unwrap()
});
static STATIC_DECIMAL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^-?[0-9](?:_?[0-9])*(?:\.[0-9](?:_?[0-9])*)?$").unwrap()
});
