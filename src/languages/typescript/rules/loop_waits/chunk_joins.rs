use regex::Regex;
use std::sync::LazyLock;

use super::super::{JAVASCRIPT_IDENTIFIERS, matching_delimiter};

static IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bimport\s*\{([^{}]*)\}\s*from\b").unwrap());
static LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\bfor\s*\(\s*const\s+([A-Za-z_$][\w$]*)\s+of\s+chunk\s*\(
    \s*[A-Za-z_$][\w$]*\s*,\s*([1-9][0-9]*|[A-Za-z_$][\w$]*)\s*\)\s*\)\s*\{
    \s*(await)\s+Promise\s*\.\s*(?:all|allSettled)\s*\(\s*
    ([A-Za-z_$][\w$]*)\s*\.\s*map\s*\(\s*async\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*=>\s*\{",
    )
    .unwrap()
});
static END: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*\)\s*,?\s*\)\s*;").unwrap());

// Limit the exemption to the join itself. The rest of the loop can contain
// unrelated work, including other awaits that still deserve review.
pub(super) fn awaited_lines(source: &str, syntax: &str) -> Vec<usize> {
    if !syntax.contains("chunk")
        || !LOOP.is_match(syntax)
        || !has_chunk_import(syntax)
        || !super::unshadowed_global(syntax, "Promise")
    {
        return Vec::new();
    }
    let loops: Vec<_> = LOOP.captures_iter(syntax).collect();
    loops
        .iter()
        .filter_map(|cap| {
            let width_uses = loops.iter().filter(|other| other[2] == cap[2]).count();
            join_offset(source, syntax, cap, width_uses)
        })
        .map(|offset| super::super::line_number(syntax, offset) - 1)
        .collect()
}

fn has_chunk_import(syntax: &str) -> bool {
    let Some(bindings) = IMPORT
        .captures_iter(syntax)
        .filter_map(|c| c.get(1))
        .find(|m| m.as_str().split(',').any(|part| part.trim() == "chunk"))
    else {
        return false;
    };
    !JAVASCRIPT_IDENTIFIERS.find_iter(syntax).any(|token| {
        token.as_str() == "chunk"
            && !bindings.range().contains(&token.start())
            && !syntax[token.end()..].trim_start().starts_with('(')
    })
}

fn join_offset(
    source: &str,
    syntax: &str,
    cap: &regex::Captures<'_>,
    width_uses: usize,
) -> Option<usize> {
    let header = cap.get(0)?;
    let (_, [batch, width, _, mapped, item]) = cap.extract();
    if batch != mapped
        || batch == item
        || batch == "Promise"
        || super::has_unmasked_literal(&source[header.range()])
    {
        return None;
    }
    let close = matching_delimiter(syntax, header.end() - 1, b'{', b'}')?;

    if !END.is_match(&syntax[close + 1..])
        || !super::batch_joins::fixed_stride(syntax, header.start(), close, width, width_uses)
        || !JAVASCRIPT_IDENTIFIERS
            .find_iter(&syntax[header.end()..close])
            .any(|t| t.as_str() == item)
    {
        return None;
    }
    Some(cap.get(3)?.start())
}

#[cfg(test)]
mod tests {
    use super::super::tests::loop_findings;

    const BATCH: &str = "import { chunk } from 'utils';\nconst WIDTH = 5;\nfor (const group of chunk(items, WIDTH)) {\nawait Promise.all(\n group.map(async (entry) => { await save(entry); }),\n);\n}";

    #[test]
    fn recognizes_only_the_bounded_join() {
        for input in [
            BATCH.to_owned(),
            BATCH
                .replace(".all(", ".allSettled(")
                .replace(", WIDTH", ", 4")
                .replace('\n', "\r\n"),
        ] {
            assert!(loop_findings(&input).is_empty());
        }
        let mixed = BATCH.replace(");\n}", ");\nawait audit(group);\n}");
        let findings = loop_findings(&mixed);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 7);
    }

    #[test]
    fn keeps_unproven_work() {
        for input in [
            BATCH.replace("group.map", "items.map"),
            BATCH.replace("group.map", "group.filter"),
            BATCH.replace("5;", "getWidth();"),
            BATCH.replace("save(entry)", "save(items) /* entry */"),
            BATCH.replace("save(entry)", "save(items)"),
            BATCH.replace("const WIDTH", "let WIDTH"),
            BATCH.replace("5;", "0;"),
            BATCH.replace("import", "// import"),
            BATCH.replace("import { chunk }", "import { other as chunk }"),
            format!("function run(chunk) {{\n{BATCH}\n}}"),
            format!("const Promise = custom;\n{BATCH}"),
        ] {
            assert_eq!(loop_findings(&input).len(), 1, "{input}");
        }
    }
}
