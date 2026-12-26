use std::sync::LazyLock;

use regex::Regex;

static BATCH_LOOP: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\bfor\s*\(\s*let\s+(?P<cursor>[A-Za-z_$][\w$]*)\s*=\s*0\s*;
        \s*(?P<test>[A-Za-z_$][\w$]*)\s*<\s*(?P<list>[A-Za-z_$][\w$]*)\s*\.\s*length\s*;
        \s*(?P<update>[A-Za-z_$][\w$]*)\s*\+=\s*(?P<stride>[A-Za-z_$][\w$]*|[1-9][0-9]*)\s*\)\s*\{",
    )
    .expect("bounded batch loop header regex")
});
static BATCH_JOIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\A\s*(?P<await>await)\s+Promise\s*\.\s*all\s*\(
        \s*(?P<list>[A-Za-z_$][\w$]*)\s*\.\s*slice\s*\(
        \s*(?P<start>[A-Za-z_$][\w$]*)\s*,\s*(?P<end>[A-Za-z_$][\w$]*)\s*\+\s*(?P<stride>[A-Za-z_$][\w$]*|[1-9][0-9]*)\s*\)
        \s*\.\s*map\s*\(\s*",
    )
    .expect("bounded batch join regex")
});
static ITEM_CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?x)\A(?P<bindings>[A-Za-z_$][\w$]*|\(\s*(?:[A-Za-z_$][\w$]*|\[
        \s*[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*\s*\]|\{
        \s*[A-Za-z_$][\w$]*(?:\s*,\s*[A-Za-z_$][\w$]*)*\s*\})\s*\))
        \s*=>\s*[A-Za-z_$][\w$]*\s*\(\s*(?P<args>[\w$.,\s]+)\)\s*,?\s*\)\s*,?\s*\)\s*;\s*\z",
    )
    .expect("bounded batch callback regex")
});
static FIXED_BOUND: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bconst\s+([A-Za-z_$][\w$]*)\s*=\s*([1-9][0-9]*)\s*;")
        .expect("bounded batch const stride regex")
});
static PROMISE_ALL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bPromise\s*\.\s*all\b").expect("bounded batch runtime join regex")
});

pub(super) fn awaited_lines<'a>(
    source: &'a str,
    syntax: &'a str,
) -> impl Iterator<Item = usize> + 'a {
    let mut candidates = BATCH_LOOP.captures_iter(syntax).peekable();
    let unmodified_join = candidates.peek().is_some()
        && super::unshadowed_global(syntax, "Promise")
        && PROMISE_ALL.find_iter(syntax).all(|member| {
            syntax[..member.start()].trim_end().ends_with('.')
                || syntax[member.end()..].trim_start().starts_with('(')
        });
    let mut previous = 0;
    let mut line = 0;
    unmodified_join
        .then_some(candidates)
        .into_iter()
        .flatten()
        .filter_map(move |candidate| {
            let awaited = batch_await_offset(source, syntax, &candidate)?;
            let before = &syntax[..awaited];
            if !before.rsplit('\n').next()?.trim().is_empty() {
                return None;
            }
            // The join is the first token of its body, so accepted offsets are ordered.
            line += syntax[previous..awaited]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count();
            previous = awaited;
            Some(line)
        })
}

fn batch_await_offset(
    source: &str,
    syntax: &str,
    candidate: &regex::Captures<'_>,
) -> Option<usize> {
    let header = candidate.get(0)?;
    let (_, [cursor, test, list, update, stride]) = candidate.extract();
    if cursor != test || cursor != update || cursor == list {
        return None;
    }

    let close = super::super::matching_delimiter(syntax, header.end() - 1, b'{', b'}')?;
    let body = &syntax[header.end()..close];
    // Avoid certifying another await on this line or a nested/continued expression.
    let join = BATCH_JOIN.captures(body)?;
    let (_, [_, sliced, start, end, width]) = join.extract();
    let callback = join.get(0)?.end();
    let raw = &source[header.end() + callback..close];
    (cursor == start
        && cursor == end
        && list == sliced
        && stride == width
        && fixed_stride(syntax, header.start(), close, stride, 2)
        && !super::has_unmasked_literal(&source[header.start()..header.end() + callback])
        && returns_item_work(raw, &body[callback..], [cursor, list, stride]))
    .then_some(header.end() + join.name("await")?.start())
}

fn returns_item_work(raw: &str, masked: &str, loop_names: [&str; 3]) -> bool {
    if raw.starts_with("function") {
        return returns_item_options(raw, loop_names);
    }
    item_callback(masked, loop_names) && !super::has_unmasked_literal(raw)
}

fn item_callback(source: &str, loop_names: [&str; 3]) -> bool {
    let Some(callback) = ITEM_CALLBACK.captures(source) else {
        return false;
    };
    let bindings = &callback["bindings"];
    let identifiers = &*super::super::JAVASCRIPT_IDENTIFIERS;
    !identifiers
        .find_iter(bindings)
        .any(|binding| loop_names.contains(&binding.as_str()))
        && callback["args"].split(',').all(|argument| {
            super::item_argument_root(argument).is_some_and(|root| {
                identifiers
                    .find_iter(bindings)
                    .any(|binding| binding.as_str() == root)
            })
        })
}

// Match the original callback so an item name in a string cannot establish
// a data dependency. A line break after return would discard the call.
static OPTIONS_CALLBACK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"\Afunction\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{\s*",
        r"return[ \t]+[A-Za-z_$][\w$]*\s*\(\s*\{([^{}]*)\}\s*\)\s*;",
        r"\s*\}\s*\)\s*\)\s*;\s*\z"
    ))
    .unwrap()
});

fn returns_item_options(callback: &str, loop_names: [&str; 3]) -> bool {
    let Some(captures) = OPTIONS_CALLBACK.captures(callback) else {
        return false;
    };
    let (_, [item, object]) = captures.extract();
    let Some(fields) = super::super::split_top_level(object) else {
        return false;
    };
    let mut direct = false;
    let mut keys = std::collections::BTreeSet::new();
    for field in fields {
        let Some((key, value)) = field.split_once(':') else {
            return false;
        };
        let key = key.trim();
        if super::item_argument_root(key) != Some(key) || !keys.insert(key) {
            return false;
        }
        let value = value.trim();
        if super::item_argument_root(value) == Some(item) {
            direct = true;
        } else if !option_value(value, item) {
            return false;
        }
    }
    direct && !loop_names.contains(&item)
}

fn option_value(value: &str, item: &str) -> bool {
    use super::super::syntax::is_static_string_literal;
    if matches!(value, "true" | "false" | "null") || is_static_string_literal(value) {
        return true;
    }
    let Some((callee, args)) = value.strip_suffix(')').and_then(|v| v.split_once('(')) else {
        return false;
    };
    super::item_argument_root(callee).is_some()
        && super::super::split_top_level(args).is_some_and(|args| {
            args.contains(&item)
                && args
                    .iter()
                    .all(|arg| *arg == item || is_static_string_literal(arg))
        })
}

pub(super) fn fixed_stride(
    source: &str,
    start: usize,
    end: usize,
    stride: &str,
    uses: usize,
) -> bool {
    if stride.as_bytes()[0].is_ascii_digit() {
        // Array lengths fit in u32, so cursor + stride stays an exact JS integer.
        return stride.parse::<u32>().is_ok();
    }
    let Some(bound) = FIXED_BOUND
        .captures_iter(&source[..start])
        .find(|bound| &bound[1] == stride)
    else {
        return false;
    };
    if bound[2].parse::<u32>().is_err()
        || super::super::JAVASCRIPT_IDENTIFIERS
            .find_iter(source)
            .filter(|token| token.as_str() == stride)
            .take(uses + 2)
            .count()
            != uses + 1
    {
        return false;
    }
    let Some(declaration) = bound.get(0) else {
        return false;
    };
    let before = &source[..declaration.start()];
    if before.trim_end().ends_with('(') {
        // A const in a for header does not bind a later sibling loop.
        return false;
    }
    // The unique const declaration must be in a block enclosing the loop, or at module scope.
    let mut closed = 0;
    for (offset, byte) in before.as_bytes().iter().enumerate().rev() {
        match byte {
            b'}' => closed += 1,
            b'{' if closed == 0 => {
                return super::super::matching_delimiter(source, offset, b'{', b'}')
                    .is_some_and(|block_end| end < block_end);
            }
            b'{' => closed -= 1,
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::super::tests::loop_findings;

    const BATCH: &str = "async function run(rasters) {\nif (background) {\nfor (let i = 0; i < rasters.length; i += 4) {\n// Bound the memory used by in-flight encodes.\nawait Promise.all(rasters.slice(i, i + 4).map(([name, bitmap]) => store(name, bitmap)));\n}\n}\n}";

    #[test]
    fn recognizes_bounded_batches_without_domain_names() {
        for source in [
            BATCH.to_owned(),
            format!(
                "const BATCH_SIZE = 4;\n{}",
                BATCH.replace('4', "BATCH_SIZE")
            ),
            BATCH
                .replace('4', "CAP")
                .replace("if (background) {", "if (background) {\nconst CAP = 3;"),
            BATCH.replace(
                ".map(([name, bitmap]) => store(name, bitmap))",
                "\n.map(item => store(item.bitmap))\n",
            ),
            BATCH.replace("// Bound", "// café: bound"),
            BATCH.replace('\n', "\r\n"),
        ] {
            assert!(loop_findings(&source).is_empty(), "{source}");
        }
    }

    #[test]
    fn bounded_batches_returning_item_options() {
        let source = r#"async function run(records) {
    const width = 8;
    for (let n = 0; n < records.length; n += width) {
        await Promise.all(
            records.slice(n, n + width).map(function (row) {
                return save({
                    label: 'ready',
                    enabled: true,
                    entry: row,
                    target: paths.join('out', row),
                });
            })
        );
    }
}"#;
        for newline in ["\n", "\r\n"] {
            assert!(loop_findings(&source.replace('\n', newline)).is_empty());
        }
        for change in [
            source.replace("return save", "save"),
            source.replace("return save", "return\nsave"),
            source.replace("entry: row", "entry: 'row'"),
            source.replace("entry: row", "entry: other /* row */"),
            source.replace("entry: row", "entry: row, key: n"),
            source.replace("return save", "track(); return save"),
            source.replace("n + width", "n + 1"),
            source.replace("'ready'", "`ready ${notify()}`"),
        ] {
            assert_eq!(loop_findings(&change).len(), 1, "{change}");
        }
    }

    #[test]
    fn retains_unproven_batch_joins() {
        for source in [
            BATCH.replace("i + 4", "i + 3"),
            BATCH.replace('4', "0"),
            BATCH.replace("i + 4", "j + 4"),
            BATCH.replace("rasters.slice", "other.slice"),
            BATCH.replace("i < rasters.length", "i < other.length"),
            BATCH.replace("rasters.slice(i, i + 4)", "rasters"),
            BATCH.replace("store(name, bitmap)", "{ void store(name, bitmap); }"),
            BATCH.replace("store(name, bitmap)", "store(globalBitmap)"),
            BATCH.replace("store(name, bitmap)", "store(name, bitmap).then(track)"),
            BATCH.replace(")));", ")))`${detach()}`;"),
            BATCH.replace("rasters)", "rasters, Promise)"),
            format!("Promise.all = join;\n{BATCH}"),
            format!("globalThis.Promise = custom;\n{BATCH}"),
            format!("let CAP = 4;\n{}", BATCH.replace('4', "CAP")),
            format!(
                "if (other) {{ const CAP = 4; }}\n{}",
                BATCH.replace('4', "CAP")
            ),
            format!("// const CAP = 4;\n{}", BATCH.replace('4', "CAP")),
            BATCH.replace(")));", ")));\nrecordBatch();"),
        ] {
            let findings = loop_findings(&source);
            assert_eq!(findings.len(), 1, "{source}");
            let await_line = source.lines().position(|line| line.starts_with("await "));
            assert_eq!(Some(findings[0].line), await_line.map(|line| line + 1));
            assert_eq!(findings[0].path, "src/worker.ts");
            assert_eq!(findings[0].confidence, "medium");
            assert!(findings[0].related_files.is_empty());
        }
    }

    #[test]
    fn does_not_borrow_stride_from_an_earlier_for_header() {
        let source = format!(
            "for (const CAP = 4; ready; next()) {{}}\n{}",
            BATCH.replace('4', "CAP")
        );
        let findings = loop_findings(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 6);
        assert!(findings[0].related_files.is_empty());
    }

    #[test]
    fn retains_advice_for_batches_with_extra_async_work() {
        let source = BATCH.replace(")));", ")));\nawait notifyBatch();");
        let findings = loop_findings(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 5);
        assert_eq!(findings[0].related_files, ["src/worker.ts:6"]);
    }

    #[test]
    fn does_not_suppress_neighboring_async_work() {
        let source = BATCH.replace(
            "if (background) {",
            "for (const item of rasters) {\nawait encode(item);\n}\nif (background) {",
        );
        let findings = loop_findings(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, 3);
    }

    #[test]
    fn tracks_await_lines_across_successive_bounds() {
        let with_work = BATCH.replace(
            "if (background) {",
            "for (const item of rasters) {\nawait encode(item);\n}\nif (background) {",
        );
        let source = format!("{BATCH}\r\n{with_work}");
        let findings = loop_findings(&source);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].line, BATCH.lines().count() + 3);
        assert!(findings[0].related_files.is_empty());
    }
}
