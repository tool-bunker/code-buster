use super::RegexContracts;

#[test]
fn preserves_spaced_receivers_without_borrowing_argument_captures() {
    let source = r###"
fn scan(input: &str) {
    let pattern = Regex::new(r"^(?P<field>x)(y)?$").unwrap();
    if let Some(known) = (&pattern)
        . /* comment between tokens */ captures(input)
    {
        known.get(0).unwrap();
        known.name("field").expect("required group");
        known.get(2).unwrap();
    }
    if let Some(unknown) = custom(pattern.captures(input)) {
        unknown.get(0).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);
    assert_invariant(&contracts, source, &masked, "known.get(0).unwrap");
    assert_invariant(&contracts, source, &masked, "known.name(\"field\").expect");
    assert_not_invariant(&contracts, source, &masked, "known.get(2).unwrap");
    assert_not_invariant(&contracts, source, &masked, "unknown.get(0).unwrap");
}

#[test]
fn keeps_capture_searches_inside_their_expression_boundaries() {
    let source = r###"
fn scan(input: &str, candidate: Option<Record>) {
    let pattern = Regex::new(r"^(x)$").unwrap();
    if let Some(unknown) = candidate {
        unknown.get(0).unwrap();
    }
    pattern.captures(input).unwrap().get(1).unwrap();
    if let Some(known) = pattern.captures(input) {
        known.get(1).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);
    assert_not_invariant(&contracts, source, &masked, "unknown.get(0).unwrap");
    assert_invariant(
        &contracts,
        source,
        &masked,
        "pattern.captures(input).unwrap().get(1).unwrap",
    );
    assert_invariant(&contracts, source, &masked, "known.get(1).unwrap");
}

#[test]
fn proves_group_zero_from_direct_flat_maps_over_proven_regex_slices() {
    let source = r###"
fn scan(patterns: &[&Regex], owned: &[regex::Regex], input: &str) {
    for capture in patterns
        .iter()
        .flat_map(|pattern| pattern.captures_iter(input))
    {
        capture.get(0).unwrap();
        capture.get(1).unwrap();
        capture.name("field").expect("not guaranteed");
    }
    for owned_capture in owned.iter().flat_map(|regex| regex.captures_iter(input)) {
        owned_capture.get(0).expect("whole match");
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);
    assert_invariant(&contracts, source, &masked, "capture.get(0).unwrap");
    assert_invariant(&contracts, source, &masked, "owned_capture.get(0).expect");
    assert_not_invariant(&contracts, source, &masked, "capture.get(1).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "capture.name(\"field\").expect",
    );
}

#[test]
fn rejects_custom_shadowed_and_transformed_flat_map_origins() {
    for source in [
        "fn scan(patterns: &[Record], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: Unknown, input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(mut patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { let (patterns, _) = custom(); for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { for (patterns, _) in custom() { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } } }",
        "fn scan(patterns: &[Regex], input: &str) { borrow(patterns); for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { let patterns = custom(); for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { run(|patterns| { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { capture.get(0).unwrap(); } }); }",
        "fn scan(patterns: &[Regex], other: &Record, input: &str) { for capture in patterns.iter().flat_map(|pattern| other.captures_iter(input)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| { let pattern = custom(); pattern.captures_iter(input) }) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input).map(convert)) { capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) { let capture = record(); capture.get(0).unwrap(); } }",
        "fn scan(patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.captures_iter(input)) {} capture.get(0).unwrap(); }",
        "fn scan(patterns: &[Regex], input: &str) { for capture in patterns.iter().flat_map(|pattern| pattern.records(input)) { capture.get(0).unwrap(); } }",
    ] {
        let masked = mask(source);
        let contracts = RegexContracts::new(source, &masked);
        assert_not_invariant(&contracts, source, &masked, "capture.get(0).unwrap");
    }
}

#[test]
fn proves_only_group_zero_for_chained_capture_iterators() {
    let source = r###"
fn scan(first: &Regex, second: &Regex, ordinary: Vec<Record>, input: &str) {
    for capture in first
        .captures_iter(input)
        .chain(second.captures_iter(input))
    {
        capture.get(0).unwrap();
        capture.get(1).unwrap();
        capture.name("field").expect("not guaranteed");
    }
    for unknown in first.captures_iter(input).chain(ordinary) {
        unknown.get(0).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);
    assert_invariant(&contracts, source, &masked, "capture.get(0).unwrap");
    assert_not_invariant(&contracts, source, &masked, "capture.get(1).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "capture.name(\"field\").expect",
    );
    assert_not_invariant(&contracts, source, &masked, "unknown.get(0).unwrap");
}

#[test]
fn proves_group_zero_named_and_numbered_captures() {
    let source = r###"
fn scan(input: &str) {
    let pattern = Regex::new(r"^(?P<word>[a-z]+)-(\d+)$").unwrap();
    for captures in pattern.captures_iter(input) {
        captures.get(0).unwrap();
        captures.get(1).unwrap();
        captures.get(2).expect("second group participates");
        captures.name("word").unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "captures.get(0).unwrap");
    assert_invariant(&contracts, source, &masked, "captures.get(1).unwrap");
    assert_invariant(&contracts, source, &masked, "captures.get(2).expect");
    assert_invariant(
        &contracts,
        source,
        &masked,
        "captures.name(\"word\").unwrap",
    );
}

#[test]
fn rejects_optional_and_branch_only_captures() {
    let source = r###"
fn scan(input: &str) {
    let pattern = regex::Regex::new(r"^(a)(b)?(?:(c)|(d))$").unwrap();
    if let Some(captures) = pattern.captures(input) {
        captures.get(1).unwrap();
        captures.get(2).unwrap();
        captures.get(3).unwrap();
        captures.get(4).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "captures.get(1).unwrap");
    assert_not_invariant(&contracts, source, &masked, "captures.get(2).unwrap");
    assert_not_invariant(&contracts, source, &masked, "captures.get(3).unwrap");
    assert_not_invariant(&contracts, source, &masked, "captures.get(4).unwrap");
}

#[test]
fn tracks_let_else_capture_scope() {
    let source = r###"
fn scan(input: &str) {
    let pattern = Regex::new(r"(?P<value>[a-z]+)").unwrap();
    let Some(found) = pattern.captures(input) else { return; };
    found.get(0).unwrap();
    found.name("value").unwrap();
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "found.get(0).unwrap");
    assert_invariant(&contracts, source, &masked, "found.name(\"value\").unwrap");
}

#[test]
fn dynamic_regexes_only_guarantee_group_zero() {
    let source = r###"
fn scan(parameter: &Regex, expression: &str, input: &str) {
    if let Some(parameter_capture) = parameter.captures(input) {
        parameter_capture.get(0).unwrap();
        parameter_capture.name("field").unwrap();
    }
    let dynamic = Regex::new(expression).unwrap();
    if let Some(dynamic_capture) = dynamic.captures(input) {
        dynamic_capture.get(0).unwrap();
        dynamic_capture.name("field").unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(
        &contracts,
        source,
        &masked,
        "parameter_capture.get(0).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "parameter_capture.name(\"field\").unwrap",
    );
    assert_invariant(&contracts, source, &masked, "dynamic_capture.get(0).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "dynamic_capture.name(\"field\").unwrap",
    );
}

#[test]
fn respects_pattern_shadowing() {
    let source = r###"
fn scan(supplied: &Regex, input: &str) {
    let pattern = Regex::new(r"(fixed)").unwrap();
    {
        let pattern = supplied;
        if let Some(inner) = pattern.captures(input) {
            inner.get(1).unwrap();
        }
    }
    if let Some(outer) = pattern.captures(input) {
        outer.get(1).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_not_invariant(&contracts, source, &masked, "inner.get(1).unwrap");
    assert_invariant(&contracts, source, &masked, "outer.get(1).unwrap");
}

#[test]
fn proves_group_zero_from_nonlocal_regex_receivers_and_direct_chains() {
    let source = r###"
fn scan(state: &State, patterns: &mut Patterns, input: &str) {
    if let Some(field_capture) = state.pattern.captures(input) {
        field_capture.get(0).unwrap();
        field_capture.get(1).unwrap();
        field_capture.name("field").unwrap();
    }
    if let Some(path_capture) = crate::patterns::ACTIVE.captures(input) {
        path_capture.get(0).expect("complete static-path match");
        path_capture.get(1).unwrap();
    }
    for iterated in patterns.next().unwrap().captures_iter(input) {
        iterated.get(0).unwrap();
        iterated.name("field").unwrap();
    }
    state.pattern.captures(input).unwrap().get(0).unwrap();
    state.pattern.captures(input).expect("matched").get(1).unwrap();
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "field_capture.get(0).unwrap");
    assert_not_invariant(&contracts, source, &masked, "field_capture.get(1).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "field_capture.name(\"field\").unwrap",
    );
    assert_invariant(&contracts, source, &masked, "path_capture.get(0).expect");
    assert_not_invariant(&contracts, source, &masked, "path_capture.get(1).unwrap");
    assert_invariant(&contracts, source, &masked, "iterated.get(0).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "iterated.name(\"field\").unwrap",
    );
    assert_invariant(
        &contracts,
        source,
        &masked,
        "state.pattern.captures(input).unwrap().get(0).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "state.pattern.captures(input).expect(\"matched\").get(1).unwrap",
    );
}

#[test]
fn rejects_unproven_capture_objects_and_preserves_shadowing() {
    let source = r###"
fn scan(pattern: &Regex, ordinary: &Ordinary, captures: &Record, input: &str) {
    captures.get(0).unwrap();
    if let Some(fake) = ordinary.captures(input) {
        fake.get(0).unwrap();
    }
    if let Some(captures) = pattern.captures(input) {
        captures.get(0).unwrap();
        {
            let captures = ordinary.record();
            captures.get(0).expect("shadowed ordinary object");
        }
    }
    let deferred = pattern.captures(input);
    deferred.unwrap().get(0).unwrap();
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_not_invariant(&contracts, source, &masked, "captures.get(0).unwrap");
    assert_not_invariant(&contracts, source, &masked, "fake.get(0).unwrap");
    assert_invariant(
        &contracts,
        source,
        &masked,
        "        captures.get(0).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "captures.get(0).expect(\"shadowed ordinary object\")",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "deferred.unwrap().get(0).unwrap",
    );
}

#[test]
fn proves_static_captures_in_option_and_iterator_callbacks() {
    let source = r###"
static CALLBACK_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?P<word>[a-z]+)-(\d+)$").unwrap()
});

fn scan(input: &str) {
    CALLBACK_PATTERN.captures_iter(input).map(|capture| {
        capture.get(1).unwrap();
        capture.name("word").expect("named group participates");
    });
    CALLBACK_PATTERN
        .captures_iter(input)
        .take(4)
        .any(|limited| limited.get(2).expect("number participates").as_str().is_empty());
    CALLBACK_PATTERN
        .captures(input)
        .and_then(|single| single.name("word").expect("word participates").as_str().parse().ok());
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "capture.get(1).unwrap");
    assert_invariant(
        &contracts,
        source,
        &masked,
        "capture.name(\"word\").expect(\"named group participates\")",
    );
    assert_invariant(
        &contracts,
        source,
        &masked,
        "limited.get(2).expect(\"number participates\")",
    );
    assert_invariant(
        &contracts,
        source,
        &masked,
        "single.name(\"word\").expect(\"word participates\")",
    );
}

#[test]
fn rejects_dynamic_optional_and_shadowed_callback_captures() {
    let source = r###"
static OPTIONAL_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?P<maybe>[a-z]+)?$").unwrap());
static FIXED_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([a-z]+)$").unwrap());

fn scan(dynamic: &Regex, records: &[Record], input: &str) {
    dynamic.captures_iter(input).map(|dynamic_capture| {
        dynamic_capture.get(0).unwrap();
        dynamic_capture.get(1).expect("dynamic numbered group");
        dynamic_capture.name("word").expect("dynamic named group");
    });
    OPTIONAL_PATTERN.captures_iter(input).any(|optional_capture| {
        optional_capture
            .name("maybe")
            .expect("optional named group")
            .as_str()
            .is_empty()
    });
    FIXED_PATTERN.captures_iter(input).map(|shadowed| {
        records
            .iter()
            .map(|shadowed| shadowed.get(1).expect("ordinary nested value"))
            .count();
        shadowed.get(1).expect("outer regex capture");
    });
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(&contracts, source, &masked, "dynamic_capture.get(0).unwrap");
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "dynamic_capture.get(1).expect(\"dynamic numbered group\")",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "dynamic_capture.name(\"word\").expect(\"dynamic named group\")",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        ".name(\"maybe\")\n            .expect(\"optional named group\")",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "shadowed.get(1).expect(\"ordinary nested value\")",
    );
    assert_invariant(
        &contracts,
        source,
        &masked,
        "shadowed.get(1).expect(\"outer regex capture\")",
    );
}

#[test]
fn proves_exhaustive_capture_alternatives_and_rejects_unproven_fallbacks() {
    let source = r###"
static ALTERNATIVE_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:(?P<left>a)|(?P<right>b))$").unwrap()
});
static OPTIONAL_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(a)?(b)?$").unwrap());
static INCOMPLETE_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:(a)|(b)|none)$").unwrap());

fn scan(dynamic: &Regex, ordinary: &Record, input: &str) {
    for captures in ALTERNATIVE_PATTERN.captures_iter(input) {
        captures.get(1).or_else(|| captures.get(2)).unwrap();
        captures
            .name("left")
            .or_else(|| captures.name("right"))
            .expect("one named branch participates");
        {
            let captures = ordinary;
            captures.get(1).or_else(|| captures.get(2)).unwrap();
        }
    }
    for optional in OPTIONAL_PATTERN.captures_iter(input) {
        optional.get(1).or_else(|| optional.get(2)).unwrap();
    }
    for incomplete in INCOMPLETE_PATTERN.captures_iter(input) {
        incomplete.get(1).or_else(|| incomplete.get(2)).unwrap();
    }
    for dynamic_capture in dynamic.captures_iter(input) {
        dynamic_capture
            .get(1)
            .or_else(|| dynamic_capture.get(2))
            .expect("dynamic alternatives are unknown");
    }
    let Some(other) = ALTERNATIVE_PATTERN.captures(input) else { return; };
    for captures in ALTERNATIVE_PATTERN.captures_iter(input) {
        captures.get(1).or_else(|| other.get(2)).unwrap();
    }
}
"###;
    let masked = mask(source);
    let contracts = RegexContracts::new(source, &masked);

    assert_invariant(
        &contracts,
        source,
        &masked,
        "captures.get(1).or_else(|| captures.get(2)).unwrap",
    );
    assert_invariant(
        &contracts,
        source,
        &masked,
        ".name(\"left\")\n            .or_else(|| captures.name(\"right\"))\n            .expect",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "            captures.get(1).or_else(|| captures.get(2)).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "optional.get(1).or_else(|| optional.get(2)).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "incomplete.get(1).or_else(|| incomplete.get(2)).unwrap",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        ".get(1)\n            .or_else(|| dynamic_capture.get(2))\n            .expect",
    );
    assert_not_invariant(
        &contracts,
        source,
        &masked,
        "captures.get(1).or_else(|| other.get(2)).unwrap",
    );
}

fn assert_invariant(contracts: &RegexContracts, source: &str, masked: &str, needle: &str) {
    let offset = panic_call_offset(source, needle);
    assert!(
        contracts.capture_access_is_invariant(source, masked, offset),
        "expected invariant access: {needle}"
    );
}

fn assert_not_invariant(contracts: &RegexContracts, source: &str, masked: &str, needle: &str) {
    let offset = panic_call_offset(source, needle);
    assert!(
        !contracts.capture_access_is_invariant(source, masked, offset),
        "unexpected invariant access: {needle}"
    );
}

fn panic_call_offset(source: &str, needle: &str) -> usize {
    let start = source.find(needle).expect("test access must exist");
    let relative = needle
        .rfind(".unwrap")
        .or_else(|| needle.rfind(".expect"))
        .expect("test access must include unwrap or expect");
    start + relative
}

fn mask(source: &str) -> String {
    let bytes = source.as_bytes();
    let mut masked = bytes.to_vec();
    let mut index = 0usize;
    while index < bytes.len() {
        if bytes.get(index..index + 2) == Some(b"//") {
            let start = index;
            index += 2;
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
            blank(&mut masked, start, index);
        } else if bytes.get(index..index + 2) == Some(b"/*") {
            let start = index;
            index += 2;
            let mut depth = 1usize;
            while index < bytes.len() && depth > 0 {
                if bytes.get(index..index + 2) == Some(b"/*") {
                    depth += 1;
                    index += 2;
                } else if bytes.get(index..index + 2) == Some(b"*/") {
                    depth -= 1;
                    index += 2;
                } else {
                    index += 1;
                }
            }
            blank(&mut masked, start, index);
        } else if let Some(end) = string_end(bytes, index) {
            blank(&mut masked, index, end);
            index = end;
        } else {
            index += 1;
        }
    }
    String::from_utf8(masked).expect("mask preserves UTF-8")
}

fn string_end(source: &[u8], start: usize) -> Option<usize> {
    if source.get(start) == Some(&b'r') {
        let mut quote = start + 1;
        while source.get(quote) == Some(&b'#') {
            quote += 1;
        }
        if source.get(quote) == Some(&b'"') {
            let hashes = quote - start - 1;
            let mut index = quote + 1;
            while index < source.len() {
                if source[index] == b'"'
                    && (0..hashes).all(|hash| source.get(index + 1 + hash) == Some(&b'#'))
                {
                    return Some(index + 1 + hashes);
                }
                index += 1;
            }
            return Some(source.len());
        }
    }
    if source.get(start) != Some(&b'"') {
        return None;
    }
    let mut index = start + 1;
    while index < source.len() {
        if source[index] == b'\\' {
            index = (index + 2).min(source.len());
        } else {
            let closes = source[index] == b'"';
            index += 1;
            if closes {
                break;
            }
        }
    }
    Some(index)
}

fn blank(bytes: &mut [u8], start: usize, end: usize) {
    for byte in &mut bytes[start..end] {
        if *byte != b'\n' {
            *byte = b' ';
        }
    }
}
