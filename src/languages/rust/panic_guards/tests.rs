use super::locally_proven_invariant;

#[test]
fn accepts_plain_output_into_format_initialized_strings() {
    for body in [
        r#"let mut output = format!("schedule {}", 1);
               writeln!(output).unwrap();"#,
        r#"let mut output = alloc::format!("schedule {}", 1);
               writeln!(&mut output).expect("empty newline");"#,
        r#"let mut output = std::format!("schedule {}", 1);
               write!(output, "header").unwrap();"#,
        r##"let mut output = format!("schedule");
                writeln!(output, r#"header"#,).expect("literal output");"##,
        r#"let mut output = format!("schedule {}", 1);
               for value in values {
                   writeln!(output, "{}", value)?;
                   writeln!(output).unwrap();
               }"#,
        r#"let mut output = format!("schedule");
               // let mut output = external_writer();
               let sample = "output = external_writer()";
               writeln!(output).unwrap();"#,
    ] {
        assert_panic_behavior(
            &format!("use std::fmt::Write;\nfn render() {{\n{body}\n}}"),
            false,
        );
    }
}

#[test]
fn retains_fallible_or_unproven_formatting_results() {
    assert_panic_behavior(
        r#"#[macro_use] extern crate custom_macros;
fn render() {
    let mut output = format!("schedule");
    writeln!(output).unwrap();
}"#,
        true,
    );
    for body in [
        r#"let mut output = external_writer();
               writeln!(output).unwrap();"#,
        r#"let mut output = Sink::new(format!("schedule"));
               writeln!(output).unwrap();"#,
        r#"let mut output = format!("schedule").into();
               writeln!(output).expect("write failed");"#,
        r#"let mut output = custom::format!("schedule");
               writeln!(output).unwrap();"#,
        r#"let mut output = format!("schedule");
               let mut output = external_writer();
               writeln!(output).unwrap();"#,
        r#"let mut output = external_writer();
               { let mut output = format!("schedule"); }
               writeln!(output).unwrap();"#,
        r#"let mut output = format!("schedule");
               fn nested(output: &mut dyn Write) { writeln!(output).unwrap(); }"#,
        r#"let mut output = format!("schedule");
               writeln!(output, "{}", user_formatter).unwrap();"#,
        r#"let mut output = format!("schedule");
               writeln!(output, "{user_formatter}").unwrap();"#,
        r#"macro_rules! format { ($($args:tt)*) => { external_writer() }; }
               let mut output = format!("schedule");
               writeln!(output).unwrap();"#,
        r#"use crate::format;
               let mut output = format!("schedule");
               writeln!(output).unwrap();"#,
        r#"use crate::*;
               let mut output = format!("schedule");
               writeln!(output).unwrap();"#,
        r#"let mut output = format!("schedule");
               unknown_macro!(output);
               writeln!(output).unwrap();"#,
        r#"let mut output = format!("schedule");
               custom::writeln!(output).unwrap();"#,
    ] {
        assert_panic_behavior(
            &format!("use std::fmt::Write;\nfn render() {{\n{body}\n}}"),
            true,
        );
    }
}

fn assert_panic_behavior(source: &str, reported: bool) {
    let sources = std::collections::BTreeMap::from([("src/lib.rs".to_owned(), source.to_owned())]);
    let findings = super::super::rules::analyze(&sources)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), usize::from(reported), "{source}");
    if let Some(finding) = findings.first() {
        assert_eq!(finding.path, "src/lib.rs");
        assert_eq!(finding.confidence, "high");
        assert!(finding.related_files.is_empty());
        let offset = source
            .find(".unwrap(")
            .or_else(|| source.find(".expect("))
            .unwrap();
        assert_eq!(
            finding.line,
            source[..offset]
                .bytes()
                .filter(|byte| *byte == b'\n')
                .count()
                + 1
        );
        assert_eq!(
            finding.code,
            if source[offset..].starts_with(".unwrap") {
                "rust-unwrap"
            } else {
                "rust-expect"
            }
        );
    }
}

#[test]
fn production_failure_disjunctions_and_loop_exits_prove_fallthrough() {
    for source in [
        "fn f() { if value.is_none() || unavailable { return; } value.unwrap(); }",
        "fn f() { if unavailable || result.is_err() { return None; } result.expect(\"result\"); }",
        "fn f() { for item in items { if value.is_none() || missing { continue; }\nlet value = value.unwrap(); } }",
        "fn f() { while ready { if value.is_none() { break; } value.as_mut().unwrap(); } }",
        "fn f() { loop { if current.is_none() { if key == ROOT { save(); } continue; } current.as_mut().unwrap(); } }",
        "fn f() { if value.is_some() { value.as_deref_mut().expect(\"value\"); } }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { if value.is_none() && unavailable { return; } value.unwrap(); }",
        "fn f() { if value.is_none() || change(&mut value) { return; } value.unwrap(); }",
        "fn f() { if self.value.is_none() || self.reset() { return; } self.value.unwrap(); }",
        "fn f() { if other.is_none() || unavailable { return; } value.unwrap(); }",
        "fn f() { loop { if value.is_none() { if ready { continue; } } value.unwrap(); } }",
        "fn f() { loop { if value.is_none() { run(|| { return; }); } value.unwrap(); } }",
        "fn f() { loop { if value.is_none() { continue; } value.take(); value.unwrap(); } }",
        "fn f() { loop { if value.is_none() { continue; } let value = other; value.unwrap(); } }",
        "fn f() { loop { if value.is_none() { continue; } { value.unwrap(); } } }",
        "fn f() { loop { if ready { if value.is_none() { continue; } } value.unwrap(); } }",
        "fn f() { loop { let s = \"if value.is_none() { continue; }\"; value.unwrap(); } }",
        "fn f() { loop { /* if value.is_none() { continue; } */ value.unwrap(); } }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_option_short_circuit_presence_is_operand_local() {
    for source in [
        "fn f() { if center.is_none() || z != center.unwrap() {} }",
        "fn f() { if center.is_some() && z < center.unwrap() {} }",
        "fn f() { if result.is_err() || result.as_ref().expect(\"result\").ready() {} }",
        "fn f() { if value.is_none()\n|| consume(value.as_mut().unwrap()) {} }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { if value.is_some() || consume(value.unwrap()) {} }",
        "fn f() { if value.is_none() && consume(value.unwrap()) {} }",
        "fn f() { if value.is_some() && ready || consume(value.unwrap()) {} }",
        "fn f() { if other.is_none() || consume(value.unwrap()) {} }",
        "fn f() { if value.is_none() || change(&mut value) || consume(value.unwrap()) {} }",
        "fn f() { if self.value.is_none() || self.reset() || consume(self.value.unwrap()) {} }",
        "fn f() { if value.is_none() || run(|| value.unwrap()) {} }",
        "fn f() { if value.is_some() {} value.unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_some_assignments_prove_only_unreused_same_scope_receivers() {
    for source in [
        "fn f() { self.cached_file = Some(CachedFile {\nversion: buffer.version(),\n});\nself.cached_file.as_ref().unwrap(); }",
        "fn f() { value = Some(make()); value.expect(\"value\"); }",
        "fn f() { self.value = Some(make()); self.other = changed(); self.value.as_mut().unwrap(); }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { value = Some(make()); value = None; value.unwrap(); }",
        "fn f() { value = Some(make()); value.take(); value.unwrap(); }",
        "fn f() { value = Some(make()); replace(&mut value); value.unwrap(); }",
        "fn f() { self.value = Some(make()); self.reset(); self.value.unwrap(); }",
        "fn f() { value = Some(make()); let value = other; value.unwrap(); }",
        "fn f() { if ready { value = Some(make()); } value.unwrap(); }",
        "fn f() { value = Some(make()); { value.unwrap(); } }",
        "fn f() { value = Some(make()); run(|| value.unwrap()); }",
        "fn f() { value = Some(make()).filter(predicate); value.unwrap(); }",
        "fn f() { value = maybe(); value.unwrap(); }",
        "fn f() { let s = \"value = Some(make());\"; value.unwrap(); }",
        "fn f() { /* value = Some(make()); */ value.unwrap(); }",
        "fn f() { mutex.lock().unwrap(); }",
        "fn f() { arbitrary!().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_missing_option_initialization_proves_only_exact_fallthrough() {
    for source in [
        "fn f() { if value.is_none() { value = Some(make()); } value.unwrap(); }",
        "fn f() { if system_state.is_none() {\n*system_state = Some(SystemState::new(&mut world));\n}\nlet system_state = system_state.as_mut().unwrap(); }",
        "fn f() { if self.buffer.is_none() { self.buffer = Some(make()); } self.other = changed(); self.buffer.as_ref().expect(\"buffer\"); }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { if value.is_some() { value = Some(make()); } value.unwrap(); }",
        "fn f() { if value.is_none() && ready { value = Some(make()); } value.unwrap(); }",
        "fn f() { if other.is_none() { value = Some(make()); } value.unwrap(); }",
        "fn f() { if value.is_none() { other = Some(make()); } value.unwrap(); }",
        "fn f() { if value.is_none() { if ready { value = Some(make()); } } value.unwrap(); }",
        "fn f() { if value.is_none() { run(|| value = Some(make())); } value.unwrap(); }",
        "fn f() { if ready {} else if value.is_none() { value = Some(make()); } value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); } else { value = None; } value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()).filter(predicate); } value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); value.take(); } value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); } value.take(); value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); } change(&mut value); value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); } let value = other; value.unwrap(); }",
        "fn f() { if self.value.is_none() { self.value = Some(make()); } self.reset(); self.value.unwrap(); }",
        "fn f() { if value.is_none() { value = Some(make()); } run(|| value.unwrap()); }",
        "fn f() { if value.is_none() { value = Some(make()); } run(|| { value.unwrap(); }); }",
        "fn f() { if value.is_none() { value = Some(make()); } { value.unwrap(); } }",
        "fn f() { if result.is_err() { result = Err(error); } result.unwrap(); }",
        "fn f() { let text = \"if value.is_none() { value = Some(make()); }\"; value.unwrap(); }",
        "fn f() { /* if value.is_none() { value = Some(make()); } */ value.unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_missing_option_initialization_does_not_prove_inner_result() {
    let source = "fn f() {\nif result.is_none() { result = Some(load()); }\nresult.unwrap()\n.expect(\"load succeeded\");\n}";
    let sources = std::collections::BTreeMap::from([("src/lib.rs".to_owned(), source.to_owned())]);
    let findings = super::super::rules::analyze(&sources)
        .into_iter()
        .filter(|finding| matches!(finding.code.as_str(), "rust-unwrap" | "rust-expect"))
        .collect::<Vec<_>>();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].code, "rust-expect");
    assert_eq!(findings[0].path, "src/lib.rs");
    assert_eq!(findings[0].line, 4);
    assert_eq!(findings[0].confidence, "high");
    assert!(findings[0].related_files.is_empty());
}

#[test]
fn production_while_cardinality_is_reestablished_at_the_body_entry() {
    for source in [
        "fn f() { while !manager.queue.is_empty()\n&& count < limit {\ncount += 1;\nlet item = manager.queue.pop_front().unwrap();\n} }",
        "fn f() { while !stack.is_empty() {\nlet &mut (ref node, ref mut successors) = stack.last_mut().unwrap();\nvisit(node, successors);\n} }",
        "fn f() { while ready && !items.is_empty() { items.pop().expect(\"item\"); } }",
        "fn f() { while items.len() == 1 { items.iter().next().unwrap(); } }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { while !items.is_empty() { items.clear(); items.pop().unwrap(); } }",
        "fn f() { while !items.is_empty() { let items = other; items.last().unwrap(); } }",
        "fn f() { while !items.is_empty() || ready { items.first().unwrap(); } }",
        "fn f() { while !items.is_empty() && drain(&mut items) { items.first().unwrap(); } }",
        "fn f() { while !self.items.is_empty() && self.reset() { self.items.first().unwrap(); } }",
        "fn f() { while !items.is_empty() { items.pop_front(); items.pop_front().unwrap(); } }",
        "fn f() { while !other.is_empty() { items.pop().unwrap(); } }",
        "fn f() { while !items.is_empty() { run(|| items.last().unwrap()); } }",
        "fn f() { while !items.is_empty() { run(|| { items.last().unwrap(); }); } }",
        "fn f() { while !items.is_empty() { { items.last().unwrap(); } } }",
        "fn f() { while !items.is_empty() { items.iter().filter(predicate).next().unwrap(); } }",
        "fn f() { while !items.is_empty() { items.get(index).unwrap(); } }",
        "fn f() { while !items.is_empty() {} items.last().unwrap(); }",
        "fn f() { let text = \"while !items.is_empty()\"; items.last().unwrap(); }",
        "fn f() { /* while !items.is_empty() {} */ items.last().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_cardinality_guards_prove_only_preserved_presence() {
    for source in [
        "fn f() { if candidates.len() == 1 { candidates.first().copied().unwrap(); } }",
        "fn f() { if handles.len() == 1 { handles.keys().next().unwrap(); } }",
        "fn f() { if ready && buffers.len() == 1 { buffers.pop().unwrap(); } }",
        "fn f() { if selections.len() == 1 {\nselections.last().expect(\"selection\");\n} }",
        "fn f() { if !items.is_empty() { items.last_mut().expect(\"item\"); } }",
        "fn f() { if !items.is_empty() { items.iter().next().cloned().unwrap(); } }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { if items.len() == 1 { items.clear(); items.last().unwrap(); } }",
        "fn f() { if items.len() == 1 { let items = other; items.pop().unwrap(); } }",
        "fn f() { if items.len() == 1 && items.drain(..).count() == 1 { items.pop().unwrap(); } }",
        "fn f() { if items.len() == 1 || ready { items.last().unwrap(); } }",
        "fn f() { if other.len() == 1 { items.last().unwrap(); } }",
        "fn f() { if items.len() == 1 { items.iter().filter(predicate).next().unwrap(); } }",
        "fn f() { if items.len() == 1 { items.first().and_then(convert).unwrap(); } }",
        "fn f() { if items.len() == 1 { { items.last().unwrap(); } } }",
        "fn f() { if items.len() == 1 { run(|| items.last().unwrap()); } }",
        "fn f() { if items.len() == 1 { items.front().unwrap(); } }",
        "fn f() { if items.len() == 1 { items.get(index).unwrap(); } }",
        "fn f() { let text = \"if items.len() == 1\"; items.last().unwrap(); }",
        "fn f() { /* if items.len() == 1 */ items.last().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_match_arm_cardinality_is_local_to_the_guarded_arm() {
    for source in [
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 1 => {\nreturn Some(tpl.quasis.first().unwrap());\n}, _ => None } }",
        "fn f() { match items { items if !items.is_empty() => { items.iter().next().expect(\"item\"); }, _ => {} } }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 1 => {}, _ => { tpl.quasis.first().unwrap(); } } }",
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 1 => { tpl.quasis.clear(); tpl.quasis.first().unwrap(); }, _ => {} } }",
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 1 => { let tpl = other; tpl.quasis.first().unwrap(); }, _ => {} } }",
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 1 => { { tpl.quasis.first().unwrap(); } }, _ => {} } }",
        "fn f() { match node { Node::Template(tpl) if tpl.quasis.len() == 0 => { tpl.quasis.first().unwrap(); }, _ => {} } }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_result_guards_preserve_dominance_and_receiver_boundaries() {
    for source in [
        "fn f() { if result.is_ok() { result.unwrap(); } }",
        "fn f() { if result.is_ok() && ready { result.as_ref().expect(\"result\"); } }",
        "fn f() { if result.is_err() { info!(\"unavailable\"); return; }\nregister();\nresult.unwrap(); }",
        "fn f() { if value.is_none() { warn!(\"missing\"); return None; } value.expect(\"value\"); }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { if result.is_err() { info!(\"unavailable\"); } result.unwrap(); }",
        "fn f() { if result.is_err() { if ready { return; } } result.unwrap(); }",
        "fn f() { if result.is_err() { let task = || return; task(); } result.unwrap(); }",
        "fn f() { if result.is_err() { return; } result = other; result.unwrap(); }",
        "fn f() { if result.is_err() { return; } let result = other; result.unwrap(); }",
        "fn f() { if result.is_err() && ready { return; } result.unwrap(); }",
        "fn f() { if result.is_ok() { result.take(); result.unwrap(); } }",
        "fn f() { if result.is_ok() && change(&mut result) { result.unwrap(); } }",
        "fn f() { if result.is_ok() { { result.unwrap(); } } }",
        "fn f() { if other.is_ok() { result.unwrap(); } }",
        "fn f() { if state.result.is_ok() { state.reset(); state.result.unwrap(); } }",
        "fn f() { if state.result.is_ok() { replace(&mut state); state.result.unwrap(); } }",
        "fn f() { OsString::from(input).into_string().unwrap(); }",
        "fn f() { evaluator.downcast_mut::<Evaluator>().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

fn masked(source: &str) -> String {
    let mut result = source.as_bytes().to_vec();
    let mut index = 0;
    while index < result.len() {
        let quote = result[index];
        if !matches!(quote, b'\'' | b'"') {
            index += 1;
            continue;
        }
        let mut end = index + 1;
        while end < result.len() {
            if result[end] == b'\\' {
                end += 2;
            } else if result[end] == quote {
                end += 1;
                break;
            } else {
                end += 1;
            }
        }
        for byte in &mut result[index..end] {
            *byte = b' ';
        }
        index = end;
    }
    String::from_utf8(result).unwrap()
}

fn proven(source: &str) -> bool {
    let offset = source
        .find(".unwrap")
        .or_else(|| source.find(".expect"))
        .unwrap();
    locally_proven_invariant(source, &masked(source), offset)
}

#[test]
fn proves_supported_guards_and_split_next() {
    assert!(proven(
        r#"if text.contains("/") { text.find("/").unwrap(); }"#
    ));
    assert!(proven(
        r#"if path.starts_with("root/") { path.split_once('/').expect("guarded"); }"#
    ));
    assert!(proven(r#"let first = value.split(',').next().unwrap();"#));
    assert!(proven(
        r#"let last = value.rsplit(dynamic).next().expect("nonempty iterator");"#
    ));
    assert!(proven("if !items.is_empty() { items.first().unwrap(); }"));
}

#[test]
fn proves_option_len_and_cursor_guards() {
    assert!(proven("if value.is_some() { value.unwrap(); }"));
    assert!(proven(
        "if self.value.is_some() && ready() { self.value.unwrap(); }"
    ));
    assert!(proven(
        "if value.is_some() { value.as_ref().expect(\"guarded\"); }"
    ));
    assert!(proven("if value.is_some() { value.as_deref().unwrap(); }"));
    assert!(proven(
        "if items.len() == 1 && items.first().unwrap() == &expected {}"
    ));
    assert!(proven(
        "if !items.is_empty() && items.last().unwrap() == &expected {}"
    ));
    assert!(proven(
        "if cursor < text.len() { text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(proven(
        "if cursor < text.len() { text[cursor..].chars().next().expect(\"in bounds\"); }"
    ));
}

#[test]
fn proves_containment_before_position_for_identical_slice_expression() {
    assert!(proven(
        "if bytes[index + 1..].contains(&b'}') { \
                let close = index + 1 + bytes[index + 1..].iter()\
                    .position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(proven(
        "if index < bytes.len() && bytes[index..].contains(&b'}') { \
                bytes[index..].iter().position(|byte| *byte == b'}').expect(\"present\"); \
            }"
    ));
}

#[test]
fn rejects_unsafe_containment_position_variants() {
    assert!(!proven(
        "if bytes[index + 1..].contains(&b'}') { \
                bytes[index + 2..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if left[index..].contains(&b'}') { \
                right[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if bytes[index..].contains(&b'}') { \
                bytes.clear(); \
                bytes[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if bytes[index..].contains(&b'}') { \
                index += 1; \
                bytes[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if !bytes[index..].contains(&b'}') { \
                bytes[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if bytes[index..].contains(&b'}') {} else { \
                bytes[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if ready || bytes[index..].contains(&b'}') { \
                bytes[index..].iter().position(|byte| *byte == b'}').unwrap(); \
            }"
    ));
    assert!(!proven(
        "if bytes[index..].contains(&b'}') { \
                bytes[index..].iter().position(|byte| *byte == b']').unwrap(); \
            }"
    ));
}

#[test]
fn rejects_mismatched_or_invalidated_new_guards() {
    assert!(!proven("if left.is_some() { right.unwrap(); }"));
    assert!(!proven(
        "if value.is_some() { value.take(); value.unwrap(); }"
    ));
    assert!(!proven(
        "if value.is_some() { let value = replacement; value.unwrap(); }"
    ));
    assert!(!proven(
        "if left.len() == 1 && right.first().unwrap() == &expected {}"
    ));
    assert!(!proven(
        "if items.len() == 1 || items.first().unwrap() == &expected {}"
    ));
    assert!(!proven(
        "if items.len() == 1 && { items.clear(); items.first().unwrap(); true } {}"
    ));
    assert!(!proven(
        "if cursor < other.len() { text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(!proven(
        "if cursor <= text.len() { text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(!proven(
        "if cursor < text.len() { cursor += 1; text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(!proven(
        "if cursor < text.len() { let text = replacement; text[cursor..].chars().next().unwrap(); }"
    ));
}

#[test]
fn rejects_dynamic_or_custom_new_guards() {
    assert!(!proven("if value.available() { value.unwrap(); }"));
    assert!(!proven(
        "if items.size() == 1 && items.first().unwrap() == &expected {}"
    ));
    assert!(!proven(
        "if items.len() == expected && items.first().unwrap() == &value {}"
    ));
    assert!(!proven(
        "if cursor < text.byte_len() { text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(!proven(
        "if cursor + 1 < text.len() { text[cursor..].chars().next().unwrap(); }"
    ));
    assert!(!proven(
        "if options[index].is_some() { options[index].unwrap(); }"
    ));
    assert!(!proven(
        "if rows[index].len() == 1 && rows[index].first().unwrap() == &value {}"
    ));
    assert!(!proven(
        "if cursor < texts[index].len() { texts[index][cursor..].chars().next().unwrap(); }"
    ));
}

#[test]
fn rejects_mutation_receiver_mismatch_and_dynamic_values() {
    assert!(!proven(
        r#"if text.contains("/") { text.clear(); text.find("/").unwrap(); }"#
    ));
    assert!(!proven(
        r#"if left.contains("/") { right.find("/").unwrap(); }"#
    ));
    assert!(!proven(
        "if text.contains(needle) { text.find(needle).unwrap(); }"
    ));
    assert!(!proven(
        "if !items.is_empty() { items.push(1); items.first().unwrap(); }"
    ));
    assert!(!proven("if !left.is_empty() { right.first().unwrap(); }"));
}

#[test]
fn rejects_non_dominating_or_insufficient_guards() {
    assert!(!proven(
        r#"if text.contains("/") {} text.find("/").unwrap();"#
    ));
    assert!(!proven(
        r#"if path.starts_with("root") { path.split_once('/').unwrap(); }"#
    ));
    assert!(!proven("if other.is_ok() { value.unwrap(); }"));
    assert!(!proven("if items.len() >= 1 { items.first().unwrap(); }"));
}

#[test]
fn production_collection_let_else_presence_is_local_and_uninvalidated() {
    for source in [
        "fn combine() {\nlet Some(top) = self.stack.last() else { return Ok(()); };\nif top.graph_node != graph_node { return Ok(()); }\nlet Element { value, weight } = self.stack.pop().unwrap();\n}",
        "fn combine() {\nlet Some(&(_, node)) = self.stack.last() else {\n    return Ok(());\n};\nif node != graph_node { return Ok(()); }\nself.stack.pop().expect(\"stack\");\n}",
        "fn first() { let Some(item) = values.first_mut() else { return; }; inspect(item); values.first().unwrap(); }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn f() { let Some(top) = values.last() else { recover(); }; values.pop().unwrap(); }",
        "fn f() { let Some(top) = other.last() else { return; }; values.pop().unwrap(); }",
        "fn f() { let Some(top) = values.last() else { return; }; values.clear(); values.pop().unwrap(); }",
        "fn f() { let Some(top) = self.values.last() else { return; }; self.reset(); self.values.pop().unwrap(); }",
        "fn f() { let Some(top) = values.last() else { return; }; let values = other; values.pop().unwrap(); }",
        "fn f() { let Some(values) = values.last() else { return; }; values.pop().unwrap(); }",
        "fn f() { let Some(top) = values.last() else { return; }; run(|| values.pop().unwrap()); }",
        "fn f() { if ready { let Some(top) = values.last() else { return; }; } values.pop().unwrap(); }",
        "fn f() { let Some(top) = values.pop() else { return; }; values.pop().unwrap(); }",
        "fn f() { let Some(top) = values.iter().find(predicate) else { return; }; values.pop().unwrap(); }",
        "fn f() { /* let Some(top) = values.last() else { return; }; */ values.pop().unwrap(); }",
        "fn f() { let example = \"let Some(top) = values.last() else { return; };\"; values.pop().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}

#[test]
fn production_fresh_split_tails_are_nonempty_without_filtering() {
    for source in [
        "fn name() { core::any::type_name::<M>().split(\"::\").last().unwrap(); }",
        "fn name() { text.rsplit('/').last().expect(\"segment\"); }",
        "fn name() { text\n    .split(\"::\")\n    .next_back()\n    .unwrap(); }",
    ] {
        assert_panic_behavior(source, false);
    }
    for source in [
        "fn name() { text.split_terminator(\"::\").last().unwrap(); }",
        "fn name() { text.split(\"::\").filter(predicate).last().unwrap(); }",
        "fn name() { iterator.last().unwrap(); }",
        "fn name() { iterator.next_back().unwrap(); }",
    ] {
        assert_panic_behavior(source, true);
    }
}
