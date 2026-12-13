use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::findings::{Finding, Severity};
use crate::generic_rules::mask_generic_rule_strings;
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;

pub fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    findings.extend(public_mutable_state(context));
    findings.extend(commented_out_code(context));
    findings.extend(placeholder_identifiers(context));
    findings.extend(mixed_boundary_responsibilities(context));
    findings.extend(repeated_policy_literals(context));
    findings.extend(inconsistent_peer_file_naming(context));
    findings.extend(changed_public_api_without_test(context));
    findings.extend(changed_complexity_regressions(context));
    findings
}

fn public_mutable_state(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| is_production_source(path))
    {
        let syntax = MutableStateSyntax::for_path(path);
        let lines = context.masked_lines(path);
        if !syntax.may_have_mutable_fields(lines) {
            continue;
        }
        let script_visibility = ScriptVisibility::from_lines(lines, syntax);
        let mut scope = MutableStateScope::default();
        let mut java_cli_binding = false;
        let mut script_reactive_member = false;
        let mut comment_masker = SlashCommentMasker::default();
        for (index, raw_line) in lines.iter().enumerate() {
            let line = comment_masker.code(raw_line);
            let class_declaration =
                scope.observe_class_declaration(&line, syntax, &script_visibility);
            if !java_cli_binding
                && !script_reactive_member
                && !scope.current_type_reported()
                && let Some(name) = mutable_state_candidate(&line, syntax, &scope)
                && !is_excluded_mutable_state(name)
                && scope.mark_current_type_reported()
            {
                findings.push(public_mutable_state_finding(path, index + 1, name));
            }
            java_cli_binding = next_java_cli_binding_state(&line, java_cli_binding);
            script_reactive_member =
                next_script_reactive_member_state(&line, script_reactive_member, syntax);
            scope.advance(&line, class_declaration);
        }
    }
    findings
}

#[derive(Clone, Copy)]
enum MutableStateSyntax {
    Dart,
    Script,
    CSharp,
    Java,
    ExplicitOnly,
}

impl MutableStateSyntax {
    fn for_path(path: &str) -> Self {
        if path.ends_with(".dart") {
            Self::Dart
        } else if is_script_path(path) {
            Self::Script
        } else if path.ends_with(".cs") {
            Self::CSharp
        } else if path.ends_with(".java") {
            Self::Java
        } else {
            Self::ExplicitOnly
        }
    }

    fn may_have_mutable_fields(self, lines: &[String]) -> bool {
        match self {
            Self::Dart | Self::Script => true,
            Self::ExplicitOnly | Self::CSharp | Self::Java => {
                lines.iter().any(|line| line.contains("public"))
            }
        }
    }
}

#[derive(Clone, Copy)]
struct MutableTypeScope {
    depth: isize,
    awaiting_body: bool,
    generic_depth: usize,
    private_class: bool,
    intentionally_mutable_class: bool,
    script_enum: bool,
    error_contract: bool,
    runtime_immutable: bool,
    externally_visible: bool,
    mutable_state_reported: bool,
}

#[derive(Default)]
struct MutableStateScope {
    depth: isize,
    parenthesis_depth: isize,
    type_scopes: Vec<MutableTypeScope>,
}

#[derive(Default)]
struct ScriptVisibility {
    module: bool,
    exported_types: BTreeSet<String>,
    frozen_types: BTreeSet<String>,
}

impl ScriptVisibility {
    fn from_lines(lines: &[String], syntax: MutableStateSyntax) -> Self {
        if !matches!(syntax, MutableStateSyntax::Script) {
            return Self::default();
        }
        let mut visibility = Self::default();
        let mut comment_masker = SlashCommentMasker::default();
        let mut freeze_scope = ScriptFreezeScope::default();
        for raw_line in lines {
            let line = comment_masker.code(raw_line);
            visibility.observe_exports(&line);
            freeze_scope.observe(&line, &mut visibility.frozen_types);
        }
        visibility
    }

    fn observe_exports(&mut self, line: &str) {
        let trimmed = line.trim_start();
        self.module |= starts_keyword(trimmed, "import")
            || starts_keyword(trimmed, "export")
            || trimmed.contains("module.exports")
            || trimmed.starts_with("exports.");
        if trimmed.starts_with("export")
            && trimmed.contains('{')
            && let Some(names) = SCRIPT_NAMED_EXPORT
                .captures(line)
                .and_then(|captures| captures.name("names"))
        {
            self.exported_types.extend(
                names
                    .as_str()
                    .split(',')
                    .filter_map(|entry| entry.split_whitespace().next())
                    .filter(|name| !name.is_empty())
                    .map(str::to_owned),
            );
        }
        if (trimmed.starts_with("module.exports") || trimmed.starts_with("exports."))
            && let Some(name) = SCRIPT_COMMONJS_EXPORT
                .captures(line)
                .and_then(|captures| captures.name("name"))
        {
            self.exported_types.insert(name.as_str().to_owned());
        }
    }
}

#[derive(Default)]
struct ScriptFreezeScope {
    types: Vec<(String, isize)>,
    depth: isize,
}

impl ScriptFreezeScope {
    fn observe(&mut self, line: &str, frozen_types: &mut BTreeSet<String>) {
        if let Some(declaration) = class_declaration(line)
            && let Some(name) = declaration.name("name")
        {
            self.types.push((
                name.as_str().to_owned(),
                self.depth + count_byte(line, b'{').max(1),
            ));
        }
        if !self.types.is_empty()
            && line.contains("Object")
            && line.contains("freeze")
            && OBJECT_FREEZE_THIS.is_match(line)
            && let Some((name, _)) = self.types.last()
        {
            frozen_types.insert(name.clone());
        }
        self.depth += count_byte(line, b'{') - count_byte(line, b'}');
        while self
            .types
            .last()
            .is_some_and(|(_, scope_depth)| self.depth < *scope_depth)
        {
            self.types.pop();
        }
    }
}

impl MutableStateScope {
    fn observe_class_declaration(
        &mut self,
        line: &str,
        syntax: MutableStateSyntax,
        script_visibility: &ScriptVisibility,
    ) -> bool {
        let Some(declaration) = class_declaration(line) else {
            return false;
        };
        let Some(name) = declaration.name("name") else {
            return false;
        };
        let declaration_end = name.end();
        let name = name.as_str();
        let is_script = matches!(syntax, MutableStateSyntax::Script);
        let mut generic_depth = 0;
        let body_depth = if is_script {
            awaited_script_class_body_depth(
                &line[declaration_end..],
                self.depth,
                self.parenthesis_depth,
                &mut generic_depth,
            )
        } else {
            let opening_braces = count_byte(line, b'{');
            (opening_braces > 0).then_some(self.depth + opening_braces)
        };
        self.type_scopes.push(MutableTypeScope {
            depth: body_depth.unwrap_or(self.depth + 1),
            awaiting_body: body_depth.is_none(),
            generic_depth,
            private_class: name.starts_with('_'),
            intentionally_mutable_class: intentionally_mutable_type(name),
            error_contract: is_script
                && (name.ends_with("Error") || script_error_contract_declaration(line)),
            runtime_immutable: is_script && script_visibility.frozen_types.contains(name),
            script_enum: is_script
                && declaration
                    .name("kind")
                    .is_some_and(|kind| kind.as_str() == "enum"),
            externally_visible: self.class_is_externally_visible(
                line,
                name,
                syntax,
                script_visibility,
            ),
            mutable_state_reported: false,
        });
        true
    }

    fn class_is_externally_visible(
        &self,
        line: &str,
        name: &str,
        syntax: MutableStateSyntax,
        script_visibility: &ScriptVisibility,
    ) -> bool {
        match syntax {
            MutableStateSyntax::CSharp | MutableStateSyntax::Java => {
                self.type_scopes
                    .last()
                    .is_none_or(|scope| scope.externally_visible)
                    && contains_identifier(line, "public")
            }
            MutableStateSyntax::Script => {
                !script_visibility.module
                    || contains_identifier(line, "export")
                    || script_visibility.exported_types.contains(name)
            }
            MutableStateSyntax::Dart | MutableStateSyntax::ExplicitOnly => true,
        }
    }

    fn is_direct_member(&self) -> bool {
        self.type_scopes.last().is_some_and(|scope| {
            !scope.awaiting_body && scope.depth == self.depth && self.parenthesis_depth == 0
        })
    }

    fn current_type_reported(&self) -> bool {
        self.type_scopes
            .last()
            .is_some_and(|scope| scope.mutable_state_reported)
    }

    fn mark_current_type_reported(&mut self) -> bool {
        let Some(scope) = self.type_scopes.last_mut() else {
            return true;
        };
        if scope.mutable_state_reported {
            return false;
        }
        scope.mutable_state_reported = true;
        true
    }

    fn private_class(&self) -> bool {
        self.type_scopes
            .last()
            .is_some_and(|scope| scope.private_class)
    }

    fn externally_visible(&self) -> bool {
        self.type_scopes
            .last()
            .is_some_and(|scope| scope.externally_visible)
    }

    fn is_error_contract_field(&self, name: &str) -> bool {
        self.type_scopes
            .last()
            .is_some_and(|scope| scope.error_contract)
            && matches!(name, "cause" | "code" | "message" | "name" | "stack")
    }

    fn suppresses_direct_member(&self) -> bool {
        self.is_direct_member()
            && self.type_scopes.last().is_some_and(|scope| {
                scope.intentionally_mutable_class || scope.runtime_immutable || scope.script_enum
            })
    }

    fn allows_explicit_member(&self, syntax: MutableStateSyntax) -> bool {
        !matches!(
            syntax,
            MutableStateSyntax::Script | MutableStateSyntax::CSharp | MutableStateSyntax::Java
        ) || (self.is_direct_member() && self.externally_visible())
    }

    fn advance(&mut self, line: &str, class_declaration: bool) {
        let opening_braces = count_byte(line, b'{');
        let awaited_body_depth = self.type_scopes.last_mut().and_then(|scope| {
            if class_declaration || !scope.awaiting_body {
                return None;
            }
            awaited_script_class_body_depth(
                line,
                self.depth,
                self.parenthesis_depth,
                &mut scope.generic_depth,
            )
        });
        self.depth += opening_braces - count_byte(line, b'}');
        self.parenthesis_depth += count_byte(line, b'(') - count_byte(line, b')');
        if let Some(depth) = awaited_body_depth
            && let Some(scope) = self.type_scopes.last_mut()
        {
            scope.depth = depth;
            scope.awaiting_body = false;
        }
        while self
            .type_scopes
            .last()
            .is_some_and(|scope| !scope.awaiting_body && self.depth < scope.depth)
        {
            self.type_scopes.pop();
        }
    }
}

fn awaited_script_class_body_depth(
    line: &str,
    mut depth: isize,
    mut parenthesis_depth: isize,
    generic_depth: &mut usize,
) -> Option<isize> {
    let mut previous = 0;
    for character in line.bytes() {
        match character {
            b'(' => parenthesis_depth += 1,
            b')' => parenthesis_depth -= 1,
            b'{' if parenthesis_depth <= 0 && *generic_depth == 0 => return Some(depth + 1),
            b'{' => depth += 1,
            b'}' => depth -= 1,
            _ => {
                advance_script_generic_depth(generic_depth, character, previous, parenthesis_depth)
            }
        }
        previous = character;
    }
    None
}

fn advance_script_generic_depth(
    depth: &mut usize,
    character: u8,
    previous: u8,
    parenthesis_depth: isize,
) {
    match character {
        b'<' if *depth > 0 || parenthesis_depth <= 0 => *depth += 1,
        b'>' if previous != b'=' => *depth = depth.saturating_sub(1),
        _ => {}
    }
}

fn class_declaration(line: &str) -> Option<regex::Captures<'_>> {
    if !["class", "enum", "struct", "record"]
        .iter()
        .any(|keyword| line.contains(keyword))
    {
        return None;
    }
    CLASS_DECLARATION.captures(line)
}

#[derive(Default)]
struct SlashCommentMasker {
    block_depth: usize,
}

impl SlashCommentMasker {
    fn code<'a>(&mut self, line: &'a str) -> Cow<'a, str> {
        if self.block_depth == 0 && !line.contains("//") && !line.contains("/*") {
            return Cow::Borrowed(line);
        }
        let bytes = line.as_bytes();
        let mut output = Vec::with_capacity(bytes.len());
        let mut index = 0;
        while index < bytes.len() {
            if self.mask_next(bytes, &mut output, &mut index) {
                break;
            }
        }
        Cow::Owned(String::from_utf8(output).expect("masked source must remain UTF-8"))
    }

    fn mask_next(&mut self, bytes: &[u8], output: &mut Vec<u8>, index: &mut usize) -> bool {
        if self.block_depth > 0 {
            self.mask_block_byte(bytes, output, index);
            return false;
        }
        if bytes[*index..].starts_with(b"//") {
            output.resize(bytes.len(), b' ');
            return true;
        }
        if bytes[*index..].starts_with(b"/*") {
            self.block_depth = 1;
            output.extend_from_slice(b"  ");
            *index += 2;
            return false;
        }
        output.push(bytes[*index]);
        *index += 1;
        false
    }

    fn mask_block_byte(&mut self, bytes: &[u8], output: &mut Vec<u8>, index: &mut usize) {
        if bytes[*index..].starts_with(b"/*") {
            self.block_depth += 1;
            output.extend_from_slice(b"  ");
            *index += 2;
        } else if bytes[*index..].starts_with(b"*/") {
            self.block_depth -= 1;
            output.extend_from_slice(b"  ");
            *index += 2;
        } else {
            output.push(b' ');
            *index += 1;
        }
    }
}

fn mutable_state_candidate<'a>(
    line: &'a str,
    syntax: MutableStateSyntax,
    scope: &MutableStateScope,
) -> Option<&'a str> {
    if !scope.allows_explicit_member(syntax) || scope.suppresses_direct_member() {
        return None;
    }
    let line = line.trim_start();
    if let Some(name) = explicit_mutable_field(line) {
        return (!scope.is_error_contract_field(name)).then_some(name);
    }
    if !scope.is_direct_member() {
        return None;
    }
    match syntax {
        MutableStateSyntax::Dart if !scope.private_class() => dart_mutable_field(line),
        MutableStateSyntax::Script if scope.externally_visible() => {
            script_mutable_field(line).filter(|name| !scope.is_error_contract_field(name))
        }
        MutableStateSyntax::Dart
        | MutableStateSyntax::Script
        | MutableStateSyntax::CSharp
        | MutableStateSyntax::Java
        | MutableStateSyntax::ExplicitOnly => None,
    }
}

fn is_excluded_mutable_state(name: &str) -> bool {
    name.starts_with('_')
}

fn intentionally_mutable_type(name: &str) -> bool {
    name.strip_prefix("Mutable")
        .and_then(|suffix| suffix.chars().next())
        .is_some_and(char::is_uppercase)
        || ["Config", "Configuration", "Options", "Settings"]
            .iter()
            .any(|suffix| name.ends_with(suffix))
}

fn script_error_contract_declaration(line: &str) -> bool {
    line.split('{')
        .next()
        .unwrap_or(line)
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|contract| contract.ends_with("Error"))
}

fn next_java_cli_binding_state(line: &str, current: bool) -> bool {
    let trimmed = line.trim_start();
    if trimmed.starts_with("@Argument") || trimmed.starts_with("@Option") {
        true
    } else if trimmed.is_empty() || trimmed.starts_with('@') {
        current
    } else {
        false
    }
}

fn next_script_reactive_member_state(
    line: &str,
    current: bool,
    syntax: MutableStateSyntax,
) -> bool {
    if !matches!(syntax, MutableStateSyntax::Script) {
        return false;
    }
    let trimmed = line.trim_start();
    if trimmed.starts_with("@property") || trimmed.starts_with("@state") {
        true
    } else if trimmed.is_empty() || trimmed.starts_with('@') {
        current
    } else {
        false
    }
}

fn public_mutable_state_finding(path: &str, line: usize, name: &str) -> Finding {
    finding(
        "public-mutable-state",
        path,
        line,
        format!("public mutable field `{name}` exposes writable state"),
        "high",
        Vec::new(),
    )
}

fn explicit_mutable_field(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    let remainder = trimmed.strip_prefix("public")?.trim_start();
    if !remainder.contains([';', '=']) {
        return None;
    }
    let qualifiers = remainder
        .strip_prefix("static")
        .map(str::trim_start)
        .unwrap_or(remainder);
    if ["const", "event", "final", "readonly"]
        .iter()
        .any(|keyword| starts_keyword(qualifiers, keyword))
    {
        return None;
    }
    PUBLIC_FIELD
        .captures(line)
        .and_then(|captures| captures.name("name"))
        .filter(|name| name.as_str() != "operator")
        .map(|name| name.as_str())
}

fn dart_mutable_field(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.contains([';', '=']) {
        return None;
    }
    if starts_keyword(trimmed, "final")
        || starts_keyword(trimmed, "const")
        || trimmed
            .strip_prefix("late")
            .map(str::trim_start)
            .is_some_and(|tail| starts_keyword(tail, "final"))
    {
        return None;
    }
    DART_FIELD
        .captures(line)
        .and_then(|captures| captures.name("name"))
        .map(|name| name.as_str())
}

fn script_mutable_field(line: &str) -> Option<&str> {
    let trimmed = line.trim_start();
    if !trimmed.contains([';', '=']) {
        return None;
    }
    if ["private", "protected", "readonly", "static", "declare"]
        .iter()
        .any(|keyword| starts_keyword(trimmed, keyword))
        || trimmed.starts_with('#')
    {
        return None;
    }
    if trimmed.ends_with(',')
        || (trimmed.contains("this") && SCRIPT_THIS_ALIAS.is_match(trimmed))
        || (trimmed.contains("=>") && SCRIPT_CALLABLE_FIELD.is_match(trimmed))
    {
        return None;
    }
    SCRIPT_FIELD
        .captures(line)
        .and_then(|captures| captures.name("name"))
        .map(|name| name.as_str())
        .filter(|name| {
            !matches!(
                *name,
                "break"
                    | "continue"
                    | "false"
                    | "null"
                    | "return"
                    | "super"
                    | "this"
                    | "throw"
                    | "true"
                    | "undefined"
            )
        })
}

fn commented_out_code(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (path, source) in context
        .sources()
        .iter()
        .filter(|(path, _)| is_production_source(path))
    {
        let lines = source.split('\n').collect::<Vec<_>>();
        let supports_hash = matches!(extension(path).as_str(), ".mojo" | ".nim" | ".php" | ".py");
        let mut candidates = comment_candidates(&lines, supports_hash)
            .filter(|candidate| is_commented_code_candidate(&lines, candidate))
            .peekable();
        if candidates.peek().is_none() {
            continue;
        }
        let facts = context
            .comment_cache(path)
            .get_or_init(|| super::generated_code_risks::scan_lines(path, source));
        if let Some(candidate) = candidates.find(|candidate| {
            let fact = &facts[candidate.line_index];
            !(fact.documentation
                || path.ends_with(".rs") && FOREIGN_RUST_DECLARATION.is_match(candidate.body))
                && fact.comment.trim() == candidate.body
        }) {
            findings.push(commented_code_finding(path, candidate.line_index + 1));
        }
    }
    findings
}

struct CommentCandidate<'a> {
    line_index: usize,
    body: &'a str,
}

fn comment_candidates<'a>(
    lines: &'a [&'a str],
    supports_hash: bool,
) -> impl Iterator<Item = CommentCandidate<'a>> + 'a {
    lines
        .iter()
        .enumerate()
        .filter_map(move |(line_index, line)| {
            if !(line.contains("//") || supports_hash && line.contains('#')) {
                return None;
            }
            let comment = if supports_hash {
                HASH_OR_SLASH_COMMENT.captures(line)
            } else {
                SLASH_COMMENT.captures(line)
            };
            comment
                .and_then(|captures| captures.name("body"))
                .map(|body| CommentCandidate {
                    line_index,
                    body: body.as_str().trim(),
                })
        })
}

fn is_commented_code_candidate(lines: &[&str], candidate: &CommentCandidate<'_>) -> bool {
    candidate.body.len() >= 8
        && COMMENTED_CODE.is_match(candidate.body)
        && !MEMBER_ACCESS_PROSE.is_match(candidate.body)
        && !COMMENT_ANNOTATION_PROSE.is_match(candidate.body)
        && !DIRECTIVE.is_match(candidate.body)
        && !DOCUMENTATION_PLACEHOLDER.is_match(candidate.body)
        && !LATEX_MATH.is_match(candidate.body)
        && !is_documented_example(lines, candidate.line_index)
        && !is_inline_syntax_example(lines, candidate)
}

fn comment_context_start(lines: &[&str], line_index: usize) -> usize {
    (0..line_index)
        .rev()
        .take_while(|index| HASH_OR_SLASH_COMMENT.is_match(lines[*index]))
        .last()
        .unwrap_or(line_index)
}

fn commented_code_finding(path: &str, line: usize) -> Finding {
    finding(
        "commented-out-code",
        path,
        line,
        "comment contains disabled source code".to_owned(),
        "high",
        Vec::new(),
    )
}

fn is_documented_example(lines: &[&str], line_index: usize) -> bool {
    let start = comment_context_start(lines, line_index);
    let mut fenced = false;
    for line in &lines[start..=line_index] {
        let Some(comment) = HASH_OR_SLASH_COMMENT.captures(line) else {
            return false;
        };
        let body = comment.name("body").unwrap().as_str();
        if body.trim_start().starts_with("```") {
            fenced = !fenced;
        }
        if DOCUMENTATION_EXAMPLE.is_match(body)
            || DOCUMENTED_ALTERNATIVE.is_match(body)
            || body.contains("::=")
        {
            return true;
        }
    }
    if fenced {
        return true;
    }
    false
}

fn is_inline_syntax_example(lines: &[&str], candidate: &CommentCandidate<'_>) -> bool {
    if MULTIPLE_EXAMPLE_STATEMENTS.is_match(candidate.body) {
        return true;
    }
    COMMENTED_DECLARATION.is_match(candidate.body)
        && lines[candidate.line_index + 1..]
            .iter()
            .map(|line| line.trim())
            .find(|line| !line.is_empty() && !HASH_OR_SLASH_COMMENT.is_match(line))
            .is_some_and(|line| OBJECT_PROPERTY.is_match(line))
}

struct PlaceholderIdentifierCandidate<'a> {
    name: &'a str,
    declaration_line: &'a str,
    line: usize,
    scope_depth: isize,
}

fn placeholder_identifiers(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| is_production_source(path))
    {
        let lines = context.masked_lines(path);
        let candidates = placeholder_identifier_candidates(path, lines);
        findings.extend(
            candidates
                .into_iter()
                .filter(|candidate| qualifies_placeholder_identifier(candidate, lines))
                .map(|candidate| placeholder_identifier_finding(path, candidate)),
        );
    }
    findings
}

fn placeholder_identifier_candidates<'a>(
    path: &str,
    lines: &'a [String],
) -> Vec<PlaceholderIdentifierCandidate<'a>> {
    let python = extension(path) == ".py";
    let comment_only = comment_only_lines(lines, python);
    let mut depth = 0;
    let mut main_guard_indent = None;
    let mut candidates = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        let in_main_guard = python && advance_python_main_guard(line, &mut main_guard_indent);
        if !(comment_only[index] || in_main_guard) && PLACEHOLDER_NAME.is_match(line) {
            candidates.extend(PLACEHOLDER_DECLARATION.captures_iter(line).filter_map(
                |declaration| {
                    let complete = declaration.get(0).unwrap();
                    let name = declaration.name("name").unwrap().as_str();
                    if !is_placeholder_name(name) {
                        return None;
                    }
                    Some(PlaceholderIdentifierCandidate {
                        name,
                        declaration_line: line,
                        line: index + 1,
                        scope_depth: depth + brace_delta(&line[..complete.start()]),
                    })
                },
            ));
        }
        depth += brace_delta(line);
    }
    candidates
}

fn advance_python_main_guard(line: &str, guard_indent: &mut Option<usize>) -> bool {
    let trimmed = line.trim();
    let indent = leading_whitespace_width(line);
    if !trimmed.is_empty()
        && !trimmed.starts_with('#')
        && guard_indent.is_some_and(|guard| indent <= guard)
    {
        *guard_indent = None;
    }
    let in_guard = guard_indent.is_some_and(|guard| indent > guard);
    // The outermost active guard also covers any nested main guards.
    if guard_indent.is_none() && PYTHON_MAIN_GUARD_MASKED.is_match(trimmed) {
        *guard_indent = Some(indent);
    }
    in_guard
}

fn leading_whitespace_width(line: &str) -> usize {
    line.len() - line.trim_start().len()
}

fn comment_only_lines(lines: &[String], supports_hash: bool) -> Vec<bool> {
    let mut in_block = false;
    lines
        .iter()
        .map(|line| {
            let trimmed = line.trim_start();
            if in_block {
                if trimmed.contains("*/") {
                    in_block = false;
                }
                return true;
            }
            if trimmed.starts_with("/*") {
                in_block = !trimmed.contains("*/");
                return true;
            }
            trimmed.starts_with("//") || (supports_hash && trimmed.starts_with('#'))
        })
        .collect()
}

fn brace_delta(source: &str) -> isize {
    count_byte(source, b'{') - count_byte(source, b'}')
}

fn is_placeholder_name(name: &str) -> bool {
    let normalized = TRAILING_DIGITS.replace(name, "");
    PLACEHOLDER_NAME
        .find(&normalized)
        .is_some_and(|matched| matched.start() == 0 && matched.end() == normalized.len())
}

fn qualifies_placeholder_identifier(
    candidate: &PlaceholderIdentifierCandidate<'_>,
    lines: &[String],
) -> bool {
    if EXPOSED.is_match(candidate.declaration_line)
        || (candidate.scope_depth == 0
            && candidate.declaration_line.trim_start() == candidate.declaration_line)
    {
        return true;
    }
    let (uses, last_use_line) = placeholder_identifier_usage(candidate, lines);
    uses >= 3 && last_use_line.saturating_sub(candidate.line) >= 6
}

fn placeholder_identifier_usage(
    candidate: &PlaceholderIdentifierCandidate<'_>,
    lines: &[String],
) -> (usize, usize) {
    let identifier = Regex::new(&format!(r"\b{}\b", regex::escape(candidate.name))).unwrap();
    let mut depth = lines[..candidate.line - 1]
        .iter()
        .map(|line| brace_delta(line))
        .sum::<isize>();
    let mut uses = 0;
    let mut last_use_line = candidate.line;
    for (offset, line) in lines[candidate.line - 1..].iter().enumerate() {
        let line_uses = identifier.find_iter(line).count();
        if line_uses > 0 {
            uses += line_uses;
            last_use_line = candidate.line + offset;
        }
        depth += brace_delta(line);
        if candidate.scope_depth > 0 && depth < candidate.scope_depth {
            break;
        }
    }
    (uses, last_use_line)
}

fn placeholder_identifier_finding(
    path: &str,
    candidate: PlaceholderIdentifierCandidate<'_>,
) -> Finding {
    finding(
        "placeholder-identifier",
        path,
        candidate.line,
        format!(
            "`{}` is a placeholder name used beyond a tiny local scope",
            candidate.name
        ),
        "high",
        Vec::new(),
    )
}

fn mixed_boundary_responsibilities(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        if !is_production_source(path) {
            continue;
        }
        for function in function_blocks(context.masked_lines(path)) {
            if function.lines < 8 || ORCHESTRATOR_NAME.is_match(&function.name) {
                continue;
            }
            let boundaries = BOUNDARIES
                .iter()
                .filter_map(|(name, pattern)| pattern.is_match(&function.body).then_some(*name))
                .collect::<Vec<_>>();
            if boundaries.len() >= 3 {
                findings.push(finding(
                    "mixed-boundary-responsibility",
                    path,
                    function.line,
                    format!(
                        "{} directly coordinates {} boundaries",
                        function.name,
                        boundaries.join(", ")
                    ),
                    "medium",
                    Vec::new(),
                ));
            }
        }
    }
    findings
}

#[derive(Clone, Copy)]
struct PolicyLiteral<'a> {
    concept: &'a str,
    literal: &'a str,
    path: &'a str,
    line: usize,
}

#[derive(Clone, Copy)]
struct PolicyConcept<'a> {
    name: &'a str,
    end: usize,
}

#[derive(Clone, Copy)]
struct CapturedPolicyConcept<'a> {
    concept: PolicyConcept<'a>,
    comparison: bool,
    named: bool,
}

struct PolicyTokenCaptures {
    locations: regex::CaptureLocations,
    literal: Option<usize>,
    concepts: [(Option<usize>, bool, bool); 3],
}

impl PolicyTokenCaptures {
    fn new() -> Self {
        let index = |name| {
            POLICY_TOKEN
                .capture_names()
                .position(|candidate| candidate == Some(name))
        };
        Self {
            locations: POLICY_TOKEN.capture_locations(),
            literal: index("literal"),
            concepts: [
                (index("named_comparison"), true, true),
                (index("comparison"), true, false),
                (index("named_only"), false, true),
            ],
        }
    }
}

#[derive(Clone, Copy)]
struct PolicyLocation<'a> {
    path: &'a str,
    line: usize,
}

struct PolicyGroup<'a> {
    first_seen: usize,
    locations: Vec<PolicyLocation<'a>>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct PolicyKey<'a> {
    scope: &'a str,
    concept: String,
    literal: &'a str,
}

type PolicyGroups<'a> = BTreeMap<PolicyKey<'a>, PolicyGroup<'a>>;

struct QualifiedPolicy<'groups, 'source> {
    concept: &'groups str,
    literal: &'source str,
    group: &'groups PolicyGroup<'source>,
    primary: &'groups PolicyLocation<'source>,
}

fn repeated_policy_literals(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let literals = collect_policy_literals(context);
    let groups = group_policy_literals(literals);
    emit_repeated_policy_literals(qualify_policy_groups(&groups))
}

fn collect_policy_literals<'a>(context: &'a SourceAnalysisContext<'_>) -> Vec<PolicyLiteral<'a>> {
    let mut literals = Vec::new();
    let mut captures = PolicyTokenCaptures::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| is_production_source(path))
    {
        let mut comment_masker = SlashCommentMasker::default();
        for (index, line) in context.masked_lines(path).iter().enumerate() {
            let line = if path.ends_with(".py") {
                line.split_once('#').map_or(line.as_str(), |(code, _)| code)
            } else {
                line.as_str()
            };
            let code = comment_masker.code(line);
            // Unicode decimal digits are valid POLICY_TOKEN literals too.
            if code
                .bytes()
                .any(|byte| byte.is_ascii_digit() || !byte.is_ascii())
            {
                collect_line_policy_literals(
                    line,
                    &code,
                    path,
                    index + 1,
                    &mut literals,
                    &mut captures,
                );
            }
        }
    }
    literals
}

fn collect_line_policy_literals<'a>(
    line: &'a str,
    code: &str,
    path: &'a str,
    line_number: usize,
    literals: &mut Vec<PolicyLiteral<'a>>,
    captures: &mut PolicyTokenCaptures,
) {
    if NAMED_POLICY_CONSTANT.is_match(code) {
        return;
    }
    let first_line_literal = literals.len();
    let mut named = Vec::new();
    let mut comparison_concept: Option<PolicyConcept<'a>> = None;
    let mut named_concepts = Vec::new();

    let mut offset = 0;
    while let Some(matched) = POLICY_TOKEN.captures_read_at(&mut captures.locations, line, offset) {
        offset = matched.end();
        if code.get(matched.range()) != Some(matched.as_str()) {
            continue;
        }
        if let Some((start, end)) = captures
            .literal
            .and_then(|index| captures.locations.get(index))
        {
            let literal = &line[start..end];
            if let Some(concept) = comparison_concept.take()
                && is_policy_comparison(&line[concept.end..start])
                && !policy_literal_has_arithmetic_suffix(&line[end..])
            {
                push_line_policy_literal(
                    literals,
                    first_line_literal,
                    concept.name,
                    literal,
                    line,
                    path,
                    line_number,
                );
            }
            collect_named_policy_match(line, start, literal, &mut named_concepts, &mut named);
            continue;
        }

        let Some(captured) = captured_policy_concept(line, captures) else {
            continue;
        };
        comparison_concept = captured.comparison.then_some(captured.concept);
        if captured.named {
            named_concepts.push(captured.concept);
        }
    }

    for (concept, literal) in named {
        push_line_policy_literal(
            literals,
            first_line_literal,
            concept,
            literal,
            line,
            path,
            line_number,
        );
    }
}

fn captured_policy_concept<'a>(
    line: &'a str,
    captures: &PolicyTokenCaptures,
) -> Option<CapturedPolicyConcept<'a>> {
    let ((start, end), comparison, named) =
        captures
            .concepts
            .iter()
            .find_map(|&(index, comparison, named)| {
                index
                    .and_then(|index| captures.locations.get(index))
                    .map(|range| (range, comparison, named))
            })?;
    Some(CapturedPolicyConcept {
        concept: PolicyConcept {
            name: &line[start..end],
            end,
        },
        comparison,
        named,
    })
}

fn collect_named_policy_match<'a>(
    line: &str,
    literal_start: usize,
    literal: &'a str,
    concepts: &mut Vec<PolicyConcept<'a>>,
    matches: &mut Vec<(&'a str, &'a str)>,
) {
    if let Some(concept) = concepts
        .iter()
        .rev()
        .find(|concept| is_named_policy_gap(&line[concept.end..literal_start]))
        && !policy_literal_has_arithmetic_suffix(&line[literal_start + literal.len()..])
    {
        matches.push((concept.name, literal));
    }
    concepts.clear();
}

fn push_line_policy_literal<'a>(
    literals: &mut Vec<PolicyLiteral<'a>>,
    first_line_literal: usize,
    concept: &'a str,
    literal: &'a str,
    source_line: &str,
    path: &'a str,
    line: usize,
) {
    if is_excluded_policy_literal(concept, literal, source_line)
        || literals[first_line_literal..].iter().any(|existing| {
            existing.concept.eq_ignore_ascii_case(concept) && existing.literal == literal
        })
    {
        return;
    }
    literals.push(PolicyLiteral {
        concept,
        literal,
        path,
        line,
    });
}

fn is_policy_comparison(gap: &str) -> bool {
    matches!(gap.trim(), "<" | "<=" | ">" | ">=" | "==" | "!=")
}

fn policy_literal_has_arithmetic_suffix(suffix: &str) -> bool {
    suffix.trim_start().starts_with(['+', '-', '*', '/', '%'])
}

fn is_named_policy_gap(gap: &str) -> bool {
    !gap.contains([';', '+', '-', '*', '/', '%']) && gap.chars().count() <= 40
}

fn is_excluded_policy_literal(concept: &str, literal: &str, line: &str) -> bool {
    let normalized = literal.strip_suffix(".0").unwrap_or(literal);
    concept.eq_ignore_ascii_case("count")
        || (["min", "max"]
            .iter()
            .any(|excluded| concept.eq_ignore_ascii_case(excluded))
            && is_policy_call(line, concept))
        || matches!(normalized, "-1" | "0" | "1" | "2" | "10" | "100" | "1024")
}

fn is_policy_call(line: &str, concept: &str) -> bool {
    line.match_indices(concept)
        .any(|(start, _)| line[start + concept.len()..].trim_start().starts_with('('))
}

fn group_policy_literals<'a>(literals: Vec<PolicyLiteral<'a>>) -> PolicyGroups<'a> {
    let mut groups = PolicyGroups::new();
    for (order, literal) in literals.into_iter().enumerate() {
        let group = groups
            .entry(PolicyKey {
                scope: policy_scope(literal.path),
                concept: literal.concept.to_ascii_lowercase(),
                literal: literal.literal,
            })
            .or_insert_with(|| PolicyGroup {
                first_seen: order,
                locations: Vec::new(),
            });
        group.locations.push(PolicyLocation {
            path: literal.path,
            line: literal.line,
        });
    }
    groups
}

fn policy_scope(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(directory, _)| directory)
}

fn qualify_policy_groups<'groups, 'source>(
    groups: &'groups PolicyGroups<'source>,
) -> Vec<QualifiedPolicy<'groups, 'source>> {
    let mut qualified = Vec::new();
    for (key, group) in groups {
        let Some(primary) = group.locations.first() else {
            continue;
        };
        if group
            .locations
            .iter()
            .any(|location| location.path != primary.path)
        {
            qualified.push(QualifiedPolicy {
                concept: &key.concept,
                literal: key.literal,
                group,
                primary,
            });
        }
    }
    qualified.sort_unstable_by_key(|policy| policy.group.first_seen);
    qualified
}

fn emit_repeated_policy_literals(policies: Vec<QualifiedPolicy<'_, '_>>) -> Vec<Finding> {
    policies
        .into_iter()
        .map(|policy| {
            finding(
                "repeated-policy-literal",
                policy.primary.path,
                policy.primary.line,
                format!(
                    "policy literal `{}` for `{}` appears {} times without a shared name",
                    policy.literal,
                    policy.concept,
                    policy.group.locations.len()
                ),
                "medium",
                related_policy_paths(&policy),
            )
        })
        .collect()
}

fn related_policy_paths(policy: &QualifiedPolicy<'_, '_>) -> Vec<String> {
    let mut related = Vec::new();
    for location in &policy.group.locations {
        if location.path != policy.primary.path
            && related
                .last()
                .is_none_or(|previous| previous != location.path)
        {
            related.push(location.path.to_owned());
        }
    }
    related
}

fn peer_styles(peers: &[String]) -> Vec<(String, Vec<String>)> {
    let mut styles = Vec::<(String, Vec<String>)>::new();
    for peer in peers {
        let style = file_style(file_stem(peer));
        if let Some((_, paths)) = styles.iter_mut().find(|(name, _)| *name == style) {
            paths.push(peer.clone());
        } else {
            styles.push((style.to_owned(), vec![peer.clone()]));
        }
    }
    styles.sort_by_key(|entry| std::cmp::Reverse(entry.1.len()));
    styles
}

fn naming_peers(
    context: &SourceAnalysisContext<'_>,
) -> BTreeMap<(String, &'static str), Vec<String>> {
    let imported_python = imported_python_peers(context);
    let mut by_directory_and_role = BTreeMap::<(String, &'static str), Vec<String>>::new();
    for path in context.sources().keys().filter(|path| is_source(path)) {
        let role = peer_naming_role(context, path, &imported_python);
        // A proven source-derived test name is not an independent style vote.
        if matches!(role, "component-test" | "named-module-test") {
            continue;
        }
        by_directory_and_role
            .entry((posix_directory(path).to_owned(), role))
            .or_default()
            .push(path.clone());
    }
    by_directory_and_role
}

fn inconsistent_peer_file_naming(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let role_names = [
        "index",
        "main",
        "benchmark",
        "mod",
        "rules",
        "types",
        "package-info",
        "module-info",
    ];
    let mut findings = Vec::new();
    for peers in naming_peers(context).values() {
        if peers.len() < 6 {
            continue;
        }
        let styles = peer_styles(peers);
        if styles[0].1.len() < 5 {
            continue;
        }
        for (style, paths) in styles.iter().skip(1) {
            if !is_naming_outlier(style, paths, &styles[0].0, &role_names) {
                continue;
            }
            if exported_symbol_matches_filename(context, &paths[0]) {
                continue;
            }
            findings.push(finding(
                "inconsistent-peer-file-naming",
                &paths[0],
                1,
                format!(
                    "file name is the lone `{style}` outlier among `{}` peers",
                    styles[0].0
                ),
                "high",
                styles[0].1.iter().take(3).cloned().collect(),
            ));
        }
    }
    findings
}

fn is_naming_outlier(
    style: &str,
    paths: &[String],
    dominant_style: &str,
    role_names: &[&str],
) -> bool {
    if paths.len() != 1 || role_names.contains(&file_stem(&paths[0])) {
        return false;
    }
    if style == "lowercase" && matches!(dominant_style, "camelCase" | "snake_case" | "kebab-case") {
        return false;
    }
    let stem = file_stem(&paths[0]);
    if dominant_style == "PascalCase"
        && stem.starts_with(|character: char| character.is_ascii_uppercase())
        && stem.contains('_')
    {
        return false;
    }
    dominant_style != "lowercase" || !matches!(style, "snake_case" | "kebab-case")
}

fn exported_symbol_matches_filename(context: &SourceAnalysisContext<'_>, path: &str) -> bool {
    let stem = file_stem(path);
    context.masked_lines(path).iter().any(|line| {
        EXPORTED_SCRIPT_DECLARATION
            .captures(line)
            .and_then(|captures| captures.name("name"))
            .is_some_and(|name| name.as_str() == stem)
    })
}

fn imported_python_peers(context: &SourceAnalysisContext<'_>) -> BTreeSet<String> {
    let mut imported = BTreeSet::new();
    for path in context
        .sources()
        .keys()
        .filter(|path| path.ends_with(".py"))
    {
        let modules = context
            .masked_lines(path)
            .iter()
            .filter(|line| line.contains("import"))
            .filter_map(|line| {
                PYTHON_FROM_IMPORT
                    .captures(line)
                    .and_then(|captures| captures.name("name"))
                    .or_else(|| {
                        PYTHON_DIRECT_IMPORT
                            .captures(line)
                            .and_then(|captures| captures.name("names"))
                    })
            });
        for name in modules
            .flat_map(|names| names.as_str().split(','))
            .filter_map(|entry| entry.split_whitespace().next())
        {
            add_python_import_peer(context, &mut imported, path, name);
        }
    }
    imported
}

fn add_python_import_peer(
    context: &SourceAnalysisContext<'_>,
    imported: &mut BTreeSet<String>,
    path: &str,
    name: &str,
) {
    if !name
        .chars()
        .all(|character| character.is_ascii_alphanumeric() || character == '_')
    {
        return;
    }
    let directory = posix_directory(path);
    let candidate = if directory.is_empty() {
        format!("{name}.py")
    } else {
        format!("{directory}/{name}.py")
    };
    if candidate != path && context.sources().contains_key(&candidate) {
        imported.insert(candidate);
    }
}

fn peer_naming_role(
    context: &SourceAnalysisContext<'_>,
    path: &str,
    imported_python: &BTreeSet<String>,
) -> &'static str {
    if imported_python.contains(path) {
        return "python-importable-module";
    }
    if is_localized_java_resource(path) {
        return "localized-resource";
    }
    if let Some(role) = native_file_role(path) {
        return role;
    }
    if let Some(role) = matching_test_source_naming_role(context, path) {
        return role;
    }
    let stem = file_stem(path);
    let jsx_component = matches!(path.rsplit_once('.'), Some((_, "tsx" | "jsx")))
        && !matches!(stem.rsplit_once('.'), Some((_, "test" | "spec")))
        && stem.chars().next().is_some_and(char::is_uppercase);
    if jsx_component {
        "component"
    } else if exported_symbol_matches_filename(context, path) {
        "named-module"
    } else {
        "module"
    }
}

fn matching_test_source_naming_role(
    context: &SourceAnalysisContext<'_>,
    path: &str,
) -> Option<&'static str> {
    let stem = file_stem(path);
    let test_base = stem
        .strip_suffix(".test")
        .or_else(|| stem.strip_suffix(".spec"))?;
    if !is_script_path(path) {
        return None;
    }
    let component_base = test_base.strip_suffix(".component");
    let base = component_base.unwrap_or(test_base);
    let source = context.sources().get(path)?;
    for source_name in crate::function_sources::javascript_relative_imports(source) {
        let Some(counterpart) =
            crate::function_sources::relative_javascript_module(path, source_name)
        else {
            continue;
        };
        if !context.sources().contains_key(&counterpart) {
            continue;
        }
        let Some(role) =
            imported_test_source_role(context, &counterpart, base, component_base.is_some())
        else {
            continue;
        };
        return Some(role);
    }
    None
}

fn imported_test_source_role(
    context: &SourceAnalysisContext<'_>,
    counterpart: &str,
    base: &str,
    component_test: bool,
) -> Option<&'static str> {
    let counterpart_stem = file_stem(counterpart);
    let component = counterpart.ends_with(".svelte")
        || (matches!(counterpart.rsplit_once('.'), Some((_, "tsx" | "jsx")))
            && counterpart_stem.starts_with(char::is_uppercase));
    match (counterpart_stem == base, component, component_test) {
        (true, true, _) => Some("component-test"),
        (false, true, true) if file_style(base) == file_style(counterpart_stem) => {
            // Component integration tests can name a feature rather than the
            // containing component; retain its naming family, not helper-module peers.
            Some("component-test")
        }
        (true, false, false)
            if is_script_path(counterpart)
                && exported_symbol_matches_filename(context, counterpart) =>
        {
            Some("named-module-test")
        }
        _ => None,
    }
}

fn native_file_role(path: &str) -> Option<&'static str> {
    let extension = path.rsplit_once('.')?.1.to_ascii_lowercase();
    if matches!(extension.as_str(), "h" | "hh" | "hpp" | "hxx" | "ipp") {
        Some("native-header")
    } else if matches!(extension.as_str(), "c" | "cc" | "cpp" | "cxx" | "m" | "mm") {
        Some("native-source")
    } else {
        None
    }
}

fn is_localized_java_resource(path: &str) -> bool {
    if !path.ends_with(".java") {
        return false;
    }
    let stem = file_stem(path);
    let Some((base, locale)) = stem.split_once('_') else {
        return false;
    };
    if !base.starts_with(|character: char| character.is_ascii_uppercase()) {
        return false;
    }
    let mut parts = locale.split('_');
    let Some(language) = parts.next() else {
        return false;
    };
    (2..=3).contains(&language.len())
        && language
            .chars()
            .all(|character| character.is_ascii_lowercase())
        && parts.all(|part| {
            (part.len() == 2 && part.chars().all(|character| character.is_ascii_uppercase()))
                || (part.len() == 3 && part.chars().all(|character| character.is_ascii_digit()))
        })
}

fn changed_public_api_without_test(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    if !context.has_changed_base() || context.changed_paths().is_empty() {
        return Vec::new();
    }
    let changed_tests = context
        .changed_paths()
        .iter()
        .filter(|path| is_test(path))
        .collect::<Vec<_>>();
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        if !context.changed_paths().contains(path) || is_test(path) {
            continue;
        }
        let Some(index) = context
            .masked_lines(path)
            .iter()
            .position(|line| PUBLIC_API.is_match(line))
        else {
            continue;
        };
        let concepts = path_concepts(path);
        let related_test = changed_tests
            .iter()
            .any(|test| !path_concepts(test).is_disjoint(&concepts));
        if !related_test {
            findings.push(finding(
                "changed-public-api-without-test",
                path,
                index + 1,
                "changed public API has no concept-related changed test".to_owned(),
                "medium",
                Vec::new(),
            ));
        }
    }
    findings
}

fn changed_complexity_regressions(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    if !context.has_changed_base() || context.base_sources().is_empty() {
        return Vec::new();
    }
    let mut findings = Vec::new();
    for path in context.sources().keys() {
        let Some(before) = context.base_sources().get(path) else {
            continue;
        };
        let old_functions = function_blocks(&mask_generic_rule_strings(before, path))
            .into_iter()
            .map(|function| (function.name.clone(), function))
            .collect::<BTreeMap<_, _>>();
        for current in function_blocks(context.masked_lines(path)) {
            let Some(old) = old_functions.get(&current.name) else {
                continue;
            };
            let current_complexity = complexity(&current.body);
            let old_complexity = complexity(&old.body);
            if current_complexity >= 10 && current_complexity - old_complexity >= 4 {
                findings.push(finding(
                    "changed-complexity-regression",
                    path,
                    current.line,
                    format!(
                        "{} complexity increased from {old_complexity} to {current_complexity}",
                        current.name
                    ),
                    "high",
                    Vec::new(),
                ));
            }
        }
    }
    findings
}

#[derive(Clone)]
struct FunctionBlock {
    name: String,
    body: String,
    line: usize,
    lines: usize,
}

fn function_blocks(masked_lines: &[String]) -> Vec<FunctionBlock> {
    let mut comment_masker = SlashCommentMasker::default();
    let lines = masked_lines
        .iter()
        .map(|line| comment_masker.code(line))
        .collect::<Vec<_>>();
    let mut result = Vec::new();
    let mut index = 0;
    while index < lines.len() {
        let line = &lines[index];
        if !line.contains('(') || !line.contains(')') || !line.contains('{') || line.contains("=>")
        {
            index += 1;
            continue;
        }
        let Some(declaration) = FUNCTION_DECLARATION.captures(line) else {
            index += 1;
            continue;
        };
        if declaration
            .name("name")
            .is_some_and(|name| is_control_flow_name(name.as_str()))
        {
            index += 1;
            continue;
        }
        let (body, end, seen_brace) = collect_function_body(&lines, index);
        if seen_brace {
            result.push(FunctionBlock {
                name: declaration.name("name").unwrap().as_str().to_owned(),
                body,
                line: index + 1,
                lines: end - index + 1,
            });
        }
        index = end + 1;
    }
    result
}

fn collect_function_body(lines: &[Cow<'_, str>], start: usize) -> (String, usize, bool) {
    let mut depth = 0isize;
    let mut seen_brace = false;
    let mut body = String::new();
    let mut end = start;
    while end < lines.len() {
        let line = &lines[end];
        body.push_str(line);
        body.push('\n');
        let opens = count_byte(line, b'{');
        let closes = count_byte(line, b'}');
        seen_brace |= opens > 0;
        depth += opens - closes;
        if seen_brace && depth <= 0 {
            break;
        }
        end += 1;
    }
    (body, end, seen_brace)
}

fn is_control_flow_name(name: &str) -> bool {
    matches!(
        name,
        "if" | "for" | "foreach" | "while" | "switch" | "catch" | "try"
    )
}

fn complexity(body: &str) -> usize {
    1 + COMPLEXITY_TOKEN.find_iter(body).count()
}

fn is_production_source(path: &str) -> bool {
    is_source(path) && !is_test(path)
}

fn is_source(path: &str) -> bool {
    matches!(
        extension(path).as_str(),
        ".c" | ".cc"
            | ".cpp"
            | ".cs"
            | ".dart"
            | ".go"
            | ".h"
            | ".hpp"
            | ".java"
            | ".js"
            | ".jsx"
            | ".kt"
            | ".kts"
            | ".lua"
            | ".m"
            | ".mm"
            | ".mojo"
            | ".nim"
            | ".php"
            | ".py"
            | ".rs"
            | ".swift"
            | ".ts"
            | ".tsx"
            | ".wren"
    )
}

fn is_test(path: &str) -> bool {
    TEST_PATH.is_match(&path.replace('\\', "/"))
}

fn extension(path: &str) -> String {
    Path::new(path)
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| format!(".{}", value.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn starts_keyword(source: &str, keyword: &str) -> bool {
    source == keyword
        || source
            .strip_prefix(keyword)
            .and_then(|tail| tail.chars().next())
            .is_some_and(char::is_whitespace)
}

fn contains_identifier(source: &str, identifier: &str) -> bool {
    source
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|candidate| candidate == identifier)
}

fn is_script_path(path: &str) -> bool {
    matches!(extension(path).as_str(), ".js" | ".jsx" | ".ts" | ".tsx")
}

fn count_byte(source: &str, byte: u8) -> isize {
    source
        .bytes()
        .filter(|candidate| *candidate == byte)
        .count() as isize
}

fn posix_directory(path: &str) -> &str {
    path.rsplit_once('/')
        .map_or(".", |(directory, _)| directory)
}

fn file_stem(path: &str) -> &str {
    let basename = path.rsplit('/').next().unwrap_or(path);
    basename.rsplit_once('.').map_or(basename, |(stem, _)| stem)
}

fn file_style(name: &str) -> &'static str {
    if name.contains('_') {
        "snake_case"
    } else if name.contains('-') {
        "kebab-case"
    } else if name.starts_with(|character: char| character.is_ascii_uppercase()) {
        "PascalCase"
    } else if name.chars().any(|character| character.is_ascii_uppercase()) {
        "camelCase"
    } else {
        "lowercase"
    }
}

fn path_concepts(path: &str) -> BTreeSet<String> {
    let ignored = ["src", "lib", "test", "tests", "spec", "index", "main"];
    file_stem(path)
        .to_ascii_lowercase()
        .split(['_', '-', '.'])
        .filter(|part| part.len() >= 3 && !ignored.contains(part))
        .map(str::to_owned)
        .collect()
}

fn finding(
    code: &str,
    path: &str,
    line: usize,
    message: String,
    confidence: &str,
    related_files: Vec<String>,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("clean-code rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("clean-code rule severity must be valid"),
        path: path.to_owned(),
        line,
        end_line: 0,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files,
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

static SCRIPT_NAMED_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*export\s*\{\s*(?P<names>[^}]*)\}")
        .expect("script named export regex must compile")
});
static SCRIPT_COMMONJS_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:module\.exports|exports\.[A-Za-z_$]\w*)\s*=\s*(?P<name>[A-Za-z_$]\w*)\b")
        .expect("CommonJS type export regex must compile")
});
static EXPORTED_SCRIPT_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*export\s+(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:class|const|enum|function|interface|let|namespace|type|var)\s+(?P<name>[A-Za-z_$]\w*)\b",
    )
    .expect("exported script declaration regex must compile")
});
static SCRIPT_THIS_ALIAS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_$]\w*(?:\s*:\s*[^=;]+)?\s*=\s*this\.[A-Za-z_$]\w*\s*;\s*$")
        .expect("script self alias regex must compile")
});
static OBJECT_FREEZE_THIS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\bObject\s*\.\s*freeze\s*\(\s*this\s*\)")
        .expect("Object.freeze(this) regex must compile")
});
static CLASS_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:(?:abstract|declare|default|export|file|final|internal|partial|private|protected|public|readonly|ref|sealed|static|strictfp|unsafe)\s+)*(?P<kind>class|enum|struct|record(?:\s+(?:class|struct))?)\s+(?P<name>[A-Za-z_$]\w*)",
    )
    .unwrap()
});
static PUBLIC_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*public\s+(?:static\s+)?(?:[A-Za-z_$][\w$<>,?\[\].]*\s+)+(?P<name>\w+)\s*(?:;|=(?:[^>]|$))",
    )
    .unwrap()
});
static DART_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^\s*(?:late\s+)?(?:var|[A-Za-z_$][\w$<>,?\[\].]*)\s+(?P<name>[A-Za-z$][\w$]*)\s*(?:;|=(?:[^=>]|$))",
    )
    .unwrap()
});
static FOREIGN_RUST_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:public|private|protected|internal|final|var|def|class|interface|throw)\b")
        .unwrap()
});
static SCRIPT_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:public\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*[^=;]+)?(?:=|;)").unwrap()
});
static SCRIPT_CALLABLE_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_$][\w$]*\??\s*:\s*(?:<[^;=]+>)?\s*\([^;=]*\)\s*=>").unwrap()
});
static HASH_OR_SLASH_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*(?://|#)\s?(?P<body>.*)$").unwrap());
static SLASH_COMMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*//\s?(?P<body>.*)$").unwrap());
static COMMENTED_CODE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\s*(?:(?:public|private|protected|internal|static|final|const|var|let|def|class|interface|return|throw)\b|(?:if|for|while)\s*\(|[A-Za-z_$]\w*(?:\.[A-Za-z_$]\w*)*\s*(?:\(|\[|=|\+\+|--)).*(?:[;{}]|=>)\s*)$").unwrap()
});
static MEMBER_ACCESS_PROSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$]\w*(?:\.[A-Za-z_$]\w*)+\s+[A-Za-z]").unwrap());
static COMMENT_ANNOTATION_PROSE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]\w*\([^)]*\):\s+\S").unwrap());
static DOCUMENTED_ALTERNATIVE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:line|curve|plane|equation|formula)\s+(?:is\s+)?defined\s+by\b|\b(?:could|can|would)\s+be\s+(?:simplified|rewritten|expressed)\s+(?:to|as)\s*:").unwrap()
});
static DOCUMENTATION_EXAMPLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:examples?|e\.?g\.?|i\.?e\.?|snippets?|expands?\s+to|ends?\s+up\s+like|code\s+(?:like|such\s+as)|calls?\s+this\s+like|following\s+(?:code|situation)|same\s+semantics\s+as|target\s+API|when\s+the\s+user|so\s+destructuring\s+works|(?:may|would)\s+look\s+like|looks?\s+like(?:\s+this)?|roughly\s+equivalent)\b").unwrap()
});
static DOCUMENTATION_PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\[[a-z][a-z0-9]*(?:_[a-z0-9]+)+\]").unwrap());
static DIRECTIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:include|define|pragma|region|ifn?def)\b").unwrap());
static LATEX_MATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\\(?:approx|cdot|frac|geq|infty|leq|prod|sqrt|sum|times)\b|[_^]\{").unwrap()
});
static MULTIPLE_EXAMPLE_STATEMENTS: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r";\s*(?:new\s+|(?:const|let|return|throw|var)\s+|[A-Za-z_$]\w*\s*[.(])").unwrap()
});
static COMMENTED_DECLARATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:const|let|var)\b.*;?\s*$").unwrap());
static OBJECT_PROPERTY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_$]\w*\s*:").unwrap());
static PYTHON_FROM_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*from\s+\.?(?P<name>[A-Za-z_]\w*)\s+import\b").unwrap());
static PYTHON_DIRECT_IMPORT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*import\s+(?P<names>[^#;]+)").unwrap());
static PLACEHOLDER_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:export\s+|public\s+)?(?:class|interface|enum|struct|def|function|fn|proc|func|void|var|let|const|final|[A-Z][\w$<>,?\[\].]*)\s+(?P<name>[A-Za-z_$][\w$]*)").unwrap()
});
static PLACEHOLDER_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i-u:asdf|bar|baz|dummy|foo|stuff|thing|whatever)").unwrap());
static TRAILING_DIGITS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\d+$").unwrap());
static EXPOSED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\b(?:export|public)\b").unwrap());
static PYTHON_MAIN_GUARD_MASKED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^if\s+__name__\s*==\s*:\s*$").unwrap());
static ORCHESTRATOR_NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:main|bootstrap|migrate|transaction)\b").unwrap());
static BOUNDARIES: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("persistence", Regex::new(r"(?i)\b(?:repository|database|db)\s*\.\s*\w+\s*\(|\b(?:connection|transaction)\s*\.\s*(?:execute|query|insert|update|delete)\s*\(|\bexecuteSql\s*\(").unwrap()),
        ("network", Regex::new(r"(?i)\b(?:https?\s*\.|fetch\s*\(|request\s*\(|client\s*\.\s*(?:get|post|put|send)\s*\()").unwrap()),
        ("filesystem", Regex::new(r"\b(?:File|Directory)\s*\(|\b(?:readAs|writeAs|openSync|readFile|writeFile)\s*\(").unwrap()),
        ("process", Regex::new(r"\bProcess\s*\.\s*(?:run|start)\s*\(|\b(?:child_process|subprocess)\s*\.\s*(?:exec|spawn|run|Popen|call|check_call|check_output)\s*\(|\b(?:std::process::)?Command::new\s*\(").unwrap()),
        ("telemetry", Regex::new(r"(?i)\b(?:analytics|telemetry|metrics|track|logger?)\s*\.").unwrap()),
        ("navigation", Regex::new(r"(?i)\b(?:Navigator\s*\.|(?:redirect|navigate)\s*\()").unwrap()),
    ]
});
static NAMED_POLICY_CONSTANT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:pub(?:\([^)]*\))?|export|public|private|protected|static|final)\s+)*(?:const|static|final)\s+(?:[A-Za-z_][\w:<>]*\s+)?[A-Z][A-Z0-9_]*\s*(?::[^=]+)?=").unwrap()
});
static POLICY_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:\b(?:(?P<named_comparison>capacity|limit|max|min|retries|retry|threshold|timeout)\b|(?P<comparison>(?:attempts?|capacity|complexity|count|depth|files?|height|limit|lines?|max|min|retries|retry|score|size|threshold|timeout|width)\w*)|(?P<named_only>Duration(?:::[A-Za-z_]\w*)?)\b)|(?P<literal>-?\b\d+(?:\.\d+)?\b))").unwrap()
});
static PUBLIC_API: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:export\s+|public\s+|abstract\s+interface\s+class\s+|class\s+[A-Z])")
        .unwrap()
});
static FUNCTION_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:(?:public|private|protected|internal|static|final|async|export)\s+)*(?:[A-Za-z_$][\w$<>,?\[\].]*\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*\([^;]*\)\s*(?:async\s*)?(?:=>|\{)").unwrap()
});
static COMPLEXITY_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:if|for|while|case|catch)\b|&&|\|\||\?").unwrap());
static TEST_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(^|/)(?:test|tests|spec|specs|__tests__)(/|$)|(?:_test|\.test|\.spec)\.")
        .unwrap()
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reports_all_clean_code_rules_in_repository_order() {
        let sources = sources(&[
            ("lib/account.dart", "class Account {\n  int balance = 0;\n}"),
            ("lib/comment.dart", "// final result = legacy.load();"),
            ("lib/download.dart", "if (size >= 30) stop();"),
            (
                "lib/registration.dart",
                "void registerUser() {\n  validate();\n  database.save(user);\n  client.post(request);\n  File('audit').writeAsString(event);\n  normalize();\n  updateCache();\n  notifyUser();\n  finish();\n}",
            ),
            (
                "lib/decision.dart",
                "void decide() {\n  if (a) act();\n  if (b) act();\n  if (c) act();\n  if (d) act();\n  if (e) act();\n  if (f) act();\n  if (g) act();\n  if (h) act();\n  if (i) act();\n}",
            ),
            ("lib/upload.dart", "if (size > 30) reject();"),
            ("src/api.ts", "export class Foo {}"),
            ("lib/services/PaymentService.dart", ""),
            ("lib/services/audit_service.dart", ""),
            ("lib/services/cache_service.dart", ""),
            ("lib/services/mail_service.dart", ""),
            ("lib/services/order_service.dart", ""),
            ("lib/services/user_service.dart", ""),
        ]);
        let base = self::sources(&[("lib/decision.dart", "void decide() { act(); }")]);
        let changed = set(&["lib/account.dart"]);
        let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
        let findings = analyze(&context);

        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.code.as_str(),
                    finding.severity.as_str(),
                    finding.path.as_str(),
                    finding.line,
                    finding.end_line,
                    finding.confidence.as_str(),
                ))
                .collect::<Vec<_>>(),
            vec![
                (
                    "public-mutable-state",
                    "info",
                    "lib/account.dart",
                    2,
                    0,
                    "high",
                ),
                (
                    "commented-out-code",
                    "info",
                    "lib/comment.dart",
                    1,
                    0,
                    "high",
                ),
                ("placeholder-identifier", "info", "src/api.ts", 1, 0, "high",),
                (
                    "mixed-boundary-responsibility",
                    "info",
                    "lib/registration.dart",
                    1,
                    0,
                    "medium",
                ),
                (
                    "repeated-policy-literal",
                    "info",
                    "lib/download.dart",
                    1,
                    0,
                    "medium",
                ),
                (
                    "inconsistent-peer-file-naming",
                    "info",
                    "lib/services/PaymentService.dart",
                    1,
                    0,
                    "high",
                ),
                (
                    "changed-public-api-without-test",
                    "info",
                    "lib/account.dart",
                    1,
                    0,
                    "medium",
                ),
                (
                    "changed-complexity-regression",
                    "info",
                    "lib/decision.dart",
                    1,
                    0,
                    "high",
                ),
            ]
        );
        assert_eq!(
            findings[0].message,
            "public mutable field `balance` exposes writable state"
        );
        assert_eq!(
            findings[3].message,
            "registerUser directly coordinates persistence, network, filesystem boundaries"
        );
        assert_eq!(
            findings[4].message,
            "policy literal `30` for `size` appears 2 times without a shared name"
        );
        assert_eq!(
            findings[4].related_files,
            vec!["lib/upload.dart".to_owned()]
        );
        assert_eq!(
            findings[7].message,
            "decide complexity increased from 1 to 10"
        );
    }

    #[test]
    fn mixed_boundary_ignores_control_blocks_and_regex_exec_calls() {
        let sources = sources(&[(
            "src/plugin.ts",
            "export async function main(source: string) {\n\
  if (source.length > 0) {\n\
    readFile(source);\n\
    logger.warn(source);\n\
    fetch(source);\n\
  }\n\
}\n\
export function handler(source: string) {\n\
  const matcher = /asset/g;\n\
  matcher.exec(source);\n\
  readFile(source);\n\
  logger.warn(source);\n\
  return source;\n\
}",
        )]);
        let context = unchanged(&sources);

        assert!(mixed_boundary_responsibilities(&context).is_empty());
    }

    #[test]
    fn accepts_hidden_final_and_constructor_state() {
        let sources = sources(&[
            (
                "lib/account.dart",
                "class Account {\n  int balance = 0;\n  final String id = 'stable';\n  int _cached = 0;\n  bool operator ==(Object other) => identical(this, other);\n}\nclass _Scanner {\n  int offset = 0;\n}",
            ),
            (
                "src/User.java",
                "public class User {\n public String name;\n public String displayName;\n public final String id = \"stable\";\n private static class Hidden {\n  public String leaked;\n }\n}\nclass MutablePair {\n public Object left;\n public Object right;\n}\npublic class ServerOptions {\n public String host;\n public int port;\n}\npublic class CliAction {\n @Argument(required = true)\n @SuppressWarnings(\"compatibility\")\n public String input;\n}",
            ),
            (
                "src/session.ts",
                "class Session {\n token: string = '';\n readonly id: string = '';\n private secret: string = '';\n constructor(\n   kind: string,\n   options: { message?: string } = {}\n ) {}\n}",
            ),
            (
                "src/Signals.cs",
                "public partial class Signals\n{\n public int Mutable;\n public int AlsoMutable;\n public int Derived => Mutable;\n public event Action Changed;\n public static bool operator ==(Signals left, Signals right) => true;\n private class Hidden\n {\n  public int Leaked;\n }\n}\ninternal struct Native\n{\n public IntPtr Handle;\n}",
            ),
            (
                "src/imports.js",
                "/** A class of analyzer dependencies. */\nconst first = require('./first'),\n  CodePath = require('./code-path');",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = public_mutable_state(&context);

        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.message.as_str())
                .collect::<Vec<_>>(),
            vec![
                "public mutable field `balance` exposes writable state",
                "public mutable field `Mutable` exposes writable state",
                "public mutable field `name` exposes writable state",
                "public mutable field `token` exposes writable state",
            ]
        );
    }

    #[test]
    fn ignores_comment_delimiters_when_tracking_script_class_scope() {
        let sources = sources(&[(
            "src/factory.ts",
            "abstract class Base {\n\
  // Historical syntax: {)\n\
}\n\
const factory = <T extends typeof Base>(\n\
  value: T,\n\
  params: Options = {\n\
    message: value.name,\n\
  }\n\
) => build(value, params);\n",
        )]);
        let context = unchanged(&sources);

        assert!(public_mutable_state(&context).is_empty());
    }

    #[test]
    fn reports_only_exported_script_state_and_excludes_behavior_aliases_and_enum_members() {
        let sources = sources(&[(
            "src/models.ts",
            "import { dependency } from './dependency';\n\
class InternalPath {\n\
  parent: object;\n\
}\n\
export class PublicStatus {\n\
  value: string = '';\n\
}\n\
export class MethodAliases {\n\
  min = this.gte;\n\
  gte() {}\n\
}\n\
export enum Kind {\n\
  First = 'first',\n\
  Second = 'second'\n\
}\n",
        )]);
        let context = unchanged(&sources);

        assert_eq!(
            public_mutable_state(&context)
                .into_iter()
                .map(|finding| finding.message)
                .collect::<Vec<_>>(),
            ["public mutable field `value` exposes writable state"]
        );
    }

    #[test]
    fn accepts_decorator_managed_reactive_script_state() {
        let sources = sources(&[(
            "src/component.ts",
            "export class CounterElement extends HTMLElement {\n\
  @property({ type: Number })\n\
  count = 0\n\
  @state()\n\
  privateStatus = 'idle'\n\
}\n",
        )]);
        let context = unchanged(&sources);

        assert!(public_mutable_state(&context).is_empty());
    }

    #[test]
    fn accepts_conventional_error_contract_fields_but_not_domain_state() {
        let sources = sources(&[(
            "src/errors.ts",
            "export interface SerializedError {}\n\
export class TaskAbortError implements SerializedError {\n\
  name = 'TaskAbortError';\n\
  message: string;\n\
  code?: string;\n\
}\n\
export class Account {\n\
  name = '';\n\
}\n",
        )]);
        let context = unchanged(&sources);

        assert_eq!(
            public_mutable_state(&context)
                .into_iter()
                .map(|finding| finding.message)
                .collect::<Vec<_>>(),
            ["public mutable field `name` exposes writable state"]
        );
    }

    #[test]
    fn accepts_frozen_script_instances_and_ignores_generic_type_arguments() {
        let sources = sources(&[
            (
                "src/frozen.js",
                "class FileContext {\n\
  cwd;\n\
  constructor() {\n\
    Object.freeze(this);\n\
  }\n\
}\n\
exports.FileContext = FileContext;\n",
            ),
            (
                "src/source-code.ts",
                "export class SourceCode implements TextSourceCode<{\n\
  LangOptions: LanguageOptions;\n\
  RootNode: Node;\n\
}> {\n\
  mutable: string;\n\
}\n",
            ),
        ]);
        let context = unchanged(&sources);

        assert_eq!(
            public_mutable_state(&context)
                .into_iter()
                .map(|finding| finding.message)
                .collect::<Vec<_>>(),
            ["public mutable field `mutable` exposes writable state"]
        );
    }

    #[test]
    fn tracks_nested_and_split_generic_headers_before_script_class_fields() {
        let sources = sources(&[
            (
                "src/split.ts",
                "export class PublicBox<\n  T\n>\n{\n  value: T;\n}\n",
            ),
            (
                "src/nested.ts",
                "export class NestedBox<\n  T extends Box<Item> & {\n    headerOnly: string;\n  }\n>\n{\n  actual: T;\n}\n",
            ),
            (
                "src/function-type.ts",
                "export class FunctionBox<\n  T extends Box<\n    () => {\n      readonly signatureOnly: string;\n    }\n  >\n>\n{\n  actual: number;\n}\n",
            ),
            (
                "src/header-only.ts",
                "export class HeaderOnly<\n  T extends Box<Item> & {\n    headerOnly: string;\n  }\n>\n{\n  readonly value: T;\n}\n",
            ),
            (
                "src/internal.ts",
                "export {};\nclass InternalBox<\n  T\n>\n{\n  value: T;\n}\n",
            ),
        ]);
        let context = unchanged(&sources);

        assert_eq!(
            public_mutable_state(&context)
                .into_iter()
                .map(|finding| (finding.path, finding.line))
                .collect::<Vec<_>>(),
            [
                ("src/function-type.ts".to_owned(), 9),
                ("src/nested.ts".to_owned(), 7),
                ("src/split.ts".to_owned(), 5),
            ]
        );
    }

    #[test]
    fn closes_factory_defined_script_classes_before_module_expressions() {
        let sources = sources(&[(
            "src/error.ts",
            "export class CommandError extends Schema.TaggedError<CommandError>()(\n\
  'CommandError',\n\
  { message: Schema.String },\n\
) {}\n\
const platformName = (platform: string) => platform;\n\
const predicate = () =>\n\
  true;\n",
        )]);
        let context = unchanged(&sources);

        assert!(public_mutable_state(&context).is_empty());
    }

    #[test]
    fn sharing_comment_scans_preserves_narration_and_skips_literal_examples() {
        let sources = sources(&[
            (
                "lib/service.dart",
                "// final result = legacy.load();\n// First, we load the cache.\nloadCache();",
            ),
            (
                "lib/example.dart",
                "final sample = '''\n// Now we load the cache.\n''';",
            ),
        ]);
        let context = unchanged(&sources);
        let expected = crate::generated_code_risks::analyze(&context);
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].code, "narrating-implementation-comment");
        assert_eq!(expected[0].line, 2);
        assert!(context.comment_cache("lib/service.dart").get().is_none());
        assert_eq!(commented_out_code(&context).len(), 1);
        assert!(context.comment_cache("lib/service.dart").get().is_some());
        assert_eq!(crate::generated_code_risks::analyze(&context), expected);
        assert!(context.comment_cache("lib/example.dart").get().is_none());
    }

    #[test]
    fn distinguishes_disabled_code_from_prose_and_documented_examples() {
        let sources = sources(&[
            (
                "lib/service.dart",
                "// final result = legacy.load();\n// Keep this ordering because the server requires it.\n// Example: call load before save.\n// finish(value);",
            ),
            (
                "src/generator.py",
                "# return legacy();\n# ContentType.toString already handles this;",
            ),
            (
                "middleware/example.go",
                "// A route may look like:\n\
// r.Get(\"/long\", handler)\n\
const route = true\n\
// e.g. foo.a = 0;\n\
const assignment = true\n\
// P[m, n] \\approx 1 - e^{-m^2/2n}\n\
const probability = true\n\
// run();\n\
// Here's a snippet for generated output:",
            ),
            (
                "src/visitor.js",
                "return {\n\
// var {x} = value;\n\
ObjectPattern: checkPattern,\n\
// var value = {x: 'y'}\n\
ObjectExpression: checkObject,\n\
}\n\
if (ready ||\n\
// new (a().b)(); new (a.b().c)();\n\
fallback) run();",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = commented_out_code(&context);

        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![("lib/service.dart", 1), ("src/generator.py", 1)]
        );
    }

    #[test]
    fn groups_commented_code_per_file() {
        let sources = sources(&[(
            "src/legacy.cs",
            "// var first = legacy.Load();\n\
             // first.Run();\n\
             int active = 1;\n\
             // return legacy.Save();",
        )]);
        let context = unchanged(&sources);

        assert_eq!(
            commented_out_code(&context)
                .into_iter()
                .map(|finding| finding.line)
                .collect::<Vec<_>>(),
            vec![1]
        );
    }

    #[test]
    fn finds_disabled_code_after_literal_and_documentation_candidates() {
        let sources = sources(&[
            (
                "src/scanner.py",
                "text = '''\n# return phantom();\n'''\n# return legacy();",
            ),
            (
                "src/scanner.rs",
                "/// return documented();\npub fn documented() {}\n// return legacy();",
            ),
        ]);
        let context = unchanged(&sources);

        assert_eq!(
            commented_out_code(&context)
                .into_iter()
                .map(|finding| (finding.path, finding.line))
                .collect::<Vec<_>>(),
            [
                ("src/scanner.py".to_owned(), 4),
                ("src/scanner.rs".to_owned(), 3)
            ]
        );
    }

    #[test]
    fn requires_placeholder_exposure_or_repeated_use() {
        let sources = sources(&[(
            "src/api.ts",
            "/// pub struct Foo {}\n/** public class Bar {} */\nexport class Foo {}\n\
function small() { let dummy = make(); return dummy + dummy; }\n\
function broad() {\n\
  let dummy = make();\n\
  prepare();\n\
  validate();\n\
  transform();\n\
  persist();\n\
  notify();\n\
  audit();\n\
  return dummy + dummy;\n\
}",
        )]);
        let context = unchanged(&sources);
        let findings = placeholder_identifiers(&context);

        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("placeholder-identifier", "src/api.ts", 3),
                ("placeholder-identifier", "src/api.ts", 6),
            ]
        );
    }

    #[test]
    fn preserves_placeholder_case_unicode_suffixes_and_non_candidate_scope_transitions() {
        let sources = sources(&[(
            "src/identifiers.ts",
            "function settled() {\r\n  const unrelated = input;\r\n}\r\n\
const FoO٤٥ = input;\r\nclass BaR12 {}\r\nconst football = input;\r\n\
const DUMMY2Model = input;\r\n// const baz = input;\r\n\
const text = 'const stuff = input;';\r\n",
        )]);
        let context = unchanged(&sources);
        let findings = placeholder_identifiers(&context);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (finding.code.as_str(), finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("placeholder-identifier", "src/identifiers.ts", 4),
                ("placeholder-identifier", "src/identifiers.ts", 5),
            ]
        );
    }

    #[test]
    fn ignores_placeholder_identifiers_in_python_main_demos() {
        let sources = sources(&[
            (
                "src/repr.py",
                "if __name__ == \"__main__\":\n    class Foo:\n        pass\n    foo = Foo()\n    print(foo)\n\nclass Bar:\n    pass\nbar = Bar()\nprint(Bar)\n",
            ),
            (
                "src/nested.py",
                r#"if ready:
    if __name__ == "__main__":
        if enabled:
            if __name__ == "__main__":
                class Foo:
                    pass
                first = Foo()

# A comment does not end the guarded demo.
                prepare()
                process()
                finish()
                second = Foo()
        class Bar:
            pass
        first = Bar()

# The outer main guard still contains this declaration.
        prepare()
        process()
        finish()
        second = Bar()
class Dummy:
    pass
"#,
            ),
            (
                "src/repeated.py",
                r#"example = 'if __name__ == "__main__":'
class Foo:
    pass
if __name__ == "__main__":
    class Bar:
        pass
    first = Bar()

    prepare()
    process()
    finish()
    second = Bar()
class Baz:
    pass
if __name__ == "__main__":
    class Dummy:
        pass
    first = Dummy()

    prepare()
    process()
    finish()
    second = Dummy()
"#,
            ),
        ]);
        let context = unchanged(&sources);

        assert_eq!(
            placeholder_identifiers(&context)
                .iter()
                .map(|finding| (finding.path.as_str(), finding.line))
                .collect::<Vec<_>>(),
            vec![
                ("src/nested.py", 23),
                ("src/repeated.py", 2),
                ("src/repeated.py", 13),
                ("src/repr.py", 7),
            ]
        );
    }

    #[test]
    fn separates_policy_concepts_and_ignores_tests_and_common_literals() {
        let sources = sources(&[
            ("lib/a.dart", "if (size > 30) reject();"),
            ("lib/b.dart", "if (size >= 30) stop();"),
            ("lib/c.dart", "if (width > 30) wrap();"),
            ("lib/d.dart", "if (count > 30) count();"),
            ("lib/e.dart", "if (size > 10) allow();"),
            ("test/a_test.dart", "if (size > 30) test();"),
        ]);
        let context = unchanged(&sources);
        let findings = repeated_policy_literals(&context);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "lib/a.dart");
        assert_eq!(findings[0].related_files, vec!["lib/b.dart".to_owned()]);
    }

    #[test]
    fn policy_literals_do_not_read_numeric_type_suffixes() {
        let sources = sources(&[
            (
                "src/a.rs",
                "let duration = value.parse::<f64>();\nlet retries = value.parse::<u64>();",
            ),
            (
                "src/b.rs",
                "let duration = other.parse::<f64>();\nlet retries = other.parse::<u64>();",
            ),
        ]);
        let context = unchanged(&sources);

        assert!(repeated_policy_literals(&context).is_empty());
    }

    #[test]
    fn ignores_digits_embedded_in_duration_factories_and_policy_identifiers() {
        let sources = sources(&[
            (
                "src/a.rs",
                "fn secs(duration: f32) -> Duration {\n    Duration::from_secs_f32(duration)\n}\nfn limits(config: Config) {\n    let timeout = config.max32;\n    let retries = config.capacity64;\n}",
            ),
            (
                "src/b.rs",
                "fn secs(duration: f64) -> Duration {\n    Duration::from_secs_f64(duration)\n}\nfn limits(config: Config) {\n    let timeout = config.max32;\n    let retries = config.capacity64;\n}",
            ),
        ]);
        let context = unchanged(&sources);

        assert!(repeated_policy_literals(&context).is_empty());
    }

    #[test]
    fn ignores_common_policy_sentinels_and_unit_conversions() {
        let sources = sources(&[
            (
                "lib/a.py",
                "value = max(0.0, value)\nmegabytes = limit / 1024",
            ),
            (
                "lib/b.py",
                "value = max(0.0, value)\nkilobytes = size // 1024",
            ),
        ]);
        let context = unchanged(&sources);

        assert!(repeated_policy_literals(&context).is_empty());
    }

    #[test]
    fn scopes_policy_repetition_and_ignores_python_comments_and_clamp_functions() {
        let sources = sources(&[
            ("api/a.py", "# timeout can consume 50% of the request"),
            ("api/b.py", "# timeout can consume 50% of the response"),
            ("first/settings.py", "if timeout > 30: stop()"),
            ("second/settings.py", "if timeout > 30: stop()"),
            ("math/a.py", "value = min(32, value)"),
            ("math/b.py", "value = min(32, value)"),
        ]);
        let context = unchanged(&sources);

        assert!(repeated_policy_literals(&context).is_empty());
    }

    #[test]
    fn skips_incomplete_policy_declarations_without_changing_valid_findings() {
        let sources = sources(&[
            (
                "lib/a.dart",
                "const timeout =;\nif (size >) reject();\nif (size > 30) reject();",
            ),
            ("lib/b.dart", "if (size >= 30) stop();"),
        ]);
        let context = unchanged(&sources);
        let findings = repeated_policy_literals(&context);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "lib/a.dart");
        assert_eq!(findings[0].line, 3);
        assert_eq!(
            findings[0].message,
            "policy literal `30` for `size` appears 2 times without a shared name"
        );
        assert_eq!(findings[0].related_files, vec!["lib/b.dart".to_owned()]);
    }

    #[test]
    fn preserves_policy_order_when_named_and_comparison_syntax_overlap() {
        let sources = sources(&[
            (
                "lib/a.dart",
                "const timeout = size > 30; if (width > 40) wrap();",
            ),
            (
                "lib/b.dart",
                "const timeout = size > 30; if (width > 40) wrap();",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = repeated_policy_literals(&context);

        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.message.as_str())
                .collect::<Vec<_>>(),
            vec![
                "policy literal `30` for `size` appears 2 times without a shared name",
                "policy literal `40` for `width` appears 2 times without a shared name",
                "policy literal `30` for `timeout` appears 2 times without a shared name",
            ]
        );
    }

    #[test]
    fn preserves_unicode_policy_literals_and_comment_boundaries() {
        let source = "Duration::from_secs(٤٥);\n\
if (size > ٣٠) reject();\n\
if (width > /* threshold 50 */ 60) reject();\n\
if (height > 70) reject(); // timeout = 80\n";
        let sources = sources(&[("src/a.rs", source)]);
        let context = unchanged(&sources);
        let literals = collect_policy_literals(&context);

        assert_eq!(
            literals
                .iter()
                .map(|literal| (literal.concept, literal.literal, literal.line))
                .collect::<Vec<_>>(),
            vec![
                ("Duration::from_secs", "٤٥", 1),
                ("size", "٣٠", 2),
                ("width", "60", 3),
                ("height", "70", 4),
            ]
        );
    }

    #[test]
    fn accepts_role_based_naming_outliers() {
        let sources = sources(&[
            ("lib/services/audit_service.dart", ""),
            ("lib/services/cache_service.dart", ""),
            ("lib/services/mail_service.dart", ""),
            ("lib/services/order_service.dart", ""),
            ("lib/services/user_service.dart", ""),
            ("lib/services/rules.dart", ""),
        ]);
        let context = unchanged(&sources);
        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn accepts_compound_separator_name_among_single_word_peers() {
        let sources = sources(&[
            ("src/commands/cache.rs", ""),
            ("src/commands/config.rs", ""),
            ("src/commands/fix.rs", ""),
            ("src/commands/graph.rs", ""),
            ("src/commands/rules.rs", ""),
            ("src/commands/repository_view.rs", ""),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn accepts_standard_java_metadata_file_names() {
        let sources = sources(&[
            ("src/main/java/example/Alpha.java", ""),
            ("src/main/java/example/Bravo.java", ""),
            ("src/main/java/example/Charlie.java", ""),
            ("src/main/java/example/Delta.java", ""),
            ("src/main/java/example/Echo.java", ""),
            ("src/main/java/example/package-info.java", ""),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn accepts_compound_pascal_name_among_pascal_peers() {
        let sources = sources(&[
            ("src/Parser.cs", ""),
            ("src/Lexer.cs", ""),
            ("src/Token.cs", ""),
            ("src/Syntax.cs", ""),
            ("src/Trivia.cs", ""),
            ("src/Parser_Async.cs", ""),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn accepts_single_word_names_in_lowercase_naming_families() {
        let sources = sources(&[
            ("src/errorMap.ts", ""),
            ("src/issueCode.ts", ""),
            ("src/objectUtil.ts", ""),
            ("src/parseInput.ts", ""),
            ("src/typeAlias.ts", ""),
            ("src/util.ts", ""),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn accepts_pascal_case_files_named_after_their_exported_symbol() {
        let sources = sources(&[
            ("src/errors/abortError.ts", ""),
            ("src/errors/apiError.ts", ""),
            ("src/errors/httpError.ts", ""),
            ("src/errors/queryError.ts", ""),
            ("src/errors/stateError.ts", ""),
            (
                "src/errors/HandledError.ts",
                "export class HandledError extends Error {}",
            ),
            ("src/react/apiContext.tsx", ""),
            ("src/react/buildHooks.tsx", ""),
            ("src/react/createApi.tsx", ""),
            ("src/react/moduleName.tsx", ""),
            ("src/react/useQuery.tsx", ""),
            (
                "src/react/ApiProvider.tsx",
                "export function ApiProvider() { return null; }",
            ),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }

    #[test]
    fn peer_naming_accepts_imported_component_tests_but_reports_unrelated_outliers() {
        let mut sources = sources(&[
            ("src/selection/inspectorChoices.test.ts", ""),
            ("src/selection/inspectorChoices.ts", ""),
            ("src/selection/inspectorState.ts", ""),
            ("src/selection/selectionActions.ts", ""),
            ("src/selection/selectionEvents.ts", ""),
            (
                "src/selection/SelectionInspector.svelte",
                "<div>Selection</div>",
            ),
            (
                "src/selection/SelectionInspector.component.test.ts",
                "import SelectionInspector from './SelectionInspector.svelte';",
            ),
            ("src/selection/UnrelatedInspector.component.test.ts", ""),
        ]);
        for name in [
            "auditView",
            "cacheView",
            "detailView",
            "eventView",
            "filterView",
        ] {
            sources.insert(format!("src/selection/{name}.svelte"), String::new());
            sources.insert(
                format!("src/selection/{name}.component.test.ts"),
                format!("import Component from './{name}.svelte';"),
            );
        }
        let context = unchanged(&sources);
        let findings = inconsistent_peer_file_naming(&context);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "inconsistent-peer-file-naming");
        assert_eq!(
            findings[0].path,
            "src/selection/UnrelatedInspector.component.test.ts"
        );
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].confidence, "high");
        assert_eq!(
            findings[0].related_files,
            [
                "src/selection/inspectorChoices.test.ts",
                "src/selection/inspectorChoices.ts",
                "src/selection/inspectorState.ts",
            ]
        );
    }

    #[test]
    fn peer_naming_requires_a_real_matching_component_test_import() {
        for (test_name, test_source, counterpart, counterpart_source) in [
            (
                "SelectionInspector.component.test.ts",
                "import SelectionInspector from './SelectionInspector.svelte';",
                "OtherInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "import SelectionInspector from './selectionInspector.svelte';",
                "selectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "import OtherInspector from './OtherInspector.svelte';",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "const componentName = 'SelectionInspector';",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "/*\nimport SelectionInspector from './SelectionInspector.svelte';\n*/",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "const example = `\nimport SelectionInspector from './SelectionInspector.svelte';\n`;",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.test.ts",
                "import { SelectionInspector } from './SelectionInspector.ts';",
                "SelectionInspector.ts",
                "export class SelectionInspector {}",
            ),
            (
                "SelectionInspector.component.ts",
                "import SelectionInspector from './SelectionInspector.svelte';",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.test.tsx",
                "import SelectionInspector from './SelectionInspector.tsx';",
                "OtherInspector.svelte",
                "",
            ),
            (
                "Selection_inspector.component.test.ts",
                "import SelectionInspector from './SelectionInspector.svelte';",
                "SelectionInspector.svelte",
                "",
            ),
        ] {
            let mut sources = sources(&[
                ("src/inspectorChoices.test.ts", ""),
                ("src/inspectorChoices.ts", ""),
                ("src/inspectorState.ts", ""),
                ("src/selectionActions.ts", ""),
                ("src/selectionEvents.ts", ""),
            ]);
            let test_path = format!("src/{test_name}");
            sources.insert(test_path.clone(), test_source.to_owned());
            sources.insert(format!("src/{counterpart}"), counterpart_source.to_owned());
            let context = unchanged(&sources);
            let findings = inconsistent_peer_file_naming(&context);

            assert_eq!(findings.len(), 1, "{test_name}: {test_source}");
            assert_eq!(findings[0].path, test_path);
            assert_eq!(findings[0].confidence, "high");
        }
    }

    #[test]
    fn peer_naming_accepts_proven_test_contracts_across_styles_and_source_roles() {
        for (test_name, test_source, counterpart, counterpart_source) in [
            (
                "SelectionInspector.test.ts",
                "import SelectionInspector from './SelectionInspector.svelte';",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.component.spec.js",
                "import SelectionInspector from './SelectionInspector.svelte';",
                "SelectionInspector.svelte",
                "",
            ),
            (
                "SelectionInspector.test.tsx",
                "import SelectionInspector from './SelectionInspector.tsx';",
                "SelectionInspector.tsx",
                "export default function SelectionInspector() { return null; }",
            ),
            (
                "SelectionInspector.spec.jsx",
                "import SelectionInspector from './SelectionInspector.jsx';",
                "SelectionInspector.jsx",
                "export default function SelectionInspector() { return null; }",
            ),
            (
                "SelectionInspector.spec.ts",
                "import {\n  SelectionInspector,\n} from './SelectionInspector.ts';",
                "SelectionInspector.ts",
                "export class SelectionInspector {}",
            ),
            (
                "selection_inspector.test.ts",
                "import { selection_inspector } from './selection_inspector.ts';",
                "selection_inspector.ts",
                "export function selection_inspector() {}",
            ),
        ] {
            let mut sources = sources(&[
                ("src/inspectorChoices.test.ts", ""),
                ("src/inspectorChoices.ts", ""),
                ("src/inspectorState.ts", ""),
                ("src/selectionActions.ts", ""),
                ("src/selectionEvents.ts", ""),
            ]);
            sources.insert(format!("src/{test_name}"), test_source.to_owned());
            sources.insert(format!("src/{counterpart}"), counterpart_source.to_owned());
            let context = unchanged(&sources);

            assert!(
                inconsistent_peer_file_naming(&context).is_empty(),
                "{test_name}: {test_source}"
            );
        }
    }

    #[test]
    fn peer_naming_recognizes_feature_component_tests_without_hiding_unrelated_outliers() {
        for (test_name, import, counterpart, exempt) in [
            (
                "FeatureGeometry.component.test.ts",
                "../components/ActualPanel.svelte",
                "src/components/ActualPanel.svelte",
                true,
            ),
            (
                "FeatureChoices.component.test.ts",
                "./ActualPanel.svelte",
                "src/views/ActualPanel.svelte",
                true,
            ),
            (
                "UnrelatedFeature.test.ts",
                "../components/ActualPanel.svelte",
                "src/components/ActualPanel.svelte",
                false,
            ),
            (
                "FeatureGeometry.component.test.ts",
                "./actualPanel.svelte",
                "src/views/actualPanel.svelte",
                false,
            ),
            (
                "FeatureGeometry.component.test.ts",
                "@/components/ActualPanel.svelte",
                "src/components/ActualPanel.svelte",
                false,
            ),
            (
                "FeatureGeometry.component.test.ts",
                "../../../src/components/ActualPanel.svelte",
                "src/components/ActualPanel.svelte",
                false,
            ),
        ] {
            let mut sources = sources(&[
                ("src/views/inspectorChoices.test.ts", ""),
                ("src/views/inspectorChoices.ts", ""),
                ("src/views/inspectorState.ts", ""),
                ("src/views/selectionActions.ts", ""),
                ("src/views/selectionEvents.ts", ""),
            ]);
            let test_path = format!("src/views/{test_name}");
            sources.insert(test_path.clone(), format!("import Panel from '{import}';"));
            sources.insert(counterpart.to_owned(), "<div>Panel</div>".to_owned());
            let context = unchanged(&sources);
            let reported = inconsistent_peer_file_naming(&context)
                .into_iter()
                .map(|finding| finding.path)
                .collect::<Vec<_>>();
            let expected = if exempt { Vec::new() } else { vec![test_path] };
            assert_eq!(reported, expected, "{test_name}: {import}");
        }
    }

    #[test]
    fn compares_peer_file_names_within_the_same_role() {
        let sources = sources(&[
            (
                "src/services/AccountService.ts",
                "export class AccountService {}",
            ),
            (
                "src/services/CacheService.ts",
                "export class CacheService {}",
            ),
            ("src/services/MailService.ts", "export class MailService {}"),
            (
                "src/services/OrderService.ts",
                "export class OrderService {}",
            ),
            ("src/services/UserService.ts", "export class UserService {}"),
            (
                "src/services/chromiumLocalStorage.ts",
                "export const storage = {};",
            ),
            ("src/utils/parseInput.ts", ""),
            ("src/utils/readConfig.ts", ""),
            ("src/utils/resolvePath.ts", ""),
            ("src/utils/writeOutput.ts", ""),
            ("src/utils/formatValue.ts", ""),
            ("src/utils/cloud-drafts.ts", ""),
        ]);
        let context = unchanged(&sources);

        assert_eq!(
            inconsistent_peer_file_naming(&context)
                .into_iter()
                .map(|finding| finding.path)
                .collect::<Vec<_>>(),
            ["src/utils/cloud-drafts.ts"]
        );
    }

    #[test]
    fn separates_native_headers_and_localized_java_resources_from_source_peers() {
        let sources = sources(&[
            ("native/Alpha.c", ""),
            ("native/Bravo.c", ""),
            ("native/Charlie.c", ""),
            ("native/Delta.c", ""),
            ("native/Echo.c", ""),
            ("native/shared_api.h", ""),
            ("resources/Message_de.java", ""),
            ("resources/Message_fr.java", ""),
            ("resources/Message_sv.java", ""),
            ("resources/Message_es.java", ""),
            ("resources/Message_it.java", ""),
            ("resources/Message.java", ""),
        ]);
        let context = unchanged(&sources);

        assert!(inconsistent_peer_file_naming(&context).is_empty());
    }
    #[test]
    fn changed_public_api_accepts_a_concept_related_changed_test() {
        let sources = sources(&[(
            "lib/user_service.dart",
            "class UserService { void save() {} }",
        )]);
        let base = BTreeMap::new();
        let uncovered_paths = set(&["lib/user_service.dart"]);
        let uncovered = SourceAnalysisContext::new(&sources, &base, &uncovered_paths, true);
        assert_eq!(changed_public_api_without_test(&uncovered).len(), 1);

        let covered_paths = set(&["lib/user_service.dart", "test/user_service_test.dart"]);
        let covered = SourceAnalysisContext::new(&sources, &base, &covered_paths, true);
        assert!(changed_public_api_without_test(&covered).is_empty());
    }

    #[test]
    fn complexity_regression_requires_a_large_threshold_crossing() {
        let sources = sources(&[
            (
                "lib/large.dart",
                "void decide() {\nif(a){}\nif(b){}\nif(c){}\nif(d){}\nif(e){}\nif(f){}\nif(g){}\nif(h){}\nif(i){}\n}",
            ),
            (
                "lib/small.dart",
                "void choose() {\nif(a){}\nif(b){}\nif(c){}\n}",
            ),
        ]);
        let base = self::sources(&[
            ("lib/large.dart", "void decide() { act(); }"),
            ("lib/small.dart", "void choose() { act(); }"),
        ]);
        let changed = BTreeSet::new();
        let context = SourceAnalysisContext::new(&sources, &base, &changed, true);

        let findings = changed_complexity_regressions(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "lib/large.dart");
    }

    #[test]
    fn recognizes_documented_samples_and_prose_without_hiding_disabled_calls() {
        let sources = sources(&[
            (
                "src/fenced.rs",
                "// Usage of the accumulator:\n// ```rust\n// let sum = accumulate();\n// sum.finish();\n// ```\nfn active() {}",
            ),
            (
                "src/asn1.rs",
                "// PrivateKeyInfo ::= SEQUENCE {\n// attributes [0] IMPLICIT Attributes OPTIONAL }\nfn active() {}",
            ),
            (
                "src/prose.py",
                "# Single-flight lease: compilation is shared.\n# compile. The lease is best-effort;\n# it. Cancelling first guarantees no callback runs;\npass",
            ),
            (
                "src/config.rs",
                "// Next.js: next.config.{js,mjs,ts}\nfn active() {}",
            ),
            (
                "src/foreign.rs",
                "// interface Foo { new<T>(arg: any): any }\nfn active() {}",
            ),
            (
                "src/api.ts",
                "// Target API:\n// let s = net.connect({port: 80});\nexport const active = true;",
            ),
            (
                "src/sample.rs",
                "let example = r###\"\n// legacy.run();\n\"###;\nfn active() {}",
            ),
            ("src/template.mjs", "const sample = `\n// legacy.run();\n`;"),
            (
                "src/live.rs",
                "// DEV ONLY: Enable to inspect the buffer.\n// _dump(ctx);\n// legacy.run();",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = commented_out_code(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "commented-out-code");
        assert_eq!(findings[0].path, "src/live.rs");
        assert_eq!(findings[0].line, 2);
        assert_eq!(findings[0].confidence, "high");
        assert!(findings[0].related_files.is_empty());
    }

    #[test]
    fn separates_policy_units_and_ignores_comments_named_constants_and_arithmetic() {
        let sources = sources(&[
            (
                "src/a.rs",
                "/// threshold of approximately 1e-4\n// timeout = 5000;\n/*\nlet capacity = 64;\n*/\nconst FETCH_TIMEOUT: Duration = Duration::from_secs(30);\nlet duration_ms = duration.as_secs_f64() * 1000.0;\nlet margin = Duration::from_secs(5 * 60);\nlet delay = Duration::from_millis(30);\nlet limit = 32 * scale;\nif size > 40 + offset { stop(); }\nlet retry = Duration::from_secs(45);",
            ),
            (
                "src/b.rs",
                "/// threshold of approximately 1e-4\n// timeout = 5000;\n/*\nlet capacity = 64;\n*/\nconst ICON_TIMEOUT: Duration = Duration::from_secs(30);\nlet duration_ms = duration.as_secs_f64() * 1000.0;\nlet margin = Duration::from_secs(5 * 60);\nlet delay = Duration::from_secs(30);\nlet limit = 32 * scale;\nif size > 40 + offset { stop(); }\nlet retry = Duration::from_secs(45);",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = repeated_policy_literals(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "repeated-policy-literal");
        assert_eq!(findings[0].path, "src/a.rs");
        assert_eq!(findings[0].line, 12);
        assert_eq!(findings[0].confidence, "medium");
        assert_eq!(
            findings[0].message,
            "policy literal `45` for `duration::from_secs` appears 2 times without a shared name"
        );
        assert_eq!(findings[0].related_files, vec!["src/b.rs"]);
    }

    #[test]
    fn distinguishes_callable_contracts_from_exported_mutable_state() {
        let sources = sources(&[
            (
                "src/api.d.ts",
                "export declare class FormData {\n  keys: () => Iterator<string>;\n  values: () => Iterator<string>;\n}\nexport declare class Cursor {\n  position: number;\n  end: number;\n}",
            ),
            (
                "src/internal.ts",
                "import { api } from './api';\nclass Cursor {\n  position: number;\n}",
            ),
            (
                "src/public.ts",
                "export class Cursor {\n  position = 0;\n  end = 0;\n}",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = public_mutable_state(&context);
        assert_eq!(
            findings
                .iter()
                .map(|finding| (
                    finding.path.as_str(),
                    finding.line,
                    finding.confidence.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![("src/api.d.ts", 6, "high"), ("src/public.ts", 2, "high")]
        );
    }

    #[test]
    fn requires_external_apis_for_structural_boundary_advice() {
        let sources = sources(&[
            (
                "src/state.rs",
                "fn reload_buffer() {\n  let values = state.update(cx);\n  headers.insert(key, value);\n  let file = buffer.file();\n  client.send(values);\n  std::thread::spawn(move || finish());\n  prepare();\n  normalize();\n  finish();\n}",
            ),
            (
                "src/comments.rs",
                "fn render() {\n  let sample = r###\"\ndatabase.save(value);\nclient.post(value);\nFile(path);\n\"###;\n  // database.save(value); client.post(value); File(path);\n  prepare();\n  finish();\n}",
            ),
            (
                "src/service.dart",
                "void registerUser() {\n  database.save(user);\n  client.post(request);\n  File(path).writeAsString(event);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
            ),
        ]);
        let context = unchanged(&sources);
        let findings = mixed_boundary_responsibilities(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "mixed-boundary-responsibility");
        assert_eq!(findings[0].path, "src/service.dart");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].confidence, "medium");
        assert!(findings[0].related_files.is_empty());
    }

    #[test]
    fn separates_importable_python_helpers_from_executable_script_peers() {
        let sources = sources(&[
            ("scripts/shared_helpers.py", "def helper(): pass"),
            ("scripts/check-one.py", "from shared_helpers import helper"),
            ("scripts/check-two.py", "import shared_helpers as helpers"),
            ("scripts/check-three.py", ""),
            ("scripts/check-four.py", ""),
            ("scripts/check-five.py", ""),
            ("other/lone_outlier.py", ""),
            ("other/check-one.py", ""),
            ("other/check-two.py", ""),
            ("other/check-three.py", ""),
            ("other/check-four.py", ""),
            ("other/check-five.py", ""),
        ]);
        let context = unchanged(&sources);
        let findings = inconsistent_peer_file_naming(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "inconsistent-peer-file-naming");
        assert_eq!(findings[0].path, "other/lone_outlier.py");
        assert_eq!(findings[0].line, 1);
        assert_eq!(findings[0].confidence, "high");
        assert_eq!(findings[0].related_files.len(), 3);
    }

    #[test]
    fn complexity_growth_ignores_comment_decisions_and_raw_sample_bodies() {
        let source = "fn decide() {\n  let example = r###\"\nif a { act(); }\nif b { act(); }\nif c { act(); }\nif d { act(); }\nif e { act(); }\nif f { act(); }\nif g { act(); }\nif h { act(); }\nif i { act(); }\n\"###;\n  // if a && b || c { act(); }\n  run();\n}";
        let sources = sources(&[("src/decision.rs", source)]);
        let base = self::sources(&[("src/decision.rs", "fn decide() { run(); }")]);
        let changed = set(&["src/decision.rs"]);
        let context = SourceAnalysisContext::new(&sources, &base, &changed, true);
        assert!(changed_complexity_regressions(&context).is_empty());
    }

    #[test]
    fn preserves_explicit_process_boundary_positives() {
        let sources = sources(&[(
            "src/publish.dart",
            "void publish() {\n  database.save(record);\n  client.post(request);\n  Process.run(command, args);\n  prepare();\n  normalize();\n  notify();\n  finish();\n}",
        )]);
        let context = unchanged(&sources);
        let findings = mixed_boundary_responsibilities(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].path, "src/publish.dart");
        assert_eq!(
            findings[0].message,
            "publish directly coordinates persistence, network, process boundaries"
        );
    }

    #[test]
    fn distinguishes_formula_and_annotation_prose_from_disabled_implementations() {
        let sources = sources(&[
            (
                "src/formula.rs",
                "// Finds intersection of the line defined by\n// L = L0 * (1 - t) + t * L1;\n// C = t * C1;\nfn active() {}",
            ),
            (
                "src/alternative.rs",
                "// NOTE: This could be simplified to:\n// cluster_far = cluster_near * ratio;\nfn active() {}",
            ),
            (
                "src/situation.js",
                "// Take the following situation:\n// req1 = client.request('GET', '/');\nexport const active = true;",
            ),
            (
                "src/annotation.rs",
                "// TODO(owner): Currently this fast fn won't throw like `disabled`;\nfn active() {}",
            ),
            (
                "src/disabled.rs",
                "fn active() {\n  // TODO(owner): restore the fallback;\n  // if (ready()) {\n  //   fallback(nested(value));\n  // }\n}\n",
            ),
            (
                "src/strings.rs",
                "const SAMPLE: &str = r###\"\n// fallback(nested(value));\n\"###;\n",
            ),
            ("tests/disabled.rs", "// fallback(nested(value));"),
        ]);
        let context = unchanged(&sources);
        let findings = commented_out_code(&context);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].code, "commented-out-code");
        assert_eq!(findings[0].path, "src/disabled.rs");
        assert_eq!(findings[0].line, 3);
        assert_eq!(findings[0].confidence, "high");
        assert!(findings[0].related_files.is_empty());
    }

    fn unchanged(sources: &BTreeMap<String, String>) -> SourceAnalysisContext<'_> {
        SourceAnalysisContext::unchanged(sources)
    }

    fn sources(entries: &[(&str, &str)]) -> BTreeMap<String, String> {
        entries
            .iter()
            .map(|(path, source)| ((*path).to_owned(), (*source).to_owned()))
            .collect()
    }

    fn set(paths: &[&str]) -> BTreeSet<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    }
}
