use super::{
    SlashCommentMasker, contains_identifier, count_byte, finding, is_production_source,
    is_script_path, starts_keyword,
};
use crate::findings::Finding;
use crate::source_analysis_context::SourceAnalysisContext;
use regex::Regex;
use std::collections::BTreeSet;
use std::sync::LazyLock;

pub(super) fn public_mutable_state(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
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

static SCRIPT_NAMED_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*export\s*\{\s*(?P<names>[^}]*)\}")
        .expect("script named export regex must compile")
});

static SCRIPT_COMMONJS_EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:module\.exports|exports\.[A-Za-z_$]\w*)\s*=\s*(?P<name>[A-Za-z_$]\w*)\b")
        .expect("CommonJS type export regex must compile")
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

static SCRIPT_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*(?:public\s+)?(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*[^=;]+)?(?:=|;)").unwrap()
});

static SCRIPT_CALLABLE_FIELD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z_$][\w$]*\??\s*:\s*(?:<[^;=]+>)?\s*\([^;=]*\)\s*=>").unwrap()
});
