use super::masking::strip_strings;
use super::{State, contains_identifier, next_non_blank};
use regex::Regex;
use std::sync::LazyLock;

fn analyze_legacy_interop(state: &mut State<'_>, index: usize, legacy_line: &str) {
    if legacy_line.contains("System.Runtime.Remoting")
        || legacy_line.contains("RemotingConfiguration")
        || legacy_line.contains("MarshalByRefObject")
    {
        state.add(
            "cs-remoting-api",
            index,
            ".NET Remoting API referenced",
            false,
        );
    }
    if legacy_line.contains("System.EnterpriseServices")
        || legacy_line.contains("ServicedComponent")
        || legacy_line.contains("[ComImport")
        || legacy_line.contains("CoCreateInstance")
    {
        state.add(
            "cs-dcom-api",
            index,
            "COM/DCOM interop surface referenced",
            true,
        );
    }
}

pub(super) fn analyze_legacy_apis(
    state: &mut State<'_>,
    index: usize,
    line: &str,
    legacy_line: &str,
) {
    if legacy_line.contains("BinaryFormatter")
        || legacy_line.contains("System.Runtime.Serialization.Formatters.Binary")
    {
        state.add(
            "cs-binaryformatter",
            index,
            "BinaryFormatter API referenced",
            false,
        );
    }
    analyze_legacy_interop(state, index, legacy_line);
    if line.contains("AllowPartiallyTrustedCallers") {
        state.add(
            "cs-aptca-attribute",
            index,
            "AllowPartiallyTrustedCallers attribute used",
            false,
        );
    }
    if !line.starts_with("//") && CAS_API.is_match(line) {
        state.add(
            "cs-cas-api",
            index,
            "Code Access Security API referenced",
            true,
        );
    }
    if public_pinvoke(state, index, line) {
        state.add(
            "cs-public-pinvoke",
            index,
            "public native interop entry point exposed",
            true,
        );
    }
}

fn public_pinvoke(state: &State<'_>, index: usize, line: &str) -> bool {
    (line.contains("[DllImport") || line.contains("[LibraryImport"))
        && next_non_blank(&state.lines, index + 1)
            .trim()
            .starts_with("public")
        && in_externally_visible_type(&state.lines, index)
}

#[derive(Clone, Copy)]
enum TypeVisibility {
    External,
    Restricted,
}

impl TypeVisibility {
    fn is_external(self) -> bool {
        matches!(self, Self::External)
    }
}

struct ContainingType {
    depth: i32,
    visibility: TypeVisibility,
}

#[derive(Default)]
struct ContainingTypeState {
    scopes: Vec<ContainingType>,
    pending_visibility: Option<TypeVisibility>,
    depth: i32,
}

impl ContainingTypeState {
    fn propagate_line(&mut self, code: &str, declared_type: Option<TypeVisibility>) {
        if let Some(visibility) = declared_type {
            self.pending_visibility = Some(visibility);
        }
        let mut has_semicolon = false;
        for character in code.chars() {
            has_semicolon |= character == ';';
            self.propagate_brace(character);
        }
        if has_semicolon {
            self.pending_visibility = None;
        }
    }

    fn propagate_brace(&mut self, character: char) {
        match character {
            '{' => self.enter_scope(),
            '}' => self.leave_scope(),
            _ => {}
        }
    }

    fn enter_scope(&mut self) {
        self.depth += 1;
        if let Some(visibility) = self.pending_visibility.take() {
            self.scopes.push(ContainingType {
                depth: self.depth,
                visibility,
            });
        }
    }

    fn leave_scope(&mut self) {
        if self
            .scopes
            .last()
            .is_some_and(|scope| scope.depth == self.depth)
        {
            self.scopes.pop();
        }
        self.depth -= 1;
    }

    fn is_externally_visible(&self) -> bool {
        !self.scopes.is_empty()
            && self
                .scopes
                .iter()
                .all(|scope| scope.visibility.is_external())
    }
}

fn in_externally_visible_type(lines: &[&str], end: usize) -> bool {
    let mut containing_types = ContainingTypeState::default();
    for line in lines.iter().take(end + 1) {
        let uncommented = line.split("//").next().unwrap_or("");
        let stripped = strip_strings(uncommented);
        let code = stripped.trim();
        let declared_type = discover_type_visibility(code);
        containing_types.propagate_line(code, declared_type);
    }
    containing_types.is_externally_visible()
}

fn discover_type_visibility(code: &str) -> Option<TypeVisibility> {
    let declaration = TYPE_DECLARATION.captures(code)?;
    let modifiers = declaration.get(1).map_or("", |matched| matched.as_str());
    Some(classify_type_modifiers(modifiers))
}

fn classify_type_modifiers(modifiers: &str) -> TypeVisibility {
    let restricted = ["private", "internal", "file"]
        .iter()
        .any(|modifier| contains_identifier(modifiers, modifier));
    let exported = ["public", "protected"]
        .iter()
        .any(|modifier| contains_identifier(modifiers, modifier));
    if exported && !restricted {
        TypeVisibility::External
    } else {
        TypeVisibility::Restricted
    }
}

static CAS_API: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:CodeAccessPermission|SecurityPermission|PermissionSet)\b").unwrap()
});

static TYPE_DECLARATION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(?:\[[^\]]+\]\s*)*((?:(?:public|protected|internal|private|file|new|static|abstract|sealed|partial|readonly|ref)\s+)*)(?:class|struct|interface|record(?:\s+(?:class|struct))?)\s+[A-Za-z_]\w*").unwrap()
});
