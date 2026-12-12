use std::collections::{BTreeMap, BTreeSet};

use super::spring_project::SpringProjects;
use crate::findings::{CodeFlowStep, Finding, Severity};
use crate::rule_catalog;
use crate::source_analysis_context::SourceAnalysisContext;
use crate::trivial_wrappers::{mask_comments_and_strings, matching_delimiter, split_top_level};

const ASYNC: &str = "org.springframework.scheduling.annotation.Async";
const SCHEDULED: &str = "org.springframework.scheduling.annotation.Scheduled";
const TRANSACTIONAL: &str = "org.springframework.transaction.annotation.Transactional";
const BEAN: &str = "org.springframework.context.annotation.Bean";
const ENABLE_ASYNC: &str = "org.springframework.scheduling.annotation.EnableAsync";
const ENABLE_TRANSACTION: &str =
    "org.springframework.transaction.annotation.EnableTransactionManagement";
const ADVICE_MODE: &str = "org.springframework.context.annotation.AdviceMode";
const ASPECTJ_IMPORT: &str = "org.springframework.context.annotation.AdviceMode.ASPECTJ";
const ADVICE_MODE_WILDCARD: &str = "org.springframework.context.annotation.AdviceMode.*";
const STEREOTYPES: &[&str] = &[
    "org.springframework.stereotype.Component",
    "org.springframework.stereotype.Service",
    "org.springframework.stereotype.Repository",
    "org.springframework.stereotype.Controller",
    "org.springframework.web.bind.annotation.RestController",
    "org.springframework.context.annotation.Configuration",
    "org.springframework.boot.autoconfigure.AutoConfiguration",
    "org.springframework.boot.autoconfigure.SpringBootApplication",
    "org.springframework.boot.SpringBootConfiguration",
];

pub(crate) fn analyze(context: &SourceAnalysisContext<'_>) -> Vec<Finding> {
    let projects = SpringProjects::new(context.auxiliary_files());
    let files = context
        .sources()
        .iter()
        .filter(|(path, _)| path.ends_with(".java"))
        .filter_map(|(path, source)| {
            let module = projects.module_for(path)?;
            Some(JavaFile::new(path, source, module))
        })
        .collect::<Vec<_>>();
    let declarations = index_package_declarations(&files);
    let mut modules = BTreeMap::<&str, ModuleEvidence>::new();
    let classes = files
        .iter()
        .flat_map(|file| {
            let bindings = Bindings {
                file,
                package_declarations: declarations
                    .get(file.module)
                    .and_then(|packages| packages.get(file.package.as_str())),
            };
            file.classes.iter().map(move |class| (bindings, class))
        })
        .filter_map(|(bindings, class)| {
            let module = modules.entry(bindings.file.module).or_default();
            module.modes.observe(&bindings, &class.annotations);
            if class.methods.is_empty() {
                return None;
            }
            let managed = bindings.managed(class);
            if managed {
                module.register_beans(&bindings, class);
            }
            Some((bindings, class, managed))
        })
        .collect::<Vec<_>>();

    let mut findings = Vec::new();
    for (bindings, class, managed) in classes {
        let module = &modules[bindings.file.module];
        if managed
            || !module.registered.is_empty()
                && module
                    .registered
                    .contains(&bindings.file.qualified(&class.name))
        {
            analyze_class(&bindings, class, module.modes, &mut findings);
        }
    }
    findings
}

#[derive(Default)]
struct ModuleEvidence {
    modes: AdviceModes,
    registered: BTreeSet<String>,
}

impl ModuleEvidence {
    fn register_beans(&mut self, bindings: &Bindings<'_, '_>, class: &Class) {
        let beans = class.methods.iter().filter(|method| {
            bindings
                .find_annotation(&method.annotations, BEAN)
                .is_some()
        });
        self.registered
            .extend(beans.filter_map(|method| bindings.resolve_type(&method.return_type)));
    }
}

#[derive(Clone, Copy, Default)]
struct AdviceModes {
    asynchronous: bool,
    transactional: bool,
}

impl AdviceModes {
    fn observe(&mut self, bindings: &Bindings<'_, '_>, annotations: &[Annotation]) {
        for annotation in annotations {
            let mode = if !self.asynchronous && bindings.annotation(annotation, ENABLE_ASYNC) {
                &mut self.asynchronous
            } else if !self.transactional && bindings.annotation(annotation, ENABLE_TRANSACTION) {
                &mut self.transactional
            } else {
                continue;
            };
            *mode = bindings.aspectj(annotation);
        }
    }
}

#[derive(Clone, Copy)]
struct Token {
    start: usize,
    end: usize,
}

struct Annotation {
    name: String,
    start: usize,
    arguments: Option<(usize, usize)>,
}

struct Method {
    name: String,
    annotations: Vec<Annotation>,
    return_type: String,
    parameters: usize,
    varargs: bool,
    is_static: bool,
    is_private: bool,
    is_constructor: bool,
    type_parameters: BTreeSet<String>,
    body: Option<(usize, usize)>,
}

struct Class {
    name: String,
    annotations: Vec<Annotation>,
    methods: Vec<Method>,
    type_parameters: BTreeSet<String>,
    inherits: bool,
}

/// A bounded, file-local declaration index, not a Java type checker. All offsets
/// refer to the original source: the shared lexical mask preserves byte lengths.
struct JavaFile<'a> {
    path: &'a str,
    source: &'a str,
    module: &'a str,
    masked: String,
    tokens: Vec<Token>,
    pairs: BTreeMap<usize, usize>,
    package: String,
    imports: BTreeMap<String, BTreeSet<String>>,
    wildcards: BTreeSet<String>,
    unknown_wildcard: bool,
    imports_aspectj: bool,
    ambiguous_aspectj_import: bool,
    shadows_aspectj: bool,
    declared_names: BTreeSet<String>,
    classes: Vec<Class>,
}

impl<'a> JavaFile<'a> {
    fn new(path: &'a str, source: &'a str, module: &'a str) -> Self {
        let masked = mask_comments_and_strings(source);
        let tokens = tokenize(&masked);
        let mut pairs = BTreeMap::new();
        let mut stack = Vec::new();
        for (index, token) in tokens.iter().enumerate() {
            let text = &masked[token.start..token.end];
            if matches!(text, "(" | "{" | "[") {
                stack.push(index);
            } else if matches!(text, ")" | "}" | "]")
                && let Some(open) = stack.pop()
            {
                let opening = &masked[tokens[open].start..tokens[open].end];
                if matches!((opening, text), ("(", ")") | ("{", "}") | ("[", "]")) {
                    pairs.insert(open, index);
                }
            }
        }
        let mut file = Self {
            path,
            source,
            module,
            masked,
            tokens,
            pairs,
            package: String::new(),
            imports: BTreeMap::new(),
            wildcards: BTreeSet::new(),
            unknown_wildcard: false,
            imports_aspectj: false,
            ambiguous_aspectj_import: false,
            shadows_aspectj: false,
            declared_names: BTreeSet::new(),
            classes: Vec::new(),
        };
        file.index();
        file
    }

    fn text(&self, index: usize) -> &str {
        self.tokens
            .get(index)
            .map_or("", |token| &self.masked[token.start..token.end])
    }

    fn joined(&self, start: usize, end: usize) -> String {
        (start..end).map(|index| self.text(index)).collect()
    }

    fn qualified(&self, name: &str) -> String {
        if self.package.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", self.package)
        }
    }

    fn annotation(&self, start: usize) -> Option<(Annotation, usize)> {
        if self.text(start) != "@" || !identifier(self.text(start + 1)) {
            return None;
        }
        let mut end = start + 2;
        while self.text(end) == "." && identifier(self.text(end + 1)) {
            end += 2;
        }
        let name = self.joined(start + 1, end);
        let arguments = if self.text(end) == "(" {
            let close = *self.pairs.get(&end)?;
            let range = Some((self.tokens[end].end, self.tokens[close].start));
            end = close + 1;
            range
        } else {
            None
        };
        Some((
            Annotation {
                name,
                start: self.tokens[start].start,
                arguments,
            },
            end,
        ))
    }

    // Include nested/custom declarations in shadow detection, even though
    // only top-level concrete classes are candidates for managed ownership.
    fn index_names(&mut self) -> bool {
        let mut index_methods = false;
        let mut shadows_aspectj = false;
        for index in 0..self.tokens.len() {
            let token = self.text(index);
            index_methods |= matches!(token, "Async" | "Scheduled" | "Transactional" | "Bean");
            shadows_aspectj |= token == "ASPECTJ"
                && matches!(self.text(index + 1), "=" | ";" | ",")
                && !matches!(self.text(index.saturating_sub(1)), "=" | ".");
            if matches!(token, "class" | "interface" | "enum" | "record")
                && identifier(self.text(index + 1))
                && self.text(index.wrapping_sub(1)) != "."
            {
                self.declared_names.insert(self.text(index + 1).to_owned());
            }
        }
        self.shadows_aspectj = shadows_aspectj;
        index_methods
    }

    fn import(&mut self, start: usize) -> usize {
        let end = (start + 1..self.tokens.len())
            .find(|&i| self.text(i) == ";")
            .unwrap_or(start + 1);
        let is_static = self.text(start + 1) == "static";
        let name = self.joined(start + 1 + usize::from(is_static), end);
        if self.text(start) == "package" {
            self.package = name;
        } else if is_static {
            match name.as_str() {
                ASPECTJ_IMPORT | ADVICE_MODE_WILDCARD => self.imports_aspectj = true,
                _ => {
                    self.ambiguous_aspectj_import |=
                        name.ends_with(".ASPECTJ") || name.ends_with(".*");
                }
            }
        } else if let Some(prefix) = name.strip_suffix(".*") {
            self.unknown_wildcard |= !known_wildcard_package(prefix);
            self.wildcards.insert(prefix.to_owned());
        } else if let Some(simple) = name.rsplit('.').next() {
            self.imports
                .entry(simple.to_owned())
                .or_default()
                .insert(name);
        }
        end + 1
    }

    fn index(&mut self) {
        let index_methods = self.index_names();
        let mut index = 0;
        let mut annotations = Vec::new();
        let mut is_abstract = false;
        while index < self.tokens.len() {
            index = match self.text(index) {
                "package" | "import" => self.import(index),
                "@" if self.text(index + 1) != "interface" => {
                    index = self
                        .annotation(index)
                        .map_or(index + 1, |(annotation, end)| {
                            annotations.push(annotation);
                            end
                        });
                    continue;
                }
                "class" => {
                    let Some(end) =
                        self.index_class(index, is_abstract, index_methods, &mut annotations)
                    else {
                        break;
                    };
                    end
                }
                "interface" | "enum" | "record" | "{" => {
                    let open = if self.text(index) == "{" {
                        Some(index)
                    } else {
                        (index + 1..self.tokens.len()).find(|&i| self.text(i) == "{")
                    };
                    open.and_then(|open| self.pairs.get(&open))
                        .map_or(index + 1, |close| close + 1)
                }
                "abstract" => {
                    is_abstract = true;
                    index += 1;
                    continue;
                }
                ";" => index + 1,
                _ => {
                    index += 1;
                    continue;
                }
            };
            annotations.clear();
            is_abstract = false;
        }
    }

    fn index_class(
        &mut self,
        start: usize,
        is_abstract: bool,
        index_methods: bool,
        annotations: &mut Vec<Annotation>,
    ) -> Option<usize> {
        let header = start + 2;
        let open = (header..self.tokens.len()).find(|&i| matches!(self.text(i), "{" | ";"))?;
        let close = *self.pairs.get(&open)?;
        if !is_abstract {
            let name = self.text(start + 1).to_owned();
            let type_parameters = self.type_parameters(header, open);
            let inherits = (header..open).any(|i| matches!(self.text(i), "extends" | "implements"));
            let methods = if index_methods {
                self.methods(open + 1, close, &name)
            } else {
                Vec::new()
            };
            self.classes.push(Class {
                name,
                annotations: std::mem::take(annotations),
                methods,
                type_parameters,
                inherits,
            });
        }
        Some(close + 1)
    }

    fn type_parameters(&self, start: usize, end: usize) -> BTreeSet<String> {
        if self.text(start) != "<" {
            return BTreeSet::new();
        }
        (start + 1..end)
            .take_while(|&index| self.text(index) != ">")
            .filter(|&index| self.text(index - 1) == "<" || self.text(index - 1) == ",")
            .filter(|&index| identifier(self.text(index)))
            .map(|index| self.text(index).to_owned())
            .collect()
    }

    fn methods(&self, start: usize, end: usize, class_name: &str) -> Vec<Method> {
        let mut methods = Vec::new();
        let mut index = start;
        let mut annotations = Vec::new();
        let mut signature = Vec::new();
        while index < end {
            let token = self.text(index);
            if token == "@"
                && let Some((annotation, next)) = self.annotation(index)
            {
                annotations.push(annotation);
                index = next;
                continue;
            }
            index = match token {
                // Fields, anonymous classes and nested types cannot donate
                // annotations or declarations to their enclosing class.
                "class" | "interface" | "enum" | "record" | "=" => self.member_end(index, end),
                "{" => self.pairs.get(&index).map_or(index + 1, |close| close + 1),
                ";" => index + 1,
                "(" => {
                    let Some(&close) = self.pairs.get(&index) else {
                        break;
                    };
                    let next = (close + 1..end)
                        .find(|&i| matches!(self.text(i), "{" | ";" | "="))
                        .unwrap_or(end);
                    let terminator = self.text(next);
                    let body = (terminator == "{")
                        .then(|| self.pairs.get(&next).copied())
                        .flatten();
                    let name = self.text(index - 1);
                    if identifier(name) && matches!(terminator, "{" | ";") {
                        // The scanner already consumed declaration annotations.
                        // Only the name, immediately before `(`, is not a type token.
                        let signature = signature.strip_suffix(&[index - 1]).unwrap_or(&signature);
                        methods.push(self.method(
                            name,
                            class_name,
                            signature,
                            std::mem::take(&mut annotations),
                            (index, close),
                            body.map(|end| (next + 1, end)),
                        ));
                    }
                    body.unwrap_or(next) + 1
                }
                _ => {
                    signature.push(index);
                    index += 1;
                    continue;
                }
            };
            annotations.clear();
            signature.clear();
        }
        methods
    }

    fn method(
        &self,
        name: &str,
        class_name: &str,
        signature: &[usize],
        annotations: Vec<Annotation>,
        (open, close): (usize, usize),
        body: Option<(usize, usize)>,
    ) -> Method {
        let (generics, type_parameters) = self.method_type_parameters(signature, open - 1);
        let mut is_static = false;
        let mut is_private = false;
        let mut return_type = String::new();
        for token in signature[..generics.start]
            .iter()
            .chain(&signature[generics.end..])
        {
            match self.text(*token) {
                "static" => is_static = true,
                "private" => is_private = true,
                token if !modifier(token) => return_type.push_str(token),
                _ => {}
            }
        }
        let is_constructor = name == class_name && return_type.is_empty();
        let mut suffix = close + 1;
        while self.text(suffix) == "[" && self.text(suffix + 1) == "]" {
            return_type.push_str("[]");
            suffix += 2;
        }
        let parameters = &self.masked[self.tokens[open].end..self.tokens[close].start];
        Method {
            name: name.to_owned(),
            annotations,
            return_type,
            parameters: if parameters.trim().is_empty() {
                0
            } else {
                split_top_level(parameters).len()
            },
            varargs: parameters.contains("..."),
            is_static,
            is_private,
            is_constructor,
            type_parameters,
            body,
        }
    }

    fn method_type_parameters(
        &self,
        signature: &[usize],
        end: usize,
    ) -> (std::ops::Range<usize>, BTreeSet<String>) {
        let Some(begin) = signature
            .iter()
            .position(|&i| !modifier(self.text(i)))
            .filter(|&begin| self.text(signature[begin]) == "<")
        else {
            return (0..0, BTreeSet::new());
        };
        let offset = self.tokens[signature[begin]].start;
        let Some(close) = matching_delimiter(&self.masked, offset, b'<', b'>') else {
            return (0..0, BTreeSet::new());
        };
        let finish = signature
            .iter()
            .position(|&i| self.tokens[i].start == close)
            .map_or(begin, |finish| finish + 1);
        (begin..finish, self.type_parameters(signature[begin], end))
    }

    fn member_end(&self, start: usize, end: usize) -> usize {
        let mut index = start;
        while index < end {
            if self.text(index) == ";" {
                return index + 1;
            }
            if matches!(self.text(index), "{" | "(")
                && let Some(&close) = self.pairs.get(&index)
            {
                if self.text(index) == "{" {
                    return close + 1;
                }
                index = close + 1;
                continue;
            }
            index += 1;
        }
        end
    }
}

fn tokenize(source: &str) -> Vec<Token> {
    let bytes = source.as_bytes();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_whitespace() {
            index += 1;
            continue;
        }
        let start = index;
        if bytes[index].is_ascii_alphabetic()
            || matches!(bytes[index], b'_' | b'$')
            || bytes[index] >= 128
        {
            index += 1;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric()
                    || matches!(bytes[index], b'_' | b'$')
                    || bytes[index] >= 128)
            {
                index += 1;
            }
        } else {
            index += 1;
        }
        tokens.push(Token { start, end: index });
    }
    tokens
}

fn identifier(text: &str) -> bool {
    text.as_bytes().first().is_some_and(|byte| {
        byte.is_ascii_alphabetic() || matches!(byte, b'_' | b'$') || *byte >= 128
    })
}

fn modifier(text: &str) -> bool {
    matches!(
        text,
        "public"
            | "protected"
            | "private"
            | "static"
            | "final"
            | "abstract"
            | "synchronized"
            | "native"
            | "strictfp"
            | "default"
    )
}

type PackageDeclarations<'a> = BTreeMap<&'a str, BTreeSet<&'a str>>;

fn index_package_declarations<'a>(
    files: &'a [JavaFile<'_>],
) -> BTreeMap<&'a str, PackageDeclarations<'a>> {
    let mut declarations = BTreeMap::<_, PackageDeclarations<'_>>::new();
    for file in files.iter().filter(|file| !file.declared_names.is_empty()) {
        declarations
            .entry(file.module)
            .or_default()
            .entry(file.package.as_str())
            .or_default()
            .extend(file.declared_names.iter().map(String::as_str));
    }
    declarations
}

#[derive(Clone, Copy)]
struct Bindings<'a, 'b> {
    file: &'a JavaFile<'b>,
    package_declarations: Option<&'a BTreeSet<&'a str>>,
}

impl Bindings<'_, '_> {
    fn annotation(&self, annotation: &Annotation, canonical: &str) -> bool {
        self.canonical(&annotation.name, canonical)
    }

    fn find_annotation<'a>(
        &self,
        annotations: &'a [Annotation],
        canonical: &str,
    ) -> Option<&'a Annotation> {
        annotations
            .iter()
            .find(|annotation| self.annotation(annotation, canonical))
    }

    fn post_construct(&self, method: &Method) -> bool {
        method.annotations.iter().any(|annotation| {
            self.annotation(annotation, "jakarta.annotation.PostConstruct")
                || self.annotation(annotation, "javax.annotation.PostConstruct")
        })
    }

    fn canonical(&self, name: &str, canonical: &str) -> bool {
        if let Some((root, _)) = name.split_once('.') {
            return name == canonical && !self.package_declares(root);
        }
        let Some((package, simple)) = canonical.rsplit_once('.') else {
            return false;
        };
        if name != simple || self.file.declared_names.contains(name) {
            return false;
        }
        if let Some(imports) = self.file.imports.get(name) {
            return imports.len() == 1 && imports.contains(canonical);
        }
        if self.package_declares(name) {
            return false;
        }
        self.file.package == package || self.wildcard_resolves(package, name)
    }

    fn wildcard_resolves(&self, package: &str, name: &str) -> bool {
        let post_construct_collision = name == "PostConstruct"
            && self.file.wildcards.contains("jakarta.annotation")
            && self.file.wildcards.contains("javax.annotation");
        !(self.file.unknown_wildcard || post_construct_collision)
            && (package == "java.lang" || self.file.wildcards.contains(package))
    }

    fn package_declares(&self, name: &str) -> bool {
        self.package_declarations
            .is_some_and(|declarations| declarations.contains(name))
    }

    fn managed(&self, class: &Class) -> bool {
        class.annotations.iter().any(|annotation| {
            STEREOTYPES
                .iter()
                .any(|canonical| self.annotation(annotation, canonical))
        })
    }

    fn resolve_type(&self, ty: &str) -> Option<String> {
        if ty.is_empty() || ty.contains(['<', '[', '>', '?']) {
            return None;
        }
        if ty.contains('.') {
            return Some(ty.to_owned());
        }
        if let Some(imports) = self.file.imports.get(ty) {
            return if imports.len() == 1 {
                imports.first().cloned()
            } else {
                None
            };
        }
        self.package_declares(ty).then(|| self.file.qualified(ty))
    }

    fn aspectj(&self, annotation: &Annotation) -> bool {
        let Some((start, end)) = annotation.arguments else {
            return false;
        };
        split_top_level(&self.file.masked[start..end])
            .into_iter()
            .filter_map(|argument| argument.split_once('='))
            .any(|(key, value)| key.trim() == "mode" && self.aspectj_value(value.trim()))
    }

    fn aspectj_value(&self, value: &str) -> bool {
        let compact;
        let value = if value.contains(char::is_whitespace) {
            compact = value.split_whitespace().collect::<String>();
            compact.as_str()
        } else {
            value
        };
        if let Some(owner) = value.strip_suffix(".ASPECTJ") {
            return self.canonical(owner, ADVICE_MODE);
        }
        value == "ASPECTJ" && self.statically_imports_aspectj()
    }

    fn statically_imports_aspectj(&self) -> bool {
        self.file.imports_aspectj
            && !self.file.ambiguous_aspectj_import
            && !self.file.shadows_aspectj
            && !self.file.declared_names.contains("ASPECTJ")
    }
}

fn known_wildcard_package(package: &str) -> bool {
    matches!(
        package,
        "org.springframework.stereotype"
            | "org.springframework.scheduling.annotation"
            | "org.springframework.transaction.annotation"
            | "org.springframework.context.annotation"
            | "org.springframework.web.bind.annotation"
            | "org.springframework.boot.autoconfigure"
            | "org.springframework.boot"
            | "java.lang"
            | "java.util"
            | "java.util.concurrent"
            | "jakarta.annotation"
            | "javax.annotation"
            | "reactor.core.publisher"
    )
}

#[derive(Clone, Copy)]
struct ClassAdvice<'a> {
    asynchronous: Option<&'a Annotation>,
    transactional: Option<&'a Annotation>,
}

fn analyze_class(
    bindings: &Bindings<'_, '_>,
    class: &Class,
    modes: AdviceModes,
    findings: &mut Vec<Finding>,
) {
    let advice = ClassAdvice {
        asynchronous: bindings.find_annotation(&class.annotations, ASYNC),
        transactional: bindings.find_annotation(&class.annotations, TRANSACTIONAL),
    };
    let invocations = index_self_invocations(bindings, class, advice, modes);
    for method in class
        .methods
        .iter()
        .filter(|method| !method.is_static && !method.is_constructor)
    {
        method_contract_findings(
            bindings,
            class,
            method,
            advice.asynchronous,
            modes.asynchronous,
            findings,
        );
        if let Some(invocation) = invocations.get(method.name.as_str()) {
            self_invocation_findings(bindings, class, invocation, advice.transactional, findings);
        }
    }
}

fn method_contract_findings(
    bindings: &Bindings<'_, '_>,
    class: &Class,
    method: &Method,
    class_async: Option<&Annotation>,
    async_aspectj: bool,
    findings: &mut Vec<Finding>,
) {
    let file = bindings.file;
    let local_async = bindings.find_annotation(&method.annotations, ASYNC);
    if let Some(annotation) = local_async.or(class_async) {
        if !method.is_private
            && !method.type_parameters.contains(&method.return_type)
            && unsupported_return(bindings, class, &method.return_type)
        {
            findings.push(finding(
                "spring-async-return-type",
                file,
                annotation.start,
                format!(
                    "@Async method {}.{} has an unsupported return type {}",
                    class.name, method.name, method.return_type
                ),
                "high",
            ));
        }
        if !async_aspectj && local_async.is_some() && bindings.post_construct(method) {
            findings.push(finding(
                "spring-async-post-construct",
                file,
                annotation.start,
                format!(
                    "@Async on lifecycle method {}.{} does not apply asynchronous proxy advice during initialization",
                    class.name, method.name
                ),
                "high",
            ));
        }
    }
    if method.parameters > 0
        && let Some(annotation) = bindings.find_annotation(&method.annotations, SCHEDULED)
    {
        findings.push(finding(
            "spring-scheduled-parameters",
            file,
            annotation.start,
            format!(
                "@Scheduled method {}.{} declares parameters",
                class.name, method.name
            ),
            "high",
        ));
    }
}

struct SelfInvocation<'a> {
    method: &'a Method,
    transactional: Option<&'a Annotation>,
    asynchronous: Option<&'a Annotation>,
    calls: Vec<(&'a Method, usize)>,
}

fn index_self_invocations<'a>(
    bindings: &Bindings<'_, '_>,
    class: &'a Class,
    advice: ClassAdvice<'a>,
    modes: AdviceModes,
) -> BTreeMap<&'a str, SelfInvocation<'a>> {
    // No overload resolution is attempted, including inherited overloads.
    if class.inherits || (modes.asynchronous && modes.transactional) {
        return BTreeMap::new();
    }
    let mut targets = class
        .methods
        .iter()
        .filter_map(|method| {
            let target = proxy_target(bindings, method, advice, modes)?;
            Some((method.name.as_str(), target))
        })
        .collect::<BTreeMap<_, _>>();
    // Even a method ineligible for proxy advice can overload a target.
    for method in &class.methods {
        if targets.is_empty() {
            return targets;
        }
        if let std::collections::btree_map::Entry::Occupied(target) =
            targets.entry(method.name.as_str())
            && !std::ptr::eq(target.get().method, method)
        {
            target.remove();
        }
    }
    if !targets.is_empty() {
        for caller in class.methods.iter().filter(|caller| !caller.is_static) {
            collect_self_calls(bindings.file, caller, &mut targets);
        }
    }
    targets
}

fn proxy_target<'a>(
    bindings: &Bindings<'_, '_>,
    method: &'a Method,
    advice: ClassAdvice<'a>,
    modes: AdviceModes,
) -> Option<SelfInvocation<'a>> {
    if method.is_static
        || method.is_constructor
        || method.is_private
        || method.body.is_none()
        || method.varargs
    {
        return None;
    }
    let transactional = if modes.transactional {
        None
    } else {
        bindings
            .find_annotation(&method.annotations, TRANSACTIONAL)
            .or(advice.transactional)
    };
    let asynchronous = if modes.asynchronous {
        None
    } else {
        bindings
            .find_annotation(&method.annotations, ASYNC)
            .or(advice.asynchronous)
    };
    (transactional.is_some() || asynchronous.is_some()).then_some(SelfInvocation {
        method,
        transactional,
        asynchronous,
        calls: Vec::new(),
    })
}

fn self_invocation_findings(
    bindings: &Bindings<'_, '_>,
    class: &Class,
    invocation: &SelfInvocation<'_>,
    class_transaction: Option<&Annotation>,
    findings: &mut Vec<Finding>,
) {
    let file = bindings.file;
    let method = invocation.method;
    for (annotation, code, kind, transactional) in [
        (
            invocation.transactional,
            "spring-transactional-self-invocation",
            "transactional",
            true,
        ),
        (
            invocation.asynchronous,
            "spring-async-self-invocation",
            "asynchronous",
            false,
        ),
    ] {
        let Some(annotation) = annotation else {
            continue;
        };
        let mut sites = BTreeSet::new();
        for calls in invocation
            .calls
            .chunk_by(|left, right| std::ptr::eq(left.0, right.0))
        {
            if transactional
                && preserves_caller_transaction_context(
                    bindings,
                    calls[0].0,
                    annotation,
                    class_transaction,
                )
            {
                continue;
            }
            sites.extend(calls.iter().map(|&(_, offset)| offset));
        }
        if sites.is_empty() {
            continue;
        }
        let mut result = finding(
            code,
            file,
            annotation.start,
            format!(
                "Same-instance calls to {}.{} bypass its requested {kind} proxy advice; existing caller context may still apply",
                class.name, method.name
            ),
            "medium",
        );
        result.code_flow = sites
            .into_iter()
            .map(|offset| CodeFlowStep {
                path: file.path.to_owned(),
                line: line_at(file.source, offset),
                message: format!("Same-instance call to {}.{}", class.name, method.name),
            })
            .collect();
        findings.push(result);
    }
}

fn preserves_caller_transaction_context(
    bindings: &Bindings<'_, '_>,
    caller: &Method,
    target: &Annotation,
    class_transaction: Option<&Annotation>,
) -> bool {
    if caller.is_private || caller.is_constructor || bindings.post_construct(caller) {
        return false;
    }
    bindings
        .find_annotation(&caller.annotations, TRANSACTIONAL)
        .or(class_transaction)
        .is_some_and(|annotation| equivalent_transactions(bindings.file, target, annotation))
}

fn unsupported_return(bindings: &Bindings<'_, '_>, class: &Class, ty: &str) -> bool {
    if ty == "void" || ty.is_empty() || class.type_parameters.contains(ty) {
        return false;
    }
    if ty.ends_with("[]") {
        return true;
    }
    if matches!(
        ty,
        "boolean" | "byte" | "short" | "int" | "long" | "float" | "double" | "char"
    ) {
        return true;
    }
    let base = ty.split('<').next().unwrap_or(ty);
    // Unknown user types (including custom Future subtypes) are intentionally
    // unresolved rather than rejected based on their spelling.
    const UNSUPPORTED: &[&str] = &[
        "java.lang.String",
        "java.lang.Object",
        "java.lang.Boolean",
        "java.lang.Byte",
        "java.lang.Short",
        "java.lang.Integer",
        "java.lang.Long",
        "java.lang.Float",
        "java.lang.Double",
        "java.lang.Character",
        "java.lang.Void",
        "java.lang.Number",
        "java.util.List",
        "java.util.Set",
        "java.util.Map",
        "java.util.Collection",
        "java.util.Optional",
        "java.util.ArrayList",
        "java.util.HashMap",
        "java.util.HashSet",
        "java.util.concurrent.CompletionStage",
        "reactor.core.publisher.Mono",
        "reactor.core.publisher.Flux",
    ];
    UNSUPPORTED
        .iter()
        .any(|canonical| bindings.canonical(base, canonical))
}

fn equivalent_transactions(file: &JavaFile<'_>, left: &Annotation, right: &Annotation) -> bool {
    transaction_settings(file, left)
        .zip(transaction_settings(file, right))
        .is_some_and(|(left, right)| {
            left.get("propagation").is_some_and(|value| {
                matches!(
                    value.as_str(),
                    "REQUIRED" | "SUPPORTS" | "MANDATORY" | "NEVER" | "NOT_SUPPORTED"
                )
            }) && left == right
        })
}

fn transaction_settings(
    file: &JavaFile<'_>,
    annotation: &Annotation,
) -> Option<BTreeMap<String, String>> {
    let mut settings = BTreeMap::from([
        ("transactionManager".to_owned(), "\"\"".to_owned()),
        ("propagation".to_owned(), "REQUIRED".to_owned()),
        ("isolation".to_owned(), "DEFAULT".to_owned()),
        ("timeout".to_owned(), "-1".to_owned()),
        ("timeoutString".to_owned(), "\"\"".to_owned()),
        ("readOnly".to_owned(), "false".to_owned()),
        ("rollbackFor".to_owned(), "{}".to_owned()),
        ("rollbackForClassName".to_owned(), "{}".to_owned()),
        ("noRollbackFor".to_owned(), "{}".to_owned()),
        ("noRollbackForClassName".to_owned(), "{}".to_owned()),
        ("label".to_owned(), "{}".to_owned()),
    ]);
    let Some((start, end)) = annotation.arguments else {
        return Some(settings);
    };
    // Split the lexical mask, then retrieve original literal values by offset.
    let masked = &file.masked[start..end];
    for argument in split_top_level(masked) {
        let relative = argument.as_ptr() as usize - masked.as_ptr() as usize;
        let raw = &file.source[start + relative..start + relative + argument.len()];
        if raw.trim().is_empty() {
            continue;
        }
        let (key, value) = raw
            .split_once('=')
            .map_or(("transactionManager", raw), |(key, value)| {
                (key.trim(), value)
            });
        let key = if key == "value" {
            "transactionManager"
        } else {
            key
        };
        if !settings.contains_key(key) {
            return None;
        }
        let value = value.trim();
        let value = if matches!(key, "propagation" | "isolation") {
            value.rsplit('.').next()?.trim().to_owned()
        } else {
            value.to_owned()
        };
        settings.insert(key.to_owned(), value);
    }
    Some(settings)
}

fn collect_self_calls<'a>(
    file: &JavaFile<'_>,
    caller: &'a Method,
    targets: &mut BTreeMap<&'a str, SelfInvocation<'a>>,
) {
    let Some((mut index, end)) = caller.body else {
        return;
    };
    while index < end {
        let name = file.text(index);
        match name {
            // Inner/local classes and anonymous constructions have a different
            // receiver. Skip their complete syntax, including constructor callbacks.
            "class" | "interface" | "enum" | "record" | "new" => {
                index = skip_nested_expression(file, index, end);
                continue;
            }
            "-" if file.text(index + 1) == ">" => {
                index = skip_lambda(file, index + 2, end);
                continue;
            }
            _ => {}
        }
        if file.text(index + 1) == "("
            && let Some(target) = targets.get_mut(name)
            && is_direct_self_receiver(file, index)
            && let Some(&close) = file.pairs.get(&(index + 1))
            && argument_count(file, index + 1, close) == target.method.parameters
        {
            target.calls.push((caller, file.tokens[index].start));
        }
        index += 1;
    }
}

fn is_direct_self_receiver(file: &JavaFile<'_>, index: usize) -> bool {
    match file.text(index.wrapping_sub(1)) {
        "." => {
            file.text(index.wrapping_sub(2)) == "this"
                && !matches!(file.text(index.wrapping_sub(3)), "." | ":")
        }
        ":" | "@" | "new" | ">" => false,
        _ => true,
    }
}

fn argument_count(file: &JavaFile<'_>, open: usize, close: usize) -> usize {
    let start = file.tokens[open].end;
    let end = file.tokens[close].start;
    let masked = &file.masked[start..end];
    if !masked.trim().is_empty() {
        return split_top_level(masked).len();
    }
    // A string-only argument is blank in the shared mask; comments alone are
    // not arguments. Look only for the first real token, without reading any
    // literal contents as Java syntax.
    let source = &file.source[start..end];
    let mut remaining = source.trim_start();
    loop {
        if let Some(comment) = remaining.strip_prefix("/*") {
            let Some(end) = comment.find("*/") else {
                return 0;
            };
            remaining = comment[end + 2..].trim_start();
        } else if let Some(comment) = remaining.strip_prefix("//") {
            let Some(end) = comment.find('\n') else {
                return 0;
            };
            remaining = comment[end + 1..].trim_start();
        } else {
            return usize::from(!remaining.is_empty());
        }
    }
}

fn skip_nested_expression(file: &JavaFile<'_>, start: usize, end: usize) -> usize {
    let mut index = start + 1;
    while index < end {
        if file.text(index) == "{" {
            return file.pairs.get(&index).map_or(end, |close| close + 1);
        }
        if matches!(file.text(index), ";" | ",") {
            return index + 1;
        }
        if matches!(file.text(index), "(" | "[")
            && let Some(close) = file.pairs.get(&index)
        {
            index = close + 1;
            continue;
        }
        if file.text(index) == ")" {
            return index;
        }
        index += 1;
    }
    end
}

fn skip_lambda(file: &JavaFile<'_>, start: usize, end: usize) -> usize {
    if file.text(start) == "{" {
        return file.pairs.get(&start).map_or(end, |close| close + 1);
    }
    let mut index = start;
    while index < end {
        if matches!(file.text(index), ";" | "," | ")" | "}") {
            return index;
        }
        if matches!(file.text(index), "(" | "[" | "{")
            && let Some(close) = file.pairs.get(&index)
        {
            index = close + 1;
            continue;
        }
        index += 1;
    }
    end
}

fn line_at(source: &str, offset: usize) -> usize {
    source.as_bytes()[..offset]
        .iter()
        .filter(|byte| **byte == b'\n')
        .count()
        + 1
}

fn finding(
    code: &str,
    file: &JavaFile<'_>,
    offset: usize,
    message: String,
    confidence: &str,
) -> Finding {
    let metadata = rule_catalog::metadata(code).expect("Spring rule metadata must exist");
    Finding {
        code: code.to_owned(),
        severity: Severity::parse(metadata.default_severity)
            .expect("catalog severity must be valid"),
        path: file.path.to_owned(),
        line: line_at(file.source, offset),
        end_line: 0,
        message,
        confidence: confidence.to_owned(),
        why: metadata.why.to_owned(),
        suggestion: metadata.suggestion.to_owned(),
        related_files: Vec::new(),
        snippet: String::new(),
        code_flow: Vec::new(),
    }
}

#[cfg(test)]
#[path = "spring_tests.rs"]
mod tests;
