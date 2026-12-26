use super::{
    MarkupTag, MarkupTagScanner, after_keyword, attributes, contains_identifier, expression_end,
    native_void,
};

struct TemplateScope<'a> {
    name: &'a str,
    start: usize,
    bindings: Vec<&'a str>,
    branch: Option<ConditionalBranch<'a>>,
}

#[derive(Clone, Copy)]
struct ConditionalBranch<'a> {
    group: usize,
    condition: Option<&'a str>,
}

struct RenderRegion<'a> {
    range: std::ops::Range<usize>,
    unproven: bool,
    branch: Option<ConditionalBranch<'a>>,
}

#[derive(Default)]
pub(super) struct TemplateScopes<'a> {
    shadows: Vec<(std::ops::Range<usize>, &'a str)>,
    render_regions: Vec<RenderRegion<'a>>,
}

impl<'a> TemplateScopes<'a> {
    pub(super) fn new(markup: &'a str) -> Self {
        let mut result = Self::default();
        let mut stack = Vec::new();
        for token in template_tokens(markup) {
            match token {
                Ok(TemplateToken::Tag(tag)) => result.record_tag(&tag, &mut stack),
                Ok(TemplateToken::Expression { source, span }) => {
                    result.record_expression(source.trim(), span, markup.len(), &mut stack);
                }
                Err(()) => break,
            }
        }
        result.finish(&mut stack, 0, markup.len());
        result
    }

    fn record_tag(&mut self, tag: &MarkupTag<'a>, stack: &mut Vec<TemplateScope<'a>>) {
        if tag.closing {
            self.close(stack, tag.name, tag.start);
        } else if !tag.self_closing && !native_void(tag.name) {
            stack.push(TemplateScope {
                name: tag.name,
                start: tag.end,
                branch: None,
                bindings: attributes(tag.raw)
                    .filter(|attr| attr.name.starts_with("let:"))
                    .map(|attr| {
                        if attr.value.is_empty() {
                            &attr.name[4..]
                        } else {
                            attr.value
                        }
                    })
                    .collect(),
            });
        }
    }

    fn record_expression(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        length: usize,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        if expression.starts_with('#') {
            self.open_block(expression, span, length, stack);
        } else if let Some(name) = expression.strip_prefix('/') {
            if let Some(index) = stack
                .iter()
                .rposition(|scope| scope.name.strip_prefix('#') == Some(name.trim()))
            {
                self.finish(stack, index, span.start);
            }
        } else if expression.starts_with(':') {
            self.switch_branch(expression, span, stack);
        } else if let Some(binding) = expression.strip_prefix("@const ") {
            let names = binding.split_once('=').map_or(binding, |(names, _)| names);
            self.bind_name(stack, names, length);
        }
    }

    fn open_block(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        length: usize,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        // The dispatcher has established the leading ASCII '#'.
        let block = &expression[1..];
        let name = block.split_ascii_whitespace().next().unwrap_or("");
        let bindings = match name {
            "each" => after_keyword(block, "as"),
            "snippet" => block.split_once('(').map(|(_, names)| names),
            "await" => after_keyword(block, "then"),
            _ => None,
        };
        if name == "snippet"
            && let Some((declaration, _)) = block[name.len()..].split_once('(')
        {
            self.bind_name(stack, declaration.trim(), length);
        }
        stack.push(TemplateScope {
            name: &expression[..name.len() + 1],
            start: span.end,
            branch: (name == "if").then(|| ConditionalBranch {
                group: span.start,
                condition: Some(block[name.len()..].trim()),
            }),
            bindings: bindings.into_iter().collect(),
        });
    }

    fn switch_branch(
        &mut self,
        expression: &'a str,
        span: std::ops::Range<usize>,
        stack: &mut Vec<TemplateScope<'a>>,
    ) {
        let Some(index) = stack.iter().rposition(|scope| scope.name.starts_with('#')) else {
            return;
        };
        let name = stack[index].name;
        let branch = stack[index].branch.map(|branch| ConditionalBranch {
            group: branch.group,
            condition: expression
                .strip_prefix(":else")
                .map(str::trim_start)
                .and_then(|tail| tail.strip_prefix("if"))
                .map(str::trim),
        });
        self.finish(stack, index, span.start);
        let bindings =
            after_keyword(expression, ":then").or_else(|| after_keyword(expression, ":catch"));
        stack.push(TemplateScope {
            name,
            start: span.end,
            branch,
            bindings: bindings.into_iter().collect(),
        });
    }

    fn bind_name(&mut self, stack: &mut [TemplateScope<'a>], names: &'a str, length: usize) {
        if let Some(scope) = stack.last_mut() {
            scope.bindings.push(names);
        } else {
            self.shadows.push((0..length, names));
        }
    }

    fn close(&mut self, stack: &mut Vec<TemplateScope<'a>>, name: &str, end: usize) {
        if let Some(index) = stack.iter().rposition(|scope| scope.name == name) {
            self.finish(stack, index, end);
        }
    }

    fn finish(&mut self, stack: &mut Vec<TemplateScope<'a>>, index: usize, end: usize) {
        for scope in stack.drain(index..) {
            if scope.name.starts_with('#') {
                self.render_regions.push(RenderRegion {
                    range: scope.start..end,
                    unproven: matches!(scope.name, "#each" | "#snippet"),
                    branch: scope.branch,
                });
            }
            self.shadows.extend(
                scope
                    .bindings
                    .into_iter()
                    .map(|names| (scope.start..end, names)),
            );
        }
    }

    pub(super) fn shadows(&self, name: &str, offset: usize) -> bool {
        self.shadows_from(name, offset, 0)
    }

    pub(super) fn shadows_from(&self, name: &str, offset: usize, first: usize) -> bool {
        self.shadows.iter().any(|(range, bindings)| {
            range.start >= first && range.contains(&offset) && contains_identifier(bindings, name)
        })
    }

    pub(super) fn rendered_together(&self, label: usize, control: usize) -> bool {
        self.render_regions.iter().all(|region| {
            !(region.unproven && (region.range.contains(&label) || region.range.contains(&control)))
                && (!region.range.contains(&label) || region.range.contains(&control))
        })
    }

    pub(super) fn exclusive(&self, left: usize, right: usize) -> bool {
        self.render_regions
            .iter()
            .filter(|region| region.range.contains(&left))
            .filter_map(|region| {
                region
                    .branch
                    .map(|branch| (branch.group, region.range.start))
            })
            .any(|(group, start)| {
                self.render_regions.iter().any(|region| {
                    region.range.contains(&right)
                        && region.range.start != start
                        && region.branch.is_some_and(|branch| branch.group == group)
                })
            })
    }

    pub(super) fn conditions(
        &self,
        offset: usize,
    ) -> impl Iterator<Item = (&'a str, bool, usize)> + '_ {
        self.render_regions
            .iter()
            .filter(move |region| region.range.contains(&offset))
            .filter_map(|region| {
                region
                    .branch
                    .map(|branch| (region.range.start, branch.group))
            })
            .flat_map(move |(start, group)| {
                self.render_regions.iter().filter_map(move |region| {
                    let branch = region.branch?;
                    if branch.group != group || region.range.start > start {
                        return None;
                    }
                    branch.condition.map(|expression| {
                        (
                            expression,
                            region.range.start == start,
                            region.range.start - 1,
                        )
                    })
                })
            })
    }
}

enum TemplateToken<'a> {
    Tag(MarkupTag<'a>),
    Expression {
        source: &'a str,
        span: std::ops::Range<usize>,
    },
}

fn template_tokens(markup: &str) -> impl Iterator<Item = Result<TemplateToken<'_>, ()>> {
    let mut cursor = 0;
    let mut tags = MarkupTagScanner::svelte(markup);
    std::iter::from_fn(move || {
        while let Some(&byte) = markup.as_bytes().get(cursor) {
            match byte {
                b'<' => {
                    tags.cursor = cursor;
                    if let Some(tag) = tags.next().filter(|tag| tag.start == cursor) {
                        cursor = tag.end;
                        return Some(Ok(TemplateToken::Tag(tag)));
                    }
                }
                b'{' => {
                    let start = cursor;
                    let Some(end) = expression_end(markup, start) else {
                        cursor = markup.len();
                        return Some(Err(()));
                    };
                    cursor = end;
                    return Some(Ok(TemplateToken::Expression {
                        source: &markup[start + 1..end - 1],
                        span: start..end,
                    }));
                }
                _ => {}
            }
            cursor += 1;
        }
        None
    })
}

pub(super) fn template_expressions(markup: &str) -> impl Iterator<Item = Result<&str, ()>> {
    template_tokens(markup).filter_map(|token| match token {
        Ok(TemplateToken::Tag(_)) => None,
        Ok(TemplateToken::Expression { source, .. }) => Some(Ok(source)),
        Err(()) => Some(Err(())),
    })
}
