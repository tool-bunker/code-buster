use super::{Analyzer, BindingValue};

impl Analyzer<'_> {
    pub(super) fn collect_closure_parameters(&mut self) {
        for pipe in 0..self.parsed.tokens.len() {
            if !self.looks_like_closure_start(pipe) {
                continue;
            }
            let Some((name, start, end, scope_depth, _)) = self.simple_closure_binding(pipe, None)
            else {
                continue;
            };
            self.add_binding_range(&name, start, end, scope_depth, BindingValue::Unknown);
        }
    }

    fn looks_like_closure_start(&self, pipe: usize) -> bool {
        let tokens = &self.parsed.tokens;
        if !tokens.get(pipe).is_some_and(|token| token.is_symbol(b'|')) {
            return false;
        }
        pipe == 0
            || tokens[pipe - 1].is_ident("move")
            || matches!(
                tokens[pipe - 1].symbol(),
                Some(b'(' | b'[' | b'{' | b',' | b'=' | b';')
            )
    }

    pub(super) fn simple_closure_binding(
        &self,
        pipe: usize,
        outer_close: Option<usize>,
    ) -> Option<(String, usize, usize, usize, usize)> {
        let tokens = &self.parsed.tokens;
        if !tokens.get(pipe)?.is_symbol(b'|') {
            return None;
        }
        let mut name = pipe + 1;
        while tokens.get(name).is_some_and(|token| {
            token.is_symbol(b'&') || token.is_ident("mut") || token.is_ident("ref")
        }) {
            name += 1;
        }
        let identifier = tokens.get(name)?.identifier()?.to_owned();
        let closing_pipe = name + 1;
        if !tokens
            .get(closing_pipe)
            .is_some_and(|token| token.is_symbol(b'|'))
        {
            return None;
        }
        let body = closing_pipe + 1;
        let body_token = tokens.get(body)?;
        if body_token.is_symbol(b'{') {
            let close = self.parsed.matching(body)?;
            if outer_close.is_some_and(|outer| close >= outer) {
                return None;
            }
            let scope_id = self.parsed.brace_scope[body]?;
            let scope = &self.parsed.scopes[scope_id];
            return Some((identifier, scope.open, scope.close, scope.depth, close + 1));
        }

        let expression_end = self.closure_expression_end(body, outer_close)?;
        let start = body_token.start;
        let end = tokens
            .get(expression_end)
            .map_or(self.parsed.source.len(), |token| token.start);
        let scope_id = self.parsed.scope_at(start);
        Some((
            identifier,
            start,
            end,
            self.parsed.scopes[scope_id].depth,
            expression_end,
        ))
    }

    fn closure_expression_end(&self, start: usize, outer_close: Option<usize>) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let limit = outer_close.unwrap_or(tokens.len());
        let mut index = start;
        while index < limit {
            match tokens[index].symbol() {
                Some(b'(' | b'[' | b'{') => {
                    let close = self.parsed.matching(index)?;
                    if close >= limit {
                        return None;
                    }
                    index = close + 1;
                }
                Some(b',' | b';' | b')' | b']' | b'}') => break,
                _ => index += 1,
            }
        }
        Some(index)
    }

    pub(super) fn collect_function_parameters(&mut self) {
        let tokens = &self.parsed.tokens;
        for function in 0..tokens.len() {
            if !tokens[function].is_ident("fn") {
                continue;
            }
            let Some(open) =
                (function + 1..tokens.len()).find(|index| tokens[*index].is_symbol(b'('))
            else {
                continue;
            };
            let Some(close) = self.parsed.matching(open) else {
                continue;
            };
            let Some(body) = self.find_function_body(close + 1) else {
                continue;
            };
            let Some(scope_id) = self.parsed.brace_scope[body] else {
                continue;
            };
            let binding_start = tokens[body].end;
            for (start, end) in self.top_level_segments(open + 1, close) {
                let Some(colon) = self.find_top_level_symbol(start, end, b':') else {
                    continue;
                };
                let Some(name) = (start..colon)
                    .rev()
                    .find_map(|index| tokens[index].identifier())
                    .map(ToOwned::to_owned)
                else {
                    continue;
                };
                if !matches!(name.as_str(), "self" | "Self" | "mut" | "ref") {
                    let value = self.parameter_value(start, colon, end);
                    self.add_binding(&name, binding_start, scope_id, value);
                }
            }
        }
    }

    fn parameter_value(&self, start: usize, colon: usize, end: usize) -> BindingValue {
        if self.is_regex_type(colon + 1, end) {
            BindingValue::DynamicRegex
        } else if !(start..colon).any(|index| self.parsed.tokens[index].is_ident("mut"))
            && self.is_regex_slice_type(colon + 1, end)
        {
            BindingValue::RegexSlice
        } else {
            BindingValue::Unknown
        }
    }

    fn is_regex_type(&self, mut start: usize, end: usize) -> bool {
        let tokens = &self.parsed.tokens;
        if tokens.get(start).is_some_and(|token| token.is_symbol(b'&')) {
            start += 1;
        }
        if tokens.get(start).is_some_and(|token| token.is_ident("mut")) {
            start += 1;
        }
        match end.saturating_sub(start) {
            1 => tokens[start].is_ident("Regex"),
            4 => {
                tokens[start].is_ident("regex")
                    && tokens[start + 1].is_symbol(b':')
                    && tokens[start + 2].is_symbol(b':')
                    && tokens[start + 3].is_ident("Regex")
            }
            _ => false,
        }
    }

    fn is_regex_slice_type(&self, start: usize, end: usize) -> bool {
        let tokens = &self.parsed.tokens;
        tokens.get(start).is_some_and(|token| token.is_symbol(b'&'))
            && tokens
                .get(start + 1)
                .is_some_and(|token| token.is_symbol(b'['))
            && self.parsed.matching(start + 1) == end.checked_sub(1)
            && self.is_regex_type(start + 2, end - 1)
    }

    fn find_function_body(&self, start: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let mut index = start;
        while index < tokens.len() {
            if tokens[index].is_symbol(b';') {
                return None;
            }
            if tokens[index].is_symbol(b'{') {
                return self.parsed.matching(index).map(|_| index);
            }
            if matches!(tokens[index].symbol(), Some(b'(' | b'[')) {
                index = self.parsed.matching(index)? + 1;
            } else {
                index += 1;
            }
        }
        None
    }
}
