use super::contract::CaptureContract;
use super::literals::parse_static_string;
use super::{Analyzer, BindingValue, Token};
use std::sync::Arc;

impl Analyzer<'_> {
    pub(super) fn collect_value_declarations(&mut self) {
        for (declaration, token) in self.parsed.tokens.iter().enumerate() {
            if token.is_ident("let") {
                self.collect_let_declaration(declaration);
            } else if token.is_ident("static") || token.is_ident("const") {
                self.collect_item_declaration(declaration);
            }
        }
    }

    fn collect_let_declaration(&mut self, declaration: usize) {
        let tokens = &self.parsed.tokens;
        if declaration > 0
            && !(tokens[declaration - 1].is_symbol(b'{')
                || tokens[declaration - 1].is_symbol(b';')
                || tokens[declaration - 1].is_symbol(b'}'))
        {
            return;
        }

        let mut name_index = declaration + 1;
        if tokens
            .get(name_index)
            .is_some_and(|token| token.is_ident("mut"))
        {
            name_index += 1;
        }
        let Some(name) = tokens
            .get(name_index)
            .and_then(Token::identifier)
            .map(ToOwned::to_owned)
        else {
            return;
        };
        if !tokens
            .get(name_index + 1)
            .is_some_and(|token| token.is_symbol(b':') || token.is_symbol(b'='))
        {
            return;
        }
        let Some(semicolon) = self.find_statement_semicolon(name_index + 1) else {
            return;
        };
        let Some(equals) = self.find_top_level_symbol(name_index + 1, semicolon, b'=') else {
            return;
        };
        let scope_id = self.parsed.scope_at(tokens[declaration].start);
        let value = self.regex_value_from_initializer(equals + 1, semicolon);
        self.add_binding(&name, tokens[semicolon].end, scope_id, value);
    }

    fn collect_item_declaration(&mut self, declaration: usize) {
        let tokens = &self.parsed.tokens;
        let mut name_index = declaration + 1;
        if tokens
            .get(name_index)
            .is_some_and(|token| token.is_ident("mut"))
        {
            name_index += 1;
        }
        let Some(name) = tokens
            .get(name_index)
            .and_then(Token::identifier)
            .map(ToOwned::to_owned)
        else {
            return;
        };
        let Some(semicolon) = self.find_statement_semicolon(name_index + 1) else {
            return;
        };
        let Some(equals) = self.find_top_level_symbol(name_index + 1, semicolon, b'=') else {
            return;
        };
        let scope_id = self.parsed.scope_at(tokens[declaration].start);
        let value = self.regex_value_from_initializer(equals + 1, semicolon);
        let start = self.parsed.scopes[scope_id].open;
        self.add_binding(&name, start, scope_id, value);
    }

    fn regex_value_from_initializer(&self, start: usize, end: usize) -> BindingValue {
        if let Some(contract) = self.contract_from_initializer(start, end) {
            return BindingValue::Regex(contract);
        }
        if self.regex_expression_end(start, end) == Some(end) {
            return BindingValue::DynamicRegex;
        }
        if start + 1 == end
            && let Some(name) = self.parsed.tokens.get(start).and_then(Token::identifier)
            && let Some(value @ (BindingValue::Regex(_) | BindingValue::DynamicRegex)) =
                self.resolve(name, self.parsed.tokens[start].start)
        {
            return value.clone();
        }
        BindingValue::Unknown
    }

    fn contract_from_initializer(&self, start: usize, end: usize) -> Option<Arc<CaptureContract>> {
        let (contract, next) = self
            .contract_from_regex_expression(start, end)
            .or_else(|| self.contract_from_lazy_initializer(start, end))?;
        (next == end).then_some(contract)
    }

    fn contract_from_regex_expression(
        &self,
        mut start: usize,
        end: usize,
    ) -> Option<(Arc<CaptureContract>, usize)> {
        let tokens = &self.parsed.tokens;
        if tokens.get(start).is_some_and(|token| token.is_symbol(b'&')) {
            start += 1;
        }
        let open = self.constructor_open_at(start)?;
        let close = self.parsed.matching(open)?;
        if close >= end {
            return None;
        }
        let pattern =
            parse_static_string(self.parsed.source, tokens[open].end, tokens[close].start)?;
        let contract = Arc::new(CaptureContract::from_pattern(&pattern)?);
        let next = self.regex_result_end(close, end)?;
        Some((contract, next))
    }

    fn regex_expression_end(&self, mut start: usize, end: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        if tokens.get(start).is_some_and(|token| token.is_symbol(b'&')) {
            start += 1;
        }
        let open = self.constructor_open_at(start)?;
        let close = self.parsed.matching(open)?;
        self.regex_result_end(close, end)
    }

    fn regex_result_end(&self, close: usize, end: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        if close >= end {
            return None;
        }
        let next = close + 1;
        if tokens.get(next).is_some_and(|token| token.is_symbol(b'?')) {
            return Some(next + 1);
        }
        if !tokens.get(next).is_some_and(|token| token.is_symbol(b'.')) {
            return None;
        }
        let method = tokens.get(next + 1)?.identifier()?;
        let open = next + 2;
        if !matches!(method, "unwrap" | "expect")
            || !tokens.get(open).is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        let method_close = self.parsed.matching(open)?;
        (method_close < end).then_some(method_close + 1)
    }

    fn contract_from_lazy_initializer(
        &self,
        start: usize,
        end: usize,
    ) -> Option<(Arc<CaptureContract>, usize)> {
        let wrapper_open = self.lazy_wrapper_open(start, end)?;
        let wrapper_close = self.parsed.matching(wrapper_open)?;
        if wrapper_close >= end {
            return None;
        }
        let (expression, expression_end) =
            self.lazy_closure_expression(wrapper_open, wrapper_close)?;
        let (contract, next) = self.contract_from_regex_expression(expression, expression_end)?;
        (next == expression_end).then_some((contract, wrapper_close + 1))
    }

    fn lazy_wrapper_open(&self, start: usize, end: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        let lazy = (start..end).find(|index| tokens[*index].is_ident("LazyLock"))?;
        if lazy != start && !self.is_path_prefix(start, lazy) {
            return None;
        }
        self.new_call_open(lazy + 1)
    }

    fn lazy_closure_expression(
        &self,
        wrapper_open: usize,
        wrapper_close: usize,
    ) -> Option<(usize, usize)> {
        let tokens = &self.parsed.tokens;
        let mut expression = wrapper_open + 1;
        if tokens
            .get(expression)
            .is_some_and(|token| token.is_ident("move"))
        {
            expression += 1;
        }
        if !tokens
            .get(expression)
            .is_some_and(|token| token.is_symbol(b'|'))
            || !tokens
                .get(expression + 1)
                .is_some_and(|token| token.is_symbol(b'|'))
        {
            return None;
        }
        expression += 2;
        if !tokens
            .get(expression)
            .is_some_and(|token| token.is_symbol(b'{'))
        {
            return Some((expression, wrapper_close));
        }
        let expression_end = self.parsed.matching(expression)?;
        Some((expression + 1, expression_end))
    }

    fn is_path_prefix(&self, start: usize, end: usize) -> bool {
        let tokens = &self.parsed.tokens;
        if start >= end {
            return false;
        }
        let mut index = start;
        while index < end {
            if tokens[index].identifier().is_none()
                || !tokens
                    .get(index + 1)
                    .is_some_and(|token| token.is_symbol(b':'))
                || !tokens
                    .get(index + 2)
                    .is_some_and(|token| token.is_symbol(b':'))
            {
                return false;
            }
            index += 3;
        }
        index == end
    }

    fn constructor_open_at(&self, start: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        if tokens
            .get(start)
            .is_some_and(|token| token.is_ident("Regex"))
        {
            return self.new_call_open(start + 1);
        }
        if tokens
            .get(start)
            .is_some_and(|token| token.is_ident("regex"))
            && tokens
                .get(start + 1)
                .is_some_and(|token| token.is_symbol(b':'))
            && tokens
                .get(start + 2)
                .is_some_and(|token| token.is_symbol(b':'))
            && tokens
                .get(start + 3)
                .is_some_and(|token| token.is_ident("Regex"))
        {
            return self.new_call_open(start + 4);
        }
        None
    }

    fn new_call_open(&self, start: usize) -> Option<usize> {
        let tokens = &self.parsed.tokens;
        (tokens.get(start).is_some_and(|token| token.is_symbol(b':'))
            && tokens
                .get(start + 1)
                .is_some_and(|token| token.is_symbol(b':'))
            && tokens
                .get(start + 2)
                .is_some_and(|token| token.is_ident("new"))
            && tokens
                .get(start + 3)
                .is_some_and(|token| token.is_symbol(b'(')))
        .then_some(start + 3)
    }
}
