use super::contract::CaptureContract;
use super::parser::receiver_continuation;
use super::{Analyzer, BindingValue, RECEIVER_METHODS, Token};
use std::sync::Arc;

impl Analyzer<'_> {
    pub(super) fn collect_capture_bindings(&mut self) {
        let token_count = self.parsed.tokens.len();
        for index in 0..token_count {
            if self.parsed.tokens[index].is_ident("for") {
                self.collect_captures_iter_binding(index);
            } else if self.parsed.tokens[index].is_ident("if") {
                self.collect_if_let_binding(index);
            } else if self.parsed.tokens[index].is_ident("let") {
                self.collect_let_else_binding(index);
            }
            if self.capture_receiver_starts_at(index) {
                self.collect_capture_callback_bindings(index);
            }
        }
    }

    fn capture_receiver_starts_at(&self, index: usize) -> bool {
        let tokens = &self.parsed.tokens;
        tokens[index].identifier().is_some()
            && (tokens
                .get(index + 1)
                .is_some_and(|token| token.is_symbol(b'.'))
                || (tokens
                    .get(index + 1)
                    .is_some_and(|token| token.is_symbol(b':'))
                    && tokens
                        .get(index + 2)
                        .is_some_and(|token| token.is_symbol(b':'))))
    }

    fn collect_capture_callback_bindings(&mut self, start: usize) {
        if let Some((contract, close)) = self.capture_call(start, "captures") {
            self.collect_capture_callback_chain(contract, close + 1, false);
        } else if let Some((contract, close)) = self.capture_call(start, "captures_iter") {
            self.collect_capture_callback_chain(contract, close + 1, true);
        }
    }

    fn collect_capture_callback_chain(
        &mut self,
        contract: Arc<CaptureContract>,
        mut dot: usize,
        iterator: bool,
    ) {
        loop {
            let Some((binds_capture, preserves_capture, open, close)) =
                self.capture_callback_step(dot, iterator)
            else {
                return;
            };
            if binds_capture
                && !self.collect_capture_callback_binding(open, close, Arc::clone(&contract))
            {
                return;
            }
            if !preserves_capture {
                return;
            }
            dot = close + 1;
        }
    }

    fn capture_callback_step(
        &self,
        dot: usize,
        iterator: bool,
    ) -> Option<(bool, bool, usize, usize)> {
        let tokens = &self.parsed.tokens;
        if !tokens.get(dot)?.is_symbol(b'.') {
            return None;
        }
        let method = tokens.get(dot + 1)?.identifier()?;
        let open = dot + 2;
        if !tokens.get(open)?.is_symbol(b'(') {
            return None;
        }
        let close = self.parsed.matching(open)?;
        let (binds_capture, preserves_capture) = if iterator {
            match method {
                "take" => (false, true),
                "filter" | "inspect" => (true, true),
                "map" | "filter_map" | "any" | "all" | "find" | "find_map" | "position"
                | "for_each" => (true, false),
                _ => return None,
            }
        } else {
            match method {
                "filter" | "inspect" => (true, true),
                "map" | "and_then" | "is_some_and" => (true, false),
                _ => return None,
            }
        };
        Some((binds_capture, preserves_capture, open, close))
    }

    fn collect_capture_callback_binding(
        &mut self,
        open: usize,
        close: usize,
        contract: Arc<CaptureContract>,
    ) -> bool {
        let tokens = &self.parsed.tokens;
        let mut pipe = open + 1;
        if tokens.get(pipe).is_some_and(|token| token.is_ident("move")) {
            pipe += 1;
        }
        let Some((name, start, end, scope_depth, after)) =
            self.simple_closure_binding(pipe, Some(close))
        else {
            return false;
        };
        let fills_argument = after == close
            || (after + 1 == close && tokens.get(after).is_some_and(|token| token.is_symbol(b',')));
        if !fills_argument {
            return false;
        }
        self.add_binding_range(
            &name,
            start,
            end,
            scope_depth,
            BindingValue::Captures(contract),
        );
        true
    }

    fn collect_captures_iter_binding(&mut self, start: usize) {
        let tokens = &self.parsed.tokens;
        let Some(name) = tokens
            .get(start + 1)
            .and_then(Token::identifier)
            .map(ToOwned::to_owned)
        else {
            return;
        };
        if !tokens
            .get(start + 2)
            .is_some_and(|token| token.is_ident("in"))
        {
            return;
        }
        let expression = start + 3;
        let Some((value, body, scope_id)) = self.capture_binding(expression, "captures_iter")
        else {
            return;
        };
        self.add_binding(&name, tokens[body].end, scope_id, value);
    }

    fn collect_if_let_binding(&mut self, start: usize) {
        let tokens = &self.parsed.tokens;
        if !tokens
            .get(start + 1)
            .is_some_and(|token| token.is_ident("let"))
        {
            return;
        }
        let Some((name, pattern_close)) = self.some_capture_pattern(start + 2) else {
            return;
        };
        if !tokens
            .get(pattern_close + 1)
            .is_some_and(|token| token.is_symbol(b'='))
        {
            return;
        }
        let expression = pattern_close + 2;
        let Some((value, body, scope_id)) = self.capture_binding(expression, "captures") else {
            return;
        };
        self.add_binding(&name, tokens[body].end, scope_id, value);
    }

    fn capture_binding(
        &self,
        expression: usize,
        method: &str,
    ) -> Option<(BindingValue, usize, usize)> {
        let capture_call = if method == "captures_iter" {
            self.chained_capture_iterator(expression)
        } else {
            self.capture_call(expression, method)
        };
        let body = capture_call.as_ref().map_or_else(
            || self.find_control_body(expression),
            |(_, close)| Some(close + 1),
        )?;
        let tokens = &self.parsed.tokens;
        if !tokens.get(body).is_some_and(|token| token.is_symbol(b'{')) {
            return None;
        }
        let scope_id = self.parsed.brace_scope[body]?;
        let value = capture_call.map_or(BindingValue::Unknown, |(contract, _)| {
            BindingValue::Captures(contract)
        });
        Some((value, body, scope_id))
    }

    fn chained_capture_iterator(&self, expression: usize) -> Option<(Arc<CaptureContract>, usize)> {
        let (mut contract, mut close) = self
            .capture_call(expression, "captures_iter")
            .or_else(|| self.flat_mapped_capture_iterator(expression))?;
        let tokens = &self.parsed.tokens;
        while tokens
            .get(close + 1)
            .is_some_and(|token| token.is_symbol(b'.'))
            && tokens
                .get(close + 2)
                .is_some_and(|token| token.is_ident("chain"))
        {
            let open = close + 3;
            if !tokens.get(open).is_some_and(|token| token.is_symbol(b'(')) {
                return None;
            }
            let chain_close = self.parsed.matching(open)?;
            let (_, argument_close) = self.capture_call(open + 1, "captures_iter")?;
            if argument_close + 1 != chain_close {
                return None;
            }
            // Every element is a successful capture from one of the iterators,
            // but explicit numbered/named groups can differ between patterns.
            contract = Arc::new(CaptureContract::group_zero());
            close = chain_close;
        }
        Some((contract, close))
    }

    fn flat_mapped_capture_iterator(
        &self,
        expression: usize,
    ) -> Option<(Arc<CaptureContract>, usize)> {
        let (receiver_end, iter_open) = self.receiver_method_call(expression, "iter")?;
        let (name, offset) = self.bare_receiver_name(expression, receiver_end)?;
        if !self.pristine_regex_slice_receiver(name, offset) {
            return None;
        }
        let iter_close = self.parsed.matching(iter_open)?;
        if iter_close != iter_open + 1 {
            return None;
        }
        let tokens = &self.parsed.tokens;
        let (binding, body, flat_close) = self.direct_flat_map_body(iter_close + 1)?;
        let (capture_receiver, capture_open) = self.receiver_method_call(body, "captures_iter")?;
        if capture_receiver != body + 1 || tokens.get(body)?.identifier()? != binding {
            return None;
        }
        let capture_close = self.parsed.matching(capture_open)?;
        if capture_close + 1 != flat_close {
            return None;
        }
        // All elements came directly from the proven regex slice. Patterns may differ,
        // so only the mandatory whole-match group survives flattening.
        Some((Arc::new(CaptureContract::group_zero()), flat_close))
    }

    fn pristine_regex_slice_receiver(&self, name: &str, offset: usize) -> bool {
        let Some(binding) = self.resolve_binding(name, offset) else {
            return false;
        };
        // Unparsed destructuring and nested binding forms must not inherit a parameter's
        // type. Restrict this proof to its first source use after the parameter enters scope.
        matches!(binding.value, BindingValue::RegexSlice)
            && !self
                .parsed
                .tokens
                .iter()
                .take_while(|token| token.start < offset)
                .any(|token| token.start >= binding.start && token.identifier() == Some(name))
    }

    fn direct_flat_map_body(&self, dot: usize) -> Option<(&str, usize, usize)> {
        let tokens = &self.parsed.tokens;
        if !tokens.get(dot)?.is_symbol(b'.')
            || !tokens.get(dot + 1)?.is_ident("flat_map")
            || !tokens.get(dot + 2)?.is_symbol(b'(')
        {
            return None;
        }
        let close = self.parsed.matching(dot + 2)?;
        let pipe = dot + 3;
        if !tokens.get(pipe)?.is_symbol(b'|') || !tokens.get(pipe + 2)?.is_symbol(b'|') {
            return None;
        }
        Some((tokens.get(pipe + 1)?.identifier()?, pipe + 3, close))
    }

    fn collect_let_else_binding(&mut self, start: usize) {
        let tokens = &self.parsed.tokens;
        if start > 0
            && !(tokens[start - 1].is_symbol(b'{')
                || tokens[start - 1].is_symbol(b';')
                || tokens[start - 1].is_symbol(b'}'))
        {
            return;
        }
        let Some((name, pattern_close)) = self.some_capture_pattern(start + 1) else {
            return;
        };
        if !tokens
            .get(pattern_close + 1)
            .is_some_and(|token| token.is_symbol(b'='))
        {
            return;
        }
        let expression = pattern_close + 2;
        let capture_call = self.capture_call(expression, "captures");
        let else_keyword = capture_call
            .as_ref()
            .map(|(_, close)| close + 1)
            .filter(|index| {
                tokens
                    .get(*index)
                    .is_some_and(|token| token.is_ident("else"))
            })
            .or_else(|| self.find_top_level_ident(expression, "else"));
        let Some(else_keyword) = else_keyword else {
            return;
        };
        let else_open = else_keyword + 1;
        if !tokens
            .get(else_open)
            .is_some_and(|token| token.is_symbol(b'{'))
        {
            return;
        }
        let Some(else_close) = self.parsed.matching(else_open) else {
            return;
        };
        let semicolon = else_close + 1;
        if !tokens
            .get(semicolon)
            .is_some_and(|token| token.is_symbol(b';'))
        {
            return;
        }
        let scope_id = self.parsed.scope_at(tokens[start].start);
        let value = capture_call.map_or(BindingValue::Unknown, |(contract, _)| {
            BindingValue::Captures(contract)
        });
        self.add_binding(&name, tokens[semicolon].end, scope_id, value);
    }

    fn some_capture_pattern(&self, start: usize) -> Option<(String, usize)> {
        let tokens = &self.parsed.tokens;
        if !tokens
            .get(start)
            .is_some_and(|token| token.is_ident("Some"))
            || !tokens
                .get(start + 1)
                .is_some_and(|token| token.is_symbol(b'('))
        {
            return None;
        }
        let close = self.parsed.matching(start + 1)?;
        let mut name = start + 2;
        while tokens
            .get(name)
            .is_some_and(|token| token.is_ident("ref") || token.is_ident("mut"))
        {
            name += 1;
        }
        let identifier = tokens.get(name)?.identifier()?;
        (name + 1 == close).then(|| (identifier.to_owned(), close))
    }

    fn capture_call(&self, start: usize, method: &str) -> Option<(Arc<CaptureContract>, usize)> {
        let (receiver_end, argument_open) = self.receiver_method_call(start, method)?;
        let contract = self.capture_contract_for_receiver(start, receiver_end)?;
        let close = self.parsed.matching(argument_open)?;
        Some((contract, close))
    }

    pub(super) fn receiver_method_call(
        &self,
        start: usize,
        method: &str,
    ) -> Option<(usize, usize)> {
        let column = RECEIVER_METHODS
            .iter()
            .position(|candidate| *candidate == method)?;
        // A receiver starts before its method dot, never at that dot.
        let next = receiver_continuation(&self.parsed.tokens, &self.parsed.pairs, start)?;
        let dot = self.parsed.receiver_calls[next][column];
        (dot < self.parsed.tokens.len()).then_some((dot, dot + 2))
    }

    pub(super) fn capture_contract_for_receiver(
        &self,
        start: usize,
        receiver_end: usize,
    ) -> Option<Arc<CaptureContract>> {
        let Some((name, offset)) = self.bare_receiver_name(start, receiver_end) else {
            return Some(Arc::new(CaptureContract::group_zero()));
        };
        match self.resolve(name, offset) {
            Some(BindingValue::Regex(contract)) => Some(Arc::clone(contract)),
            Some(BindingValue::DynamicRegex) | None => {
                Some(Arc::new(CaptureContract::group_zero()))
            }
            Some(BindingValue::Captures(_) | BindingValue::RegexSlice | BindingValue::Unknown) => {
                None
            }
        }
    }

    fn bare_receiver_name(&self, start: usize, end: usize) -> Option<(&str, usize)> {
        let (start, end) = self.bare_receiver_bounds(start, end);
        if start + 1 != end {
            return None;
        }
        let token = self.parsed.tokens.get(start)?;
        Some((token.identifier()?, token.start))
    }

    fn bare_receiver_bounds(&self, mut start: usize, mut end: usize) -> (usize, usize) {
        while start < end {
            if self.is_parenthesized_receiver(start, end) {
                start += 1;
                end -= 1;
                continue;
            }
            if self.is_receiver_prefix(start) {
                start += 1;
                continue;
            }
            break;
        }
        (start, end)
    }

    fn is_parenthesized_receiver(&self, start: usize, end: usize) -> bool {
        self.parsed.tokens[start].is_symbol(b'(') && self.parsed.matching(start) == Some(end - 1)
    }

    fn is_receiver_prefix(&self, index: usize) -> bool {
        let token = &self.parsed.tokens[index];
        matches!(token.symbol(), Some(b'&' | b'*')) || token.is_ident("mut")
    }
}
