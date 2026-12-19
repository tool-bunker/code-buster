use super::{TestFile, direct};
use regex::Regex;
use std::sync::LazyLock;

impl TestFile<'_> {
    fn passing(&mut self, code: &str, pattern: &Regex, offset: usize) {
        for hit in pattern.find_iter(code) {
            if direct(code, hit.start()) {
                self.hits
                    .insert(offset + hit.start(), "test-constant-assertion");
            }
        }
    }

    pub(super) fn rust_assertions(&mut self, body: &str, offset: usize) {
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b((?:debug_)?assert_eq!)\s*\(\s*(\w+)\s*,\s*(\w+)\s*,?\s*\)").unwrap()
        });
        static TRUE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"\b(?:debug_)?assert!\s*\(\s*true\s*,?\s*\)").unwrap());
        self.equalities_at(body, &EQUAL, offset);
        self.passing(body, &TRUE, offset);
    }

    pub(super) fn go(&mut self, code: &str) {
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b((?:require|assert)\.(?:Equal|EqualValues))\s*\(\s*\w+\s*,\s*(\w+)\s*,\s*(\w+)\s*,?\s*\)").unwrap()
        });
        static TRUE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(?:require|assert)\.(?:True\s*\(\s*\w+\s*,\s*true|False\s*\(\s*\w+\s*,\s*false)\s*,?\s*\)").unwrap()
        });
        self.equalities(code, &EQUAL);
        self.passing(code, &TRUE, 0);
    }

    pub(super) fn java(&mut self, code: &str) {
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b((?:Assertions\.|Assert\.)?assertEquals)\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)")
                .unwrap()
        });
        static TRUE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(
                r"\b(?:Assertions\.|Assert\.)?assert(?:True\s*\(\s*true|False\s*\(\s*false)\s*\)",
            )
            .unwrap()
        });
        self.equalities(code, &EQUAL);
        self.passing(code, &TRUE, 0);
    }

    pub(super) fn node_assertions(&mut self, code: &str) {
        static EQUAL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(assert\.(?:equal|strictEqual|deepEqual|deepStrictEqual))\s*\(\s*(\w+)\s*,\s*(\w+)\s*,?\s*\)").unwrap()
        });
        static TRUE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\b(?:assert(?:\.ok)?\s*\(\s*true\s*\)|expect\s*\(\s*(?:true\s*\)\.toBeTruthy|false\s*\)\.toBeFalsy)\s*\(\s*\))").unwrap()
        });
        self.equalities(code, &EQUAL);
        self.passing(code, &TRUE, 0);
    }

    pub(super) fn python_assertions(&mut self, code: &str) {
        static TRUE: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"\bself\.assert(?:True\s*\(\s*True|False\s*\(\s*False)\s*,?\s*\)").unwrap()
        });
        static CATCH: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
            r"(?m)^([ \t]*)try:[ \t]*\r?\n([ \t]+)(assert[ \t]+[^\n]+|self\.assert\w+\([^\n]*\))[ \t]*\r?\n",
            r"([ \t]*)except[ \t]+AssertionError[ \t]*:[ \t]*\r?\n([ \t]+)pass[ \t]*\r?$"
        )).unwrap()
        });
        static MOCK: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
            r"(?m)^([ \t]*)(\w+)\s*=\s*(?:mock\.)?(?:Mock|MagicMock)\(\s*return_value\s*=\s*(True|False|\d+)\s*\)[ \t]*\r?\n",
            r"([ \t]*)(assert)\s+(\w+)\(\)\s*==\s*(True|False|\d+)[ \t]*\r?$"
        )).unwrap()
        });
        self.passing(code, &TRUE, 0);
        for hit in MOCK.captures_iter(code) {
            if hit[1] == hit[4]
                && hit[2] == hit[6]
                && hit[3] == hit[7]
                && let Some(call) = hit.get(5)
            {
                self.hits.insert(call.start(), "test-mocks-subject");
            }
        }
        for hit in CATCH.captures_iter(code) {
            let (Some(block), Some(assertion)) = (hit.get(0), hit.get(3)) else {
                continue;
            };
            if hit[1] != hit[4] || hit[2] != hit[5] {
                continue;
            }
            let next = code[block.end()..]
                .lines()
                .find(|line| !line.trim().is_empty());
            if next.is_some_and(|line| line.starts_with(&hit[5])) {
                continue;
            }
            self.hits
                .insert(assertion.start(), "test-swallowed-failure");
        }
    }
}
