use super::*;
use serde_json::Value;

fn checks(root: &TempDirectory, extra: &[&str]) -> Vec<(String, String, u64)> {
    let mut args = vec![
        "--advisory",
        "--all-findings",
        "--format=json",
        "--no-cache",
    ];
    args.extend_from_slice(extra);
    let output = run_root_command("review", &root.path, &args);
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut hits = Vec::new();
    for row in report["findings"].as_array().unwrap() {
        let id = row["code"].as_str().unwrap();
        if id.starts_with("test-") {
            assert_eq!(row["confidence"], "high");
            hits.push((
                row["path"].as_str().unwrap().to_string(),
                id.to_string(),
                row["line"].as_u64().unwrap(),
            ));
        }
    }
    hits.sort();
    hits
}

#[test]
fn test_quality_checks_selected_assertions_only() {
    let root = TempDirectory::new("test-quality");
    root.write("lib/demo.dart", b"void demo() { expect(true, isTrue); }");
    root.write(
        "test/upload_test.dart",
        br#"void main() {
  test('rejects empty upload', () {
    upload('');
    expect(
      true, isTrue,
    );
    expect(actual, actual);
    expect(true, isFalse);
    expect(result, expected);
    other.expect(true, isTrue);
    // expect(false, isFalse);
    print('expect(true, isTrue)');
  });
}"#,
    );
    root.write(
        "tests/test_result.py",
        br#"def test_result():
    assert True
    self.assertEqual(actual, actual)
    assert actual == actual
    self.assertEqual(actual, expected)
    assert False
    # assert True
    text = """
    assert True
    """
"#,
    );
    assert!(checks(&root, &[]).is_empty());
    assert_eq!(
        checks(&root, &["--include-tests"]),
        vec![
            (
                "test/upload_test.dart".into(),
                "test-constant-assertion".into(),
                4
            ),
            (
                "test/upload_test.dart".into(),
                "test-self-comparison".into(),
                7
            ),
            (
                "tests/test_result.py".into(),
                "test-constant-assertion".into(),
                2
            ),
            (
                "tests/test_result.py".into(),
                "test-self-comparison".into(),
                3
            ),
        ]
    );
    assert_eq!(
        checks(
            &root,
            &["--include-tests", "--only", "test-self-comparison"]
        )
        .len(),
        2
    );
}

#[test]
fn test_quality_uses_real_calls_and_preserves_intentional_checks() {
    let root = TempDirectory::new("test-cases");
    root.write(
        "tests/user.test.ts",
        br#"it('missing', () => { /* pending */ });
test('smoke', () => { start(); });
test('actual', async () => {
  expect(2).toBe(2); expect(true).toEqual(true);
  expect(result).toStrictEqual(result);
  try {
    expect(read()).toBe(3);
  } catch (e) { /* ignored */ }
  const get = vi.fn().mockReturnValue(3);
  expect(get()).toBe(3);
  const dependency = jest.fn().mockReturnValue(3);
  expect(run(dependency)).toBe(3);
  const stub = vi.fn().mockReturnValue(2);
  expect(stub()).toBe(3);
  try { expect(read()).toBe(4); } catch (e) { throw e; }
  try { read(); } catch {}
  expect(result).not.toEqual(result);
  expect(read()).toEqual(read());
  obj.expect(true).toBe(true);
});
const example = `test('fake', () => {}); expect(1).toBe(1);`;
// test('ignored', () => {});
test.skip('placeholder', () => {});
"#,
    );
    let hits = checks(&root, &["--include-tests"]);
    assert_eq!(
        hits,
        [
            ("test-constant-assertion", 4),
            ("test-mocks-subject", 10),
            ("test-self-comparison", 5),
            ("test-swallowed-failure", 7),
            ("test-without-verification", 1)
        ]
        .map(|(id, line)| ("tests/user.test.ts".into(), id.to_owned(), line))
    );
}

#[test]
fn test_quality_compares_unique_existing_tests_in_git_scope() {
    let root = TempDirectory::new("test-changes");
    let path = "tests/cart.test.js";
    git(&root.path, &["init", "-q"]);
    root.write(
        path,
        br#"it('price', () => {
  expect(total).toBe(3);
});
it('enabled', () => { verify(); });
it.skip('old', () => { verify(); });
it('duplicate', () => { verify(); });
it('duplicate', () => { verify(); });
it('other', () => { expect(value).toEqual(false); });
"#,
    );
    git(&root.path, &["add", "."]);
    commit_review_fixture(&root.path);
    root.write(
        path,
        br#"it('price', () => {
  expect(total).toBeDefined();
});
it.skip('enabled', () => { verify(); });
it.skip('old', () => { verify(); });
it.skip('duplicate', () => { verify(); });
it('other', () => { expect(different).toBeDefined(); });
it.skip('new', () => {});
"#,
    );
    assert!(checks(&root, &["--include-tests"]).is_empty());
    assert_eq!(
        checks(&root, &["--include-tests", "--changed"]),
        [("test-assertion-weakened", 2), ("test-newly-disabled", 4)].map(|(id, line)| (
            path.into(),
            id.to_owned(),
            line
        ))
    );
}

#[test]
fn test_quality_respects_source_role_overrides() {
    let root = TempDirectory::new("test-policy");
    root.write(
        "code-buster.toml",
        br#"[classification]
test = ['checks/**']
generated = ['checks/build.ts']
production = ['tests/example.ts']
"#,
    );
    for path in ["checks/case.ts", "checks/build.ts", "tests/example.ts"] {
        root.write(path, b"expect(true).toEqual(true);");
    }
    assert_eq!(
        checks(&root, &["--include-tests"]),
        vec![("checks/case.ts".into(), "test-constant-assertion".into(), 1)]
    );
}

#[test]
fn test_quality_native_assertions_and_empty_tests() {
    let root = TempDirectory::new("native-assertions");
    root.write(
        "src/lib.rs",
        br##"fn normal() { assert!(true); }
#[cfg(test)]
mod tests {
    #[test]
    fn checks() {
        assert_eq!(
            value, value,
        );
        assert!(true);
        assert_eq!(read(), read());
        assert_eq!(value, expected);
        let sample = r#"assert_eq!(3, 3);"#;
    }
    #[tokio::test] async fn empty() { /* pending */ }
    #[test] #[ignore] fn later() {}
}"##,
    );
    root.write(
        "cart_test.go",
        br#"package cart
func TestPrice(t *testing.T) {
    require.Equal(t, price, price)
    assert.False(t, false)
    require.Equal(t, price, expected)
    assert.True(t, false)
    other.assert.Equal(t, value, value)
    _ = `require.Equal(t, value, value)`
}
func TestEmpty(t *testing.T) {}
func TestHelper() {}
"#,
    );
    root.write(
        "src/test/java/CartTest.java",
        br#"class CartTest {
    @Test void price() {
        Assertions.assertEquals(price, price);
        assertTrue(true);
        assertFalse(true);
        assertEquals(value, expected);
        custom.assertSame(value, value);
        String example = "assertEquals(value, value)";
    }
    @Test public void empty() {}
    @Disabled @Test void later() {}
}"#,
    );
    let mut expected = Vec::new();
    for (path, constant, same, empty) in [
        ("cart_test.go", 4, 3, 10),
        ("src/lib.rs", 9, 6, 14),
        ("src/test/java/CartTest.java", 4, 3, 10),
    ] {
        expected.extend(
            [
                ("test-constant-assertion", constant),
                ("test-self-comparison", same),
                ("test-without-verification", empty),
            ]
            .map(|(id, line)| (path.into(), id.into(), line)),
        );
    }
    assert_eq!(checks(&root, &["--include-tests"]), expected);
}

#[test]
fn test_quality_cache_separates_inline_rust_tests_from_production() {
    let root = TempDirectory::new("inline-cache");
    root.write(
        "src/lib.rs",
        br#"fn live() { assert!(true); }
#[test] fn check() { assert!(true); }
"#,
    );
    let cache = TempDirectory::new("inline-cache-storage");
    for (include, count, hit) in [
        (false, 0, false),
        (true, 1, false),
        (true, 1, true),
        (false, 0, true),
    ] {
        let mut args = vec![
            "--cache-dir",
            cache.path.to_str().unwrap(),
            "--advisory",
            "--verbose",
            "--format=json",
            "--only",
            "test-constant-assertion",
        ];
        if include {
            args.push("--include-tests");
        }
        let result = run_root_command("review", &root.path, &args);
        assert!(result.status.success(), "{result:?}");
        let report: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(report["findings"].as_array().unwrap().len(), count);
        assert_eq!(report["manifest"]["cache"]["findingsHit"], hit);
    }
}

#[test]
fn test_quality_python_and_node_assertions() {
    let root = TempDirectory::new("python-node");
    root.write(
        "test_checks.py",
        br#"def test_sample(self):
    self.assertFalse(False)
    self.assertTrue(False)
    get = Mock(return_value=4)
    assert get() == 4
    try:
        assert actual == expected
    except AssertionError:
        pass
    try:
        assert read()
    except AssertionError:
        pass
        raise
    provider = Mock(return_value=3)
    assert use(provider) == 3
def test_empty():
    pass
def test_calls_helper():
    verify()
@pytest.mark.skip(reason="later")
def test_disabled():
    pass
"#,
    );
    root.write(
        "src/app.spec.ts",
        br#"test('checks', () => {
    assert.strictEqual(value, value);
    assert.ok(true);
    expect(false).toBeFalsy();
    assert.equal(value, expected);
    other.assert.strictEqual(value, value);
    expect(false).toBeTruthy();
    const get = jest.fn().mockReturnValue(3)
    expect(get()).toEqual(3);
});
xit('disabled', () => {});
"#,
    );
    assert_eq!(
        checks(&root, &["--include-tests"]),
        [
            ("src/app.spec.ts", "test-constant-assertion", 3),
            ("src/app.spec.ts", "test-constant-assertion", 4),
            ("src/app.spec.ts", "test-mocks-subject", 9),
            ("src/app.spec.ts", "test-self-comparison", 2),
            ("test_checks.py", "test-constant-assertion", 2),
            ("test_checks.py", "test-mocks-subject", 5),
            ("test_checks.py", "test-swallowed-failure", 7),
            ("test_checks.py", "test-without-verification", 17)
        ]
        .map(|(path, id, line)| (path.into(), id.into(), line))
    );
}

#[test]
fn test_quality_maps_new_disables_and_weaker_checks_to_edits() {
    let root = TempDirectory::new("multi-language-diff");
    git(&root.path, &["init", "-q"]);
    let sources = [
        (
            "src/lib.rs",
            "#[test]\nfn price() { check(); }",
            "#[test]\n#[ignore]\nfn price() { check(); }",
        ),
        (
            "cost_test.go",
            "package cost\nfunc TestCost(t *testing.T) { check() }\nfunc TestSlow(t *testing.T) { check() }",
            "package cost\nfunc TestCost(t *testing.T) { t.Skip(\"reason\"); check() }\nfunc TestSlow(t *testing.T) { if slow { t.Skip() }; check() }",
        ),
        (
            "tests/CartTest.java",
            "class CartTest {\n@Test void price() { check(); }\n@Test void size() { assertEquals(2, n); }\n}",
            "class CartTest {\n@Disabled @Test void price() { check(); }\n@Test void size() { assertNotNull(n); }\n}",
        ),
        (
            "test_cost.py",
            "def test_cost():\n    check()\ndef test_total():\n    assert total == 2\n",
            "@pytest.mark.skip(reason='later')\ndef test_cost():\n    check()\ndef test_total():\n    assert total is not None\n",
        ),
        (
            "tests/app.test.js",
            "it('ready', () => { check(); });",
            "xit('ready', () => { check(); });",
        ),
    ];
    for (path, before, _) in sources {
        root.write(path, before.as_bytes());
    }
    git(&root.path, &["add", "."]);
    commit_review_fixture(&root.path);
    for (path, _, after) in sources {
        root.write(path, after.as_bytes());
    }
    assert!(checks(&root, &["--include-tests"]).is_empty());
    assert_eq!(
        checks(&root, &["--include-tests", "--changed"]),
        [
            ("cost_test.go", "test-newly-disabled", 2),
            ("src/lib.rs", "test-newly-disabled", 2),
            ("test_cost.py", "test-assertion-weakened", 5),
            ("test_cost.py", "test-newly-disabled", 1),
            ("tests/CartTest.java", "test-assertion-weakened", 3),
            ("tests/CartTest.java", "test-newly-disabled", 2),
            ("tests/app.test.js", "test-newly-disabled", 1)
        ]
        .map(|(path, id, line)| (path.into(), id.into(), line))
    );
}

#[test]
fn test_quality_preserves_intentional_equality_and_real_failures() {
    let root = TempDirectory::new("equality-contracts");
    root.write(
        "src/lib.rs",
        br#"#[test] fn value_eq() { assert_eq!(a, a); }
#[test] fn value_round_trip() { assert_eq!(a, a); }
"#,
    );
    root.write(
        "tests/PriceTest.java",
        br#"@SpringBootTest class StartupTest {
    @Test void contextLoads() {}
    @Test void verifyOutput() {}
}
class PriceTest {
    @Test void testContextLoads() {}
    @Test void price_reflexive() { assertEquals(value, value); }
    @Test void price_is_correct() { assertEquals(value, value); }
}"#,
    );
    root.write(
        "test_output.py",
        br#"def test_equality():
    self.assertEqual(value, value)
def test_result():
    self.assertEqual(value, value)
    def test_helper():
        pass
    class TestSample:
        def test_empty(self):
            pass
class Record:
    def test_method(self):
        pass
class TestProcess:
    def test_pending(self):
        pass
from pytest_bdd import scenario
@scenario("checkout.feature", "purchase")
def test_checkout():
    pass
"#,
    );
    assert_eq!(
        checks(&root, &["--include-tests"]),
        [
            ("src/lib.rs", "test-self-comparison", 2),
            ("test_output.py", "test-self-comparison", 4),
            ("test_output.py", "test-without-verification", 14),
            ("tests/PriceTest.java", "test-self-comparison", 8),
            ("tests/PriceTest.java", "test-without-verification", 3),
            ("tests/PriceTest.java", "test-without-verification", 6)
        ]
        .map(|(path, id, line)| (path.into(), id.into(), line))
    );
}

#[test]
fn test_quality_distinguishes_runner_inputs_from_tests_of_fixtures() {
    let root = TempDirectory::new("runner-inputs");
    let source = br#"it('sample', () => { expect(true).toBe(true); });
it('noop', () => {});
it('ref', () => { expect(a).toBe(a); });
it('failure', () => { try { expect(actual).toBe(1); } catch {} });
"#;
    root.write("tests/browser/fixtures/nested.spec.ts", source);
    root.write(
        "tests/fixtures.spec.ts",
        br#"it('counts assertions', () => { expect.assertions(1); expect(1).toBe(1); });
it('loads records', () => { expect.assertions(1); expect(1).toBe(1); });
it('pending', () => {});
"#,
    );
    assert_eq!(
        checks(&root, &["--include-tests"]),
        [
            (
                "tests/browser/fixtures/nested.spec.ts",
                "test-swallowed-failure",
                4
            ),
            ("tests/fixtures.spec.ts", "test-constant-assertion", 2),
            ("tests/fixtures.spec.ts", "test-without-verification", 3)
        ]
        .map(|(path, id, line)| (path.into(), id.into(), line))
    );
}
