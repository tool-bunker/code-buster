import unittest

from tool.check_self import FIXTURES, TEST_REVIEW, problems


def review(*findings):
    return {
        "schemaVersion": 3,
        "command": "review",
        "manifest": {"status": "complete"},
        "files": 4,
        "findings": [
            dict(code=code, path=path, line=line, mode=mode)
            for code, path, line, mode in findings
        ],
        "actionableFindingCount": sum(item[3] == "report" for item in findings),
        "advisorySummary": {"total": sum(item[3] == "count" for item in findings)},
        "detailedFindingCount": len(findings),
    }


class SelfCheckTest(unittest.TestCase):
    def test_production_requires_clean_report(self):
        self.assertEqual(problems(("review",), review()), [])
        for mode in ("count", "report"):
            report = review(("large-file", "src/lib.rs", 1, mode))
            self.assertTrue(problems(("review",), report))

    def test_advisory_without_details_fails(self):
        report = review()
        report["advisorySummary"]["total"] = 1
        self.assertTrue(problems(("review",), report))

    def test_requires_complete_nonempty_matching_scan(self):
        for change in ({"manifest": {"status": "partial"}}, {"files": 0},
                       {"command": "dead"}, {"schemaVersion": 2}):
            self.assertTrue(problems(("review",), {**review(), **change}))

    def test_fixtures_are_required_only_in_test_review(self):
        fixtures = list(FIXTURES.elements())
        self.assertEqual(problems(TEST_REVIEW, review(*reversed(fixtures))), [])
        self.assertTrue(problems(("review",), review(*fixtures)))
        self.assertTrue(problems(TEST_REVIEW, review(*fixtures[1:])))
        self.assertTrue(problems(TEST_REVIEW, review(*fixtures, fixtures[0])))

    def test_same_counts_cannot_hide_a_changed_finding(self):
        first, *others = FIXTURES.elements()
        code, path, line, mode = first
        moved = (code, path, line + 1, mode)
        errors = problems(TEST_REVIEW, review(moved, *others))
        self.assertEqual(len(errors), 2)
