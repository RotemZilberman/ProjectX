import hashlib
import unittest
from pathlib import Path

from tools.px_training.importers import ImportError, parse_report


IMPORTS = Path(__file__).parents[1] / "docs/examples/test-evidence/imports"


class ImporterTests(unittest.TestCase):
    def read(self, name):
        return (IMPORTS / name).read_bytes()

    def test_junit_is_normalized_and_raw_failure_text_is_dropped(self):
        raw = self.read("toy-a.junit.xml")
        result = parse_report("junit", raw)
        self.assertEqual(result["build"], "toy-a")
        self.assertEqual(result["summary"], {"passed": 0, "failed": 1, "total": 1})
        self.assertEqual(result["cases"], [{"case_id": "CASE-7", "outcome": "failed"}])
        self.assertEqual(result["sha256"], hashlib.sha256(raw).hexdigest())
        self.assertNotIn("one duplicate", str(result))

    def test_pytest_and_coverage_samples(self):
        pytest_result = parse_report("pytest", self.read("toy-b.pytest.json"))
        self.assertEqual(pytest_result["build"], "toy-b")
        self.assertEqual(pytest_result["summary"], {"passed": 2, "failed": 0, "total": 2})
        coverage_result = parse_report("coverage", self.read("toy-b.coverage.json"))
        self.assertEqual(coverage_result["summary"], {
            "covered": 6, "total": 8, "unit": "branch_outcome"
        })

    def test_rejects_unsupported_or_incomplete_evidence(self):
        bad = [
            ("junit", b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><testsuite name='toy-a'><testcase name='CASE-7'/></testsuite>"),
            ("junit", b"<testsuite name='toy-c'><testcase name='CASE-7'/></testsuite>"),
            ("pytest", b'{"build":"toy-a","tests":[{"nodeid":"OTHER-1","outcome":"passed"}]}'),
            ("pytest", b'{"build":"toy-a","tests":[]}'),
            ("pytest", b'{"tests":[{"nodeid":"CASE-7","outcome":"passed"}]}'),
            ("coverage", b'{"build":"toy-b","totals":{"covered_branches":9,"num_branches":8}}'),
            ("coverage", b'{"build":"toy-b","totals":{"covered_branches":1,"num_branches":2,"unit":"line"}}'),
            ("pytest", b'{"build":"toy-a","build":"toy-b","tests":[{"nodeid":"CASE-7","outcome":"passed"}]}'),
            ("junit", b"<testsuite name='toy-a' tests='2'><testcase name='CASE-7'/></testsuite>"),
            ("junit", b"<testsuite name='toy-a' build='toy-b'><testcase name='CASE-7'/></testsuite>"),
            ("junit", b"<testsuite name='toy-a'><properties><property name='build' value='toy-a'/><property name='build' value='toy-b'/></properties><testcase name='CASE-7'/></testsuite>"),
            ("pytest", b'{"build":[],"tests":[{"nodeid":"CASE-7","outcome":"passed"}]}'),
            ("pytest", b'{"build":"toy-a","tests":[{"nodeid":"CASE-7","outcome":"passed"}],"summary":{"passed":0,"failed":1,"total":1}}'),
        ]
        for kind, raw in bad:
            with self.subTest(kind=kind, raw=raw[:20]):
                with self.assertRaises(ImportError):
                    parse_report(kind, raw)

    def test_rejects_size_and_kind_errors(self):
        with self.assertRaises(ImportError):
            parse_report("pytest", b" " * (256 * 1024 + 1))
        with self.assertRaises(ImportError):
            parse_report("other", b"{}")

    def test_ignores_benign_pytest_fields_and_rejects_non_utf8_xml(self):
        raw = b'{"build":"toy-a","tests":[{"nodeid":"CASE-7","outcome":"failed","duration":0.2,"stdout":"private"}]}'
        result = parse_report("pytest", raw)
        self.assertNotIn("private", str(result))
        with self.assertRaises(ImportError):
            parse_report("junit", b"\xff<testsuite name='toy-a'/>")


if __name__ == "__main__":
    unittest.main()
