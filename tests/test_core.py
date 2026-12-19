import io
import json
import unittest
from contextlib import redirect_stdout
from unittest import mock

from exposed.cli import main
from exposed.core import Hit, Probe, Target, is_hit, sort_hits
from exposed.scanner import ScanResult, normalize_base


def probe(path, confirm, status=200, body="", ctype="text/plain", length=10):
    t = Target(path, "secrets", "high", confirm)
    return Probe(t, f"https://x.test/{path}", status, ctype, length, body)


class IsHitTest(unittest.TestCase):
    def test_confirm_substring_match(self):
        p = probe(".env", ("=", "DB_"), body="DB_PASSWORD=secret\nAPP_ENV=prod")
        hit = is_hit(p)
        self.assertIsNotNone(hit)
        self.assertEqual(hit.severity, "high")

    def test_confirm_missing_is_no_hit(self):
        p = probe(".env", "=", body="<html>not found</html>")
        self.assertIsNone(is_hit(p))

    def test_non_200_is_no_hit(self):
        self.assertIsNone(is_hit(probe(".env", "=", status=404, body="DB_X=1")))

    def test_none_confirm_accepts_non_html(self):
        p = probe("backup.zip", None, body="PK\x03\x04binary", ctype="application/zip")
        self.assertIsNotNone(is_hit(p))

    def test_none_confirm_rejects_html(self):
        p = probe("backup.zip", None, body="<!DOCTYPE html><html>", ctype="text/html")
        self.assertIsNone(is_hit(p))

    def test_none_confirm_rejects_soft_404_body(self):
        # A site that returns the same generic 200 body for any missing path.
        body = "GENERIC NOT FOUND PAGE XYZ" * 20
        p = probe(".DS_Store", None, body=body, ctype="text/plain")
        self.assertIsNone(is_hit(p, soft_404_sample=body))

    def test_none_confirm_hit_when_body_differs_from_soft_404(self):
        p = probe("backup.zip", None, body="PK\x03\x04 real archive bytes", ctype="application/zip")
        self.assertIsNotNone(is_hit(p, soft_404_sample="generic 404 page body here"))

    def test_case_insensitive_confirm(self):
        p = probe(".git/config", "[core]", body="[CORE]\n\trepositoryformatversion = 0")
        self.assertIsNotNone(is_hit(p))


class SortTest(unittest.TestCase):
    def test_sort_by_severity(self):
        hits = [Hit("a", "", "info", "low", 200, ""), Hit("b", "", "vcs", "high", 200, "")]
        self.assertEqual([h.path for h in sort_hits(hits)], ["b", "a"])


class NormalizeTest(unittest.TestCase):
    def test_adds_scheme_and_slash(self):
        self.assertEqual(normalize_base("example.com"), "https://example.com/")
        self.assertEqual(normalize_base("https://x.com/app"), "https://x.com/app/")


class CliTest(unittest.TestCase):
    def test_json_and_fail_on(self):
        res = ScanResult("https://x.test/", hits=[
            Hit(".git/config", "https://x.test/.git/config", "vcs", "high", 200, "marker")],
            probed=40)
        with mock.patch("exposed.cli.Scanner") as S:
            S.return_value.run.return_value = res
            out = io.StringIO()
            with redirect_stdout(out):
                code = main(["x.test", "-f", "json", "--fail-on", "high"])
        data = json.loads(out.getvalue())[0]
        self.assertEqual(code, 2)
        self.assertEqual(data["hits"][0]["path"], ".git/config")

    def test_list(self):
        out = io.StringIO()
        with redirect_stdout(out):
            code = main(["--list"])
        self.assertEqual(code, 0)
        self.assertIn(".git/HEAD", out.getvalue())


if __name__ == "__main__":
    unittest.main()
