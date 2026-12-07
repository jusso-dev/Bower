from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import importlib.util
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError, URLError
from urllib.request import Request

TOOLS = Path(__file__).resolve().parents[1]


def load_external_links():
    spec = importlib.util.spec_from_file_location("check_external_links", TOOLS / "check_external_links.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _FakeResponse:
    def __init__(self, status: int) -> None:
        self.status = status

    def getcode(self) -> int:
        return self.status

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class ExternalLinkCheckTests(unittest.TestCase):
    def test_skips_example_private_and_placeholder_urls(self):
        mod = load_external_links()
        skipped = [
            "https://example.gov.au/docs",
            "https://api.example.com/v1/events",
            "http://localhost:4320/health",
            "http://127.0.0.1:4320/",
            "http://192.0.2.10:8080/ingest",
            "http://10.0.0.5/internal",
            "https://collector.bower.test/v1",
            "https://learn.microsoft.com/{tenant}/overview",
            "mailto:security@example.gov.au",
        ]
        for url in skipped:
            with self.subTest(url=url):
                self.assertTrue(mod.is_skipped_url(url))

        self.assertFalse(mod.is_skipped_url("https://github.com/jusso-dev/Bower"))
        self.assertFalse(mod.is_skipped_url("https://learn.microsoft.com/en-us/azure/sentinel/"))

    def test_rejects_missing_site_directory_and_accepts_empty_existing_site(self):
        mod = load_external_links()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual(mod.collect_external_links(root), {})
            missing = root / "does-not-exist"
            with self.assertRaises(FileNotFoundError):
                mod.collect_external_links(missing)
            self.assertEqual(mod.main([str(missing)]), 1)

    def test_collects_and_deduplicates_without_fragments(self):
        mod = load_external_links()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "a.html").write_text(
                '<a href="https://github.com/jusso-dev/Bower#readme">One</a>'
                '<a href="https://example.gov.au/demo">Skip</a>'
                '<a href="/Bower/local/">Local</a>',
                encoding="utf-8",
            )
            (root / "b.html").write_text(
                '<a href="https://github.com/jusso-dev/Bower#install">Two</a>',
                encoding="utf-8",
            )
            links = mod.collect_external_links(root)
        self.assertEqual(links, {"https://github.com/jusso-dev/Bower": ["a.html", "b.html"]})

    def test_safe_redirect_handler_blocks_disallowed_targets_and_allows_public(self):
        mod = load_external_links()
        handler = mod._SafeRedirectHandler()
        req = Request("https://github.com/jusso-dev/Bower", method="HEAD")

        with self.assertRaisesRegex(URLError, "disallowed destination"):
            handler.redirect_request(req, None, 302, "Found", {}, "http://127.0.0.1:4320/admin")

        redirected = handler.redirect_request(req, None, 302, "Found", {}, "https://learn.microsoft.com/en-us/")
        self.assertIsNotNone(redirected)
        self.assertEqual(redirected.full_url, "https://learn.microsoft.com/en-us/")

    def test_retry_after_parses_seconds_and_http_date_and_defers_over_budget(self):
        mod = load_external_links()
        now = datetime(2026, 12, 6, 0, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(mod.parse_retry_after({"Retry-After": "45"}, now=now), 45.0)
        future_date = format_datetime(now + timedelta(seconds=30), usegmt=True)
        self.assertEqual(mod.parse_retry_after({"Retry-After": future_date}, now=now), 30.0)

        sleeps: list[float] = []
        calls = 0

        def throttled_then_ok(req, timeout=15.0):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise HTTPError(req.full_url, 429, "Too Many Requests", {"Retry-After": "25"}, None)
            return _FakeResponse(200)

        ok, detail = mod.probe_url(
            "https://docs.python.org/rate-limited",
            retries=1,
            max_retry_wait=60.0,
            opener=throttled_then_ok,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(ok)
        self.assertEqual(detail, "HTTP 200")
        self.assertEqual(sleeps, [25.0])

        over_budget_sleeps: list[float] = []

        def long_throttle(req, timeout=15.0):
            raise HTTPError(req.full_url, 429, "Too Many Requests", {"Retry-After": "120"}, None)

        ok, detail = mod.probe_url(
            "https://docs.python.org/long-wait",
            retries=2,
            max_retry_wait=60.0,
            opener=long_throttle,
            sleep_fn=over_budget_sleeps.append,
        )
        self.assertFalse(ok)
        self.assertIn("deferred", detail)
        self.assertEqual(over_budget_sleeps, [])

    def test_head_405_falls_back_to_get_and_404_fails(self):
        mod = load_external_links()
        seen: list[tuple[str, str]] = []

        def fake_opener(req, timeout=15.0):
            seen.append((req.get_method(), req.full_url))
            if req.full_url.endswith("/head-blocked"):
                if req.get_method() == "HEAD":
                    raise HTTPError(req.full_url, 405, "Method Not Allowed", {}, None)
                return _FakeResponse(200)
            if req.full_url.endswith("/missing"):
                raise HTTPError(req.full_url, 404, "Not Found", {}, None)
            return _FakeResponse(200)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text(
                '<a href="https://docs.python.org/head-blocked">Fallback</a>'
                '<a href="https://docs.python.org/ok">OK</a>'
                '<a href="https://docs.python.org/missing">Missing</a>',
                encoding="utf-8",
            )
            total, failures, rate_limited = mod.check_site(root, retries=0, workers=2, opener=fake_opener)

        self.assertEqual(total, 3)
        self.assertEqual(len(failures), 1)
        self.assertEqual(rate_limited, [])
        self.assertEqual(failures[0][0], "https://docs.python.org/missing")
        self.assertEqual(failures[0][1], "HTTP 404")
        self.assertIn(("HEAD", "https://docs.python.org/head-blocked"), seen)
        self.assertIn(("GET", "https://docs.python.org/head-blocked"), seen)

    def test_user_agent_contains_no_url(self):
        # cyber.gov.au's WAF silently drops requests whose User-Agent carries a URL.
        mod = load_external_links()
        self.assertNotIn("://", mod.USER_AGENT)

    def test_own_repo_and_site_links_are_checked_locally(self):
        mod = load_external_links()
        probed: list[str] = []

        def fake_opener(req, timeout=15.0):
            probed.append(req.full_url)
            return _FakeResponse(200)

        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            repo = base / "repo"
            site = base / "site"
            (repo / "docs" / "guide").mkdir(parents=True)
            (repo / "docs" / "guide" / "a b.md").write_text("x", encoding="utf-8")
            (site / "guide").mkdir(parents=True)
            (site / "nopage").mkdir()
            (site / "nopage" / "report.html").write_text("", encoding="utf-8")
            (site / "guide" / "index.html").write_text(
                '<a href="https://github.com/jusso-dev/Bower/edit/main/docs/guide/a%20b.md">Edit</a>'
                '<a href="https://github.com/jusso-dev/Bower/tree/main/docs/guide">Tree</a>'
                '<a href="https://github.com/jusso-dev/Bower/blob/main/docs/gone.md">Gone</a>'
                '<link rel="canonical" href="https://jusso-dev.github.io/Bower/guide/">'
                '<a href="https://jusso-dev.github.io/Bower/">Home</a>'
                '<a href="https://jusso-dev.github.io/Bower/missing/">Missing page</a>'
                '<a href="https://jusso-dev.github.io/Bower/nopage/">Directory without index</a>'
                '<a href="https://github.com/jusso-dev/Bower/pull/1">PR</a>',
                encoding="utf-8",
            )
            (site / "index.html").write_text("", encoding="utf-8")
            (site / "404.html").write_text(
                '<link rel="canonical" href="https://jusso-dev.github.io/Bower/404.html/">', encoding="utf-8"
            )
            total, failures, rate_limited = mod.check_site(
                site, retries=0, workers=1, opener=fake_opener, repo_root=repo
            )

        self.assertEqual(total, 9)
        self.assertEqual(rate_limited, [])
        self.assertEqual(probed, ["https://github.com/jusso-dev/Bower/pull/1"])
        self.assertEqual(
            [url for url, _, _ in failures],
            [
                "https://github.com/jusso-dev/Bower/blob/main/docs/gone.md",
                "https://jusso-dev.github.io/Bower/missing/",
                "https://jusso-dev.github.io/Bower/nopage/",
            ],
        )

    def test_persistent_rate_limiting_is_reported_without_failing(self):
        mod = load_external_links()

        def throttled(req, timeout=15.0):
            if req.full_url.endswith("/throttled"):
                raise HTTPError(req.full_url, 429, "Too Many Requests", {"Retry-After": "300"}, None)
            raise HTTPError(req.full_url, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "index.html").write_text(
                '<a href="https://docs.python.org/throttled">Throttled</a>', encoding="utf-8"
            )
            total, failures, rate_limited = mod.check_site(root, retries=2, workers=1, opener=throttled)
            self.assertEqual(failures, [])
            self.assertEqual([url for url, _, _ in rate_limited], ["https://docs.python.org/throttled"])


if __name__ == "__main__":
    unittest.main()
