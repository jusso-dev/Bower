import importlib.util
from pathlib import Path
import tempfile
import unittest
from urllib.error import HTTPError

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
            total, failures = mod.check_site(root, retries=0, workers=2, opener=fake_opener)

        self.assertEqual(total, 3)
        self.assertEqual(len(failures), 1)
        self.assertEqual(failures[0][0], "https://docs.python.org/missing")
        self.assertEqual(failures[0][1], "HTTP 404")
        self.assertIn(("HEAD", "https://docs.python.org/head-blocked"), seen)
        self.assertIn(("GET", "https://docs.python.org/head-blocked"), seen)


if __name__ == "__main__":
    unittest.main()
