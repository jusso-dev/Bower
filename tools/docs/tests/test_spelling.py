import importlib.util
from pathlib import Path
import tempfile
import unittest

TOOLS = Path(__file__).resolve().parents[1]


def load_spelling():
    spec = importlib.util.spec_from_file_location("check_spelling", TOOLS / "check_spelling.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SpellingCheckTests(unittest.TestCase):
    def test_detects_us_english_in_prose_and_ignores_code_and_urls(self):
        mod = load_spelling()
        sample = "\n".join([
            "---",
            "title: Behavior in frontmatter is ignored",
            "---",
            "# Heading",
            "",
            "Keep `behavior` in inline code and [links](https://example.com/behavior) untouched.",
            "Also ignore <Screenshot alt=\"color\" /> JSX attributes.",
            "<Screenshot",
            '  alt="color behavior"',
            "/>",
            "[api]: ../reference/authorization.md",
            "## Collector enrolment flow {#collector-enrollment-flow}",
            "````markdown",
            "```json",
            '{"behavior": "color", "authorization": "ok"}',
            "```",
            "color stays inside outer four-backtick fence",
            "````",
            "~~~yaml",
            "normalize: true",
            "~~~",
            "This prose checks behavior and authorization.",
        ])
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            doc = root / "sample.md"
            doc.write_text(sample, encoding="utf-8")
            wordlist = root / "wordlist.txt"
            wordlist.write_text("# empty\n", encoding="utf-8")
            errors = mod.check_paths([doc], wordlist_path=wordlist)
        self.assertEqual(len(errors), 2)
        self.assertIn(":22: use Australian English 'behaviour' instead of 'behavior'", errors[0])
        self.assertIn(":22: use Australian English 'authorisation' instead of 'authorization'", errors[1])

    def test_honours_project_wordlist_phrases_and_words(self):
        mod = load_spelling()
        sample = "Forward Security Command Center findings without custom behavior.\n"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            doc = root / "gcp.md"
            doc.write_text(sample, encoding="utf-8")
            wordlist = root / "wordlist.txt"
            wordlist.write_text("# GCP product\nSecurity Command Center\n", encoding="utf-8")
            errors = mod.check_paths([doc], wordlist_path=wordlist)
        self.assertEqual(len(errors), 1)
        self.assertIn("'behaviour' instead of 'behavior'", errors[0])

    def test_excludes_evidence_directory(self):
        mod = load_spelling()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            evidence = root / "evidence/run-1/summary.md"
            evidence.parent.mkdir(parents=True)
            evidence.write_text("Historical behavior snapshot.\n", encoding="utf-8")
            errors = mod.check_paths([root], wordlist_path=root / "missing.txt")
        self.assertEqual(errors, [])

    def test_repository_docs_pass_australian_english_check(self):
        mod = load_spelling()
        errors = mod.check_paths([mod.DEFAULT_DOCS_DIR], wordlist_path=mod.DEFAULT_WORDLIST)
        self.assertEqual(errors, [])


if __name__ == "__main__":
    unittest.main()
