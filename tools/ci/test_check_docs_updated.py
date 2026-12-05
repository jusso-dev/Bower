import json
from pathlib import Path
import tempfile
import unittest

from check_docs_updated import evaluate, load_event_labels


class DocsUpdatedCheckTests(unittest.TestCase):
    def test_unrelated_or_test_only_changes_pass_without_docs(self):
        ok, _ = evaluate([
            "src/Bower.Core/QueueProcessor.cs",
            "tests/Bower.UnitTests/QueueTests.cs",
            "ui/Bower.Management.Web/src/pages/HomePage.test.tsx",
            "src/Bower.Cli/packages.lock.json",
            "src/Bower.Collector/Bower.Collector.csproj",
        ])
        self.assertTrue(ok)

    def test_user_facing_changes_require_docs_update(self):
        for path in (
            "src/Bower.Cli/Commands/PackCommand.cs",
            "src/Bower.Management.Api/ManagementApplication.cs",
            "src/Bower.Collector/CollectorSettings.cs",
            "src/Bower.Functions.Collector/FunctionSettings.cs",
            "schemas/policy/policy.schema.json",
            "ui/Bower.Management.Web/src/pages/AlertsPage.tsx",
        ):
            with self.subTest(path=path):
                ok, message = evaluate([path])
                self.assertFalse(ok)
                self.assertIn("documentation", message)

    def test_docs_update_satisfies_requirement(self):
        for doc_path in ("docs/reference/cli.md", "website/sidebars.ts", "README.md"):
            with self.subTest(doc_path=doc_path):
                ok, _ = evaluate(["src/Bower.Cli/Commands/PackCommand.cs", doc_path])
                self.assertTrue(ok)

    def test_documentation_or_dependencies_label_waives_requirement(self):
        for label in ("documentation", "Documentation", "dependencies"):
            with self.subTest(label=label):
                ok, message = evaluate(["src/Bower.Collector/CollectorSettings.cs"], labels={label})
                self.assertTrue(ok)
                self.assertIn("waived", message)

    def test_reads_labels_from_github_event_payload(self):
        with tempfile.TemporaryDirectory() as directory:
            event_file = Path(directory) / "event.json"
            event_file.write_text(
                json.dumps({"pull_request": {"labels": [{"name": "documentation"}, {"name": "enhancement"}]}}),
                encoding="utf-8",
            )
            labels = load_event_labels(event_file)
        self.assertEqual(labels, {"documentation", "enhancement"})


if __name__ == "__main__":
    unittest.main()
