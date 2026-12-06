import json
from pathlib import Path
import re
import tempfile
import unittest

from generate_synthetic_corpus import (
    ACMA_FICTIONAL_LANDLINES,
    ACMA_FICTIONAL_MOBILES,
    generate_corpus,
    is_luhn_valid,
    is_valid_abn,
    is_valid_ihi,
    is_valid_medicare,
    is_valid_tfn,
    main,
)


def digits_only(value: str) -> str:
    return re.sub(r"\D", "", value)


class SyntheticCorpusGeneratorTests(unittest.TestCase):
    def test_generation_is_deterministic_for_a_seed(self):
        first = generate_corpus(seed=42, count=2)
        second = generate_corpus(seed=42, count=2)
        self.assertEqual(first, second)
        self.assertTrue(first["synthetic"])

    def test_all_checksum_positives_pass_and_near_miss_negatives_fail(self):
        corpus = generate_corpus(seed=20261206, count=5)
        validators = {
            "au.tfn": is_valid_tfn,
            "au.medicare": is_valid_medicare,
            "au.abn": is_valid_abn,
            "au.ihi": is_valid_ihi,
            "fin.credit-card": is_luhn_valid,
        }

        for entry in corpus["positives"]:
            det = entry["detectorId"]
            if det in validators:
                self.assertTrue(validators[det](digits_only(entry["value"])), f"Invalid positive for {det}: {entry['value']}")
            if det == "id.phone.au":
                self.assertIn(entry["value"], ACMA_FICTIONAL_MOBILES + ACMA_FICTIONAL_LANDLINES)

        for entry in corpus["negatives"]:
            if entry["control"].startswith("bad-checksum-"):
                det = entry["detectorId"]
                self.assertFalse(
                    validators[det](digits_only(entry["value"])),
                    f"Negative control unexpectedly passed checksum for {det}: {entry['value']}",
                )

    def test_cli_writes_valid_json_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            out_path = Path(directory) / "corpus.json"
            rc = main(["--seed", "7", "--count", "2", "--out", str(out_path)])
            self.assertEqual(rc, 0)
            loaded = json.loads(out_path.read_text(encoding="utf-8"))
        self.assertEqual(loaded["seed"], 7)
        self.assertEqual(len(loaded["positives"]), 28)
        self.assertEqual(len(loaded["negatives"]), 16)


if __name__ == "__main__":
    unittest.main()
