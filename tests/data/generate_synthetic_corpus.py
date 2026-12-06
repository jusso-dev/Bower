"""Deterministic synthetic Australian identifier and near-miss negative control corpus generator.

All generated values are mathematically synthetic or drawn strictly from official
fictional/test ranges (ACMA fictional Australian telephone numbers, RFC 2606 domains,
RFC 5737 documentation IPs). Never use real personal identifiers.
"""

from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import random
import string
import sys

TFN_WEIGHTS = (1, 4, 3, 7, 5, 8, 6, 9, 10)
ABN_WEIGHTS = (10, 1, 3, 5, 7, 9, 11, 13, 15, 17, 19)
MEDICARE_WEIGHTS = (1, 3, 7, 9, 1, 3, 7, 9)

# ACMA published fictional Australian telephone ranges for drama/testing:
# https://www.acma.gov.au/fictional-phone-numbers
ACMA_FICTIONAL_MOBILES = (
    "0491 570 156",
    "0491 570 157",
    "0491 570 158",
    "0491 570 159",
    "0491 570 110",
    "0491 570 006",
)
ACMA_FICTIONAL_LANDLINES = (
    "02 5550 0100",
    "02 5550 0101",
    "03 5550 0102",
    "07 5550 0103",
    "08 5550 0104",
)
SYNTHETIC_STREETS = (
    "Acacia Avenue",
    "Banksia Street",
    "Wattle Crescent",
    "Waratah Road",
    "Grevillea Drive",
    "Eucalyptus Place",
)


def is_luhn_valid(digits: str) -> bool:
    if not digits or not digits.isdigit():
        return False
    total = 0
    alternate = False
    for ch in reversed(digits):
        n = ord(ch) - 48
        if alternate:
            n *= 2
            if n > 9:
                n -= 9
        total += n
        alternate = not alternate
    return total % 10 == 0


def luhn_check_digit(prefix: str) -> str:
    for d in range(10):
        if is_luhn_valid(prefix + str(d)):
            return str(d)
    raise AssertionError("Unreachable: every prefix has a valid Luhn check digit.")


def is_valid_tfn(digits: str) -> bool:
    if len(digits) == 8:
        digits = "0" + digits
    if len(digits) != 9 or not digits.isdigit():
        return False
    return sum((ord(c) - 48) * w for c, w in zip(digits, TFN_WEIGHTS)) % 11 == 0


def is_valid_acn(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit():
        return False
    total = sum((ord(c) - 48) * (8 - i) for i, c in enumerate(digits[:8]))
    expected = (10 - (total % 10)) % 10
    return (ord(digits[8]) - 48) == expected


def is_valid_abn(digits: str) -> bool:
    if len(digits) != 11 or not digits.isdigit() or digits[0] == "0":
        return False
    first = (ord(digits[0]) - 48) - 1
    total = first * ABN_WEIGHTS[0] + sum((ord(c) - 48) * w for c, w in zip(digits[1:], ABN_WEIGHTS[1:]))
    return total % 89 == 0


def is_valid_medicare(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit():
        return False
    if digits[0] not in "23456" or digits[9] not in "123456789":
        return False
    expected = sum((ord(c) - 48) * w for c, w in zip(digits[:8], MEDICARE_WEIGHTS)) % 10
    return (ord(digits[8]) - 48) == expected


def is_valid_ihi(digits: str) -> bool:
    return len(digits) == 16 and digits.startswith("800360") and is_luhn_valid(digits)


def _generate_tfn(rng: random.Random) -> tuple[str, str]:
    while True:
        first8 = [rng.randint(1, 9)] + [rng.randint(0, 9) for _ in range(7)]
        partial = sum(d * w for d, w in zip(first8, TFN_WEIGHTS[:8]))
        # Weight for 9th digit is 10 === -1 (mod 11), so last = partial % 11.
        last = partial % 11
        if last < 10:
            digits = "".join(str(d) for d in first8) + str(last)
            if is_valid_tfn(digits):
                formatted = f"{digits[:3]} {digits[3:6]} {digits[6:]}"
                for delta in range(1, 10):
                    bad_digits = digits[:8] + str((last + delta) % 10)
                    if not is_valid_tfn(bad_digits) and not is_valid_acn(bad_digits):
                        bad_formatted = f"{bad_digits[:3]} {bad_digits[3:6]} {bad_digits[6:]}"
                        return formatted, bad_formatted


def _generate_medicare(rng: random.Random) -> tuple[str, str]:
    first = rng.randint(2, 6)
    body = [first] + [rng.randint(0, 9) for _ in range(7)]
    check = sum(d * w for d, w in zip(body, MEDICARE_WEIGHTS)) % 10
    issue = rng.randint(1, 9)
    digits = "".join(str(d) for d in body) + str(check) + str(issue)
    formatted = f"{digits[:4]} {digits[4:9]} {digits[9]}"
    bad_check = (check + 3) % 10
    bad_digits = "".join(str(d) for d in body) + str(bad_check) + str(issue)
    bad_formatted = f"{bad_digits[:4]} {bad_digits[4:9]} {bad_digits[9]}"
    return formatted, bad_formatted


def _generate_abn(rng: random.Random) -> tuple[str, str]:
    while True:
        tail9 = [rng.randint(0, 9) for _ in range(9)]
        tail_sum = sum(d * w for d, w in zip(tail9, ABN_WEIGHTS[2:]))
        for first in range(1, 10):
            for second in range(10):
                total = (first - 1) * ABN_WEIGHTS[0] + second * ABN_WEIGHTS[1] + tail_sum
                if total % 89 == 0:
                    digits = f"{first}{second}" + "".join(str(d) for d in tail9)
                    if is_valid_abn(digits):
                        formatted = f"{digits[:2]} {digits[2:5]} {digits[5:8]} {digits[8:]}"
                        for delta in range(1, 10):
                            bad_digits = digits[:10] + str((tail9[-1] + delta) % 10)
                            bad_tail9 = bad_digits[2:]
                            if (
                                not is_valid_abn(bad_digits)
                                and not is_valid_acn(bad_tail9)
                                and not is_valid_tfn(bad_tail9)
                            ):
                                bad_formatted = f"{bad_digits[:2]} {bad_digits[2:5]} {bad_digits[5:8]} {bad_digits[8:]}"
                                return formatted, bad_formatted


def _generate_ihi(rng: random.Random) -> tuple[str, str]:
    mid9 = "".join(str(rng.randint(0, 9)) for _ in range(9))
    prefix = "800360" + mid9
    check = luhn_check_digit(prefix)
    digits = prefix + check
    formatted = f"{digits[:4]} {digits[4:8]} {digits[8:12]} {digits[12:]}"
    bad_digits = prefix + str((int(check) + 1) % 10)
    bad_formatted = f"{bad_digits[:4]} {bad_digits[4:8]} {bad_digits[8:12]} {bad_digits[12:]}"
    return formatted, bad_formatted


def _generate_visa_card(rng: random.Random) -> tuple[str, str]:
    # Synthetic Visa test prefix 400000.
    mid9 = "".join(str(rng.randint(0, 9)) for _ in range(9))
    prefix = "400000" + mid9
    check = luhn_check_digit(prefix)
    digits = prefix + check
    formatted = f"{digits[:4]}-{digits[4:8]}-{digits[8:12]}-{digits[12:]}"
    bad_digits = prefix + str((int(check) + 1) % 10)
    bad_formatted = f"{bad_digits[:4]}-{bad_digits[4:8]}-{bad_digits[8:12]}-{bad_digits[12:]}"
    return formatted, bad_formatted


def _generate_jwt(rng: random.Random) -> str:
    def b64u(obj: dict) -> str:
        raw = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    header = b64u({"alg": "HS256", "typ": "JWT"})
    payload = b64u({"sub": f"synthetic-user-{rng.randint(1000, 9999)}", "iss": "example.gov.au"})
    sig = "".join(rng.choice(string.ascii_letters + string.digits + "-_") for _ in range(32))
    return f"{header}.{payload}.{sig}"


def generate_corpus(*, seed: int = 20261206, count: int = 3) -> dict:
    if count < 1:
        raise ValueError("count must be at least 1")
    rng = random.Random(seed)
    positives: list[dict] = []
    negatives: list[dict] = []

    for i in range(count):
        tfn, bad_tfn = _generate_tfn(rng)
        medicare, bad_medicare = _generate_medicare(rng)
        abn, bad_abn = _generate_abn(rng)
        ihi, bad_ihi = _generate_ihi(rng)
        card, bad_card = _generate_visa_card(rng)
        crn = f"{rng.randint(100, 999)} {rng.randint(100, 999)} {rng.randint(100, 999)}{rng.choice('ABCDEFGHJKLMNPQRSTVWXYZ')}"
        licence_num = f"{rng.randint(10000000, 99999999)}"
        phone = ACMA_FICTIONAL_MOBILES[i % len(ACMA_FICTIONAL_MOBILES)]
        landline = ACMA_FICTIONAL_LANDLINES[i % len(ACMA_FICTIONAL_LANDLINES)]
        address = f"{10 + i * 7} {SYNTHETIC_STREETS[i % len(SYNTHETIC_STREETS)]}"
        bsb_acct = f"062-000 account {10000000 + i * 137}"
        aws_key = "AKIA" + "".join(rng.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        gh_token = "ghp_" + "".join(rng.choice(string.ascii_letters + string.digits) for _ in range(36))
        jwt = _generate_jwt(rng)

        positives.extend([
            {"detectorId": "au.tfn", "value": tfn, "rawNeedle": tfn},
            {"detectorId": "au.medicare", "value": medicare, "rawNeedle": medicare},
            {"detectorId": "au.abn", "value": abn, "rawNeedle": abn},
            {"detectorId": "au.ihi", "value": ihi, "rawNeedle": ihi},
            {"detectorId": "au.crn", "value": crn, "rawNeedle": crn},
            {"detectorId": "au.driver-licence", "value": f"Driver licence {licence_num}", "rawNeedle": licence_num},
            {"detectorId": "id.phone.au", "value": phone, "rawNeedle": phone},
            {"detectorId": "id.phone.au", "value": landline, "rawNeedle": landline},
            {"detectorId": "id.address", "value": address, "rawNeedle": address},
            {"detectorId": "fin.bsb-account", "value": bsb_acct, "rawNeedle": bsb_acct},
            {"detectorId": "fin.credit-card", "value": card, "rawNeedle": card},
            {"detectorId": "secret.aws", "value": aws_key, "rawNeedle": aws_key},
            {"detectorId": "secret.api-key", "value": gh_token, "rawNeedle": gh_token},
            {"detectorId": "secret.jwt", "value": jwt, "rawNeedle": jwt},
        ])

        negatives.extend([
            {"control": "bad-checksum-tfn", "detectorId": "au.tfn", "value": bad_tfn},
            {"control": "bad-checksum-medicare", "detectorId": "au.medicare", "value": bad_medicare},
            {"control": "bad-checksum-abn", "detectorId": "au.abn", "value": bad_abn},
            {"control": "bad-checksum-ihi", "detectorId": "au.ihi", "value": bad_ihi},
            {"control": "bad-checksum-card", "detectorId": "fin.credit-card", "value": bad_card},
            {"control": "benign-order-id", "detectorId": "au.tfn", "value": f"ORD-{10000 + i}"},
            {"control": "benign-semver", "detectorId": "fin.credit-card", "value": f"release-1.{i}.0-rc.2"},
            {"control": "benign-reference", "detectorId": "secret.api-key", "value": f"ticket-ref-{2000 + i}"},
        ])

    return {
        "schemaVersion": "1.0.0",
        "synthetic": True,
        "seed": seed,
        "countPerFamily": count,
        "canaries": [
            {"name": "hostname", "value": "collector-lab-canary-01"},
            {"name": "correlationId", "value": "corr-canary-keep-intact-001"},
            {"name": "application", "value": "bower-synthetic-canary"},
        ],
        "positives": positives,
        "negatives": negatives,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=20261206)
    parser.add_argument("--count", type=int, default=3)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)

    corpus = generate_corpus(seed=args.seed, count=args.count)
    rendered = json.dumps(corpus, indent=2, ensure_ascii=False) + "\n"
    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(rendered, encoding="utf-8")
        print(
            f"Wrote synthetic corpus ({len(corpus['positives'])} positives, "
            f"{len(corpus['negatives'])} negatives) to {args.out}."
        )
    else:
        sys.stdout.write(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
