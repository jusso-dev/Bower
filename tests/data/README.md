# Synthetic Australian identifier and redaction control corpus

Deterministic, stdlib-only synthetic data generator for #136 (Phase P4 redaction
verification). Every value is generated mathematically or drawn from official
fictional/test ranges (ACMA fictional Australian telephone numbers, RFC 2606
domains, RFC 5737 documentation IPs). Never commit real personal identifiers.

## Families covered

- **Positive controls (checksum-valid / structured synthetic values):**
  `au.tfn`, `au.medicare`, `au.abn`, `au.ihi`, `au.crn`, `au.driver-licence`,
  `id.phone.au`, `id.address`, `fin.bsb-account`, `fin.credit-card`,
  `secret.aws`, `secret.api-key`, `secret.jwt`.
- **Negative controls (near-miss look-alikes):** invalid-checksum TFN, Medicare,
  ABN, IHI, and Visa numbers plus benign order, semver, and reference strings.
- **Canary controls:** synthetic hostname, correlation ID, and application name
  that must survive redaction unchanged to prove the pipeline is not dropping
  everything.

## Run locally

```bash
python3 -m unittest discover -s tests/data -p 'test_*.py' -v
python3 tests/data/generate_synthetic_corpus.py --seed 20261206 --count 3
dotnet test --project tests/Bower.UnitTests --configuration Release \
  --filter-class "Bower.UnitTests.SyntheticAustralianCorpusTests"
```
