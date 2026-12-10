# Bower Branded PDF & Word (DOCX) Documentation Builder

Builds customer-ready A4 PDF and Microsoft Word (`.docx`) editions of Bower's Azure and On-Premises hosting documentation styled in the **Kelpie operational brand palette** (deep operational navy `#0f172a`, action blue `#1d4ed8`, warm Kelpie amber `#b45309`, cool slate `#f1f5f9`).

## Usage

```bash
# Build all three PDF + DOCX packs into dist/docs/
bash tools/docs/branded/build.sh

# Build a single document pack
bash tools/docs/branded/build.sh --doc azure-hosting
bash tools/docs/branded/build.sh --doc on-prem-hosting
bash tools/docs/branded/build.sh --doc enterprise-hosting-complete
```

Requires `pandoc`, `weasyprint`, and `python3` (stdlib only).
