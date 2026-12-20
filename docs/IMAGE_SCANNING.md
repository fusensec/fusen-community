# Container image scanning

All editions can scan a container image for OS/package CVEs and embedded
secrets using Trivy's `image` mode. Findings use the same unified `Finding`
shape as SAST/SCA with an `IMAGE:` rule prefix.

## CLI

```bash
fusen image repo/name:tag --no-llm --format json,pdf -o scan.pdf
fusen image ./saved-image.tar --no-llm --format pdf,sarif
```

- Target is an image reference (`:tag` optional) or a saved `.tar` archive.
- `--profile` does not apply; image scans run through the Trivy image mode.
- Reports: PDF (default), JSON and SARIF (`--format sarif`).
- `--fail-on LEVEL` makes the CLI exit non-zero at/above a severity.

## GUI

New scan → **Container image** → enter an image reference or tar path →
submit. The scan appears in the normal scan list with engine `IMAGE`.

## Engine

- `sast/runners/image_runner.py` wraps `shared/runners/trivy_runner.py` with
  `scan_mode="image"`.
- Trivy command: `trivy image --format json --scanners vuln,secret ... <ref>`,
  adding `--input` for `.tar` archives.
- Image findings are marked high-confidence so CI/SARIF exports include them.
- Secrets are redacted in evidence.
- Cloud: `POST /api/v1/scans/image` with `{"image_ref": "..."}`; the worker
  calls `scanner_runner.run_image()` and uploads PDF/JSON/SARIF.

## Tests

```bash
python3 -m pytest tests/test_image_scanning.py -q
```

GUI/API image scans are asynchronous: submitting only queues the scan and opens its detail page; the worker pulls the image and runs Trivy. A submit timeout means the queue could not be reached, not that the scan is running in the request.
