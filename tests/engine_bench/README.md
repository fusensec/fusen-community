# Engine benchmark harness

This directory holds the measurement harness for scanner-engine changes.
**It is what makes engine changes measurable.** Without a fixed target and
a repeatable command, a change to a check, a filter, a severity rule, or a
result cap can only be judged by eyeballing a couple of scans. With this
harness, every change produces a JSON report that can be diffed against a
baseline, so regressions (missed findings, new false positives, silent
severity downgrades, skipped checks) show up as numbers rather than
anecdotes.

Run it before and after any engine change and compare the reports. Treat the
committed baseline report as the expected result for the pinned target
versions.

## 1. Start local vulnerable targets

The harness scans deliberately vulnerable applications so that there is a
known set of real vulnerabilities to measure against. Start one or more of
these locally (Docker is the easiest route):

```bash
# OWASP Juice Shop (Node/Angular) — default port 3000
docker run --rm -d -p 3000:3000 --name juice-shop bkimminich/juice-shop

# crAPI (OWASP CRUD API) — default port 8888
# Clone https://github.com/OWASP/crAPI and follow its compose instructions:
docker compose -f crAPI/docker-compose.yml up -d

# DVWA (PHP/MySQL) — default port 80 via the bundled Apache image
docker run --rm -d -p 8080:80 --name dvwa vulnerables/web-dvwa
```

Wait for each app to become healthy before scanning (Juice Shop prints
`Server listening on ...` when ready). Keep the image tags pinned: a target
that silently upgrades changes the ground truth and makes two reports
incomparable.

## 2. Run a benchmark

From the repository root (or from this directory, adjusting the import path
as needed):

```bash
python tests/engine_bench/run_bench.py --target http://localhost:3000
```

Common variants:

```bash
# Choose a scan profile (passed through to the scanner when supported)
python tests/engine_bench/run_bench.py \
    --target http://localhost:3000 --profile full

# Write the report somewhere specific (default: engine_bench_report.json)
python tests/engine_bench/run_bench.py \
    --target http://localhost:3000 --output results/baseline.json
```

The script needs the scanner package importable (e.g. run after
`pip install -e .`, or with the repository root on `PYTHONPATH`). If the
scanner is not installed, it prints a clear message and exits without
fetching URLs or running external commands — it never fails with a cryptic
`ModuleNotFoundError`.

## 3. The JSON report

`run_bench.py` writes a JSON report containing at least:

- `counts_by_severity` — number of findings per severity (critical, high,
  medium, low, info, unknown).
- `counts_by_verdict` — number of findings per verdict (e.g. confirmed,
  true positive, false positive, uncertain).
- `filter_reasons` — a list of the `filter_reason` values on findings that
  were tagged during pre-triage filtering, with counts. This exposes
  *why* results were dropped before triage.
- `check_coverage` — a list of checks with their execution status
  (`executed` / `skipped` / `error`) and any skip reason.
- `result_integrity` — checks that no finding was downgraded or dropped by
  the legacy caps (see below).

The report also records the target, profile, and generation time so that
two runs can be compared.

## 4. What the metrics mean

### True-positive rate (TPR) against known vulnerabilities

Of the vulnerabilities that the pinned target is *known* to contain (from
its release notes / a maintained ground-truth list), how many did the
engine report? `TPR = found / known`. A TPR drop after a change means the
engine started missing real issues — the most dangerous regression because
a zero-finding scan looks successful. Maintain a ground-truth list per
target and compare `counts_by_verdict` and finding IDs/rule IDs against it.

### False-positive count

How many reported findings are *not* real issues on this target. Track the
absolute count (and ideally the false-positive rate). A change that raises
TPR but also floods the report with false positives is usually not a win:
it trains operators to ignore results. `counts_by_verdict` and
`filter_reasons` are the raw material for this metric.

### Severity accuracy (declared vs expected)

For each known vulnerability, compare the severity the engine assigned
with the severity in the ground-truth list (e.g. from the CVE/CVSS data).
A correct finding at the wrong severity can cause a critical issue to be
deprioritised. Diff `counts_by_severity` between runs and investigate any
shift that is not explained by a ground-truth change.

### Coverage (checks executed vs skipped)

`check_coverage` records which checks actually ran and which were skipped
or errored. A scan that reports zero findings because every check was
skipped is a *failed* scan, not a clean one. Compare the executed/skipped
lists between runs; an increase in skipped checks is a regression even if
the finding counts look fine.

### Result-integrity checks (no finding downgraded or dropped by the old caps)

Historically, caps in the result pipeline could silently downgrade a
finding's severity or drop a finding entirely once a limit was hit. The
`result_integrity` section verifies that:

- every finding that the engine produced is present in the report (nothing
  was dropped by a cap);
- no finding's severity differs from the value the check produced (nothing
  was downgraded);
- no `filter_reason` was applied to a finding that should have been kept.

Any non-empty integrity violation is a hard failure of the benchmark.
This is the guard against the "zero findings that look successful" failure
mode that the fail-safe patches were designed to eliminate.

## 5. Using the harness in practice

1. Pin the target image versions and keep a ground-truth file per target.
2. Run the harness on the current (baseline) engine; save the report.
3. Make the engine change.
4. Run the harness again with the same target/profile; save the new report.
5. Diff the two reports. TPR must not drop, false positives must not rise
   unexpectedly, severities must match ground truth, coverage must not
   shrink, and `result_integrity` must be clean.

Because the harness makes all of these dimensions explicit and repeatable,
it turns "I think this change is better" into a measured statement.
