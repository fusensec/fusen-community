# SAST, SCA and secrets

```bash
fusen sast .       # Semgrep + custom rules + Trivy SCA + Gitleaks
fusen sca .        # Trivy dependency vulnerabilities only
fusen secrets .    # Gitleaks secrets only
fusen image nginx:1.27
```

- **SAST**: Semgrep — Community's only SAST engine — plus built-in rules
  in `sast/rules/`. Bandit/gosec/Brakeman are Enterprise-only.
  `fusen sast` runs SAST + SCA + secrets together;
  `--no-sast/--no-sca/--no-secrets` skip individual phases.
  (`--no-custom-rules` to skip; `--no-sast` skips the phase).
- **SCA**: Trivy against dependency manifests/lockfiles and images. Keep
  data fresh with `fusen update-data` / [data-refresh](data-refresh.md).
- **Secrets**: Gitleaks. A finding means rotate the credential first, then
  remove it from history; suppressions do not un-leak a secret.
- **IaC (Enterprise only)**: Checkov configuration scanning. Community
  `fusen iac` prints an Enterprise-feature message.
- **Image**: container image reference or tar archive.

False positives: use `--baseline`/`--write-baseline` and
`sast-suppressions.yaml` (see [reports.md](reports.md)); `--include-fp`
shows filtered findings in the PDF. Gate CI with `--fail-on high`.
