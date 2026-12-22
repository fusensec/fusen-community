# Publishing Fusen Community

Maintainer guide: clean tree → GitHub → PyPI → GHCR Docker images → release.
Repo: https://github.com/fusensec/fusen-community · Version: `0.1.0` Alpha
(tag `v0.1.0-alpha`). Never publish from a dirty working tree or a zip of one.

## 1. Clean the tree

```bash
cd fusen-community
rm -rf reports/ .pytest_cache/ .dast_sca_cache/ .sast_cache/ \
       cloud/deploy/cloud/login.json cloud/deploy/cloud/dast.json
find . -name __pycache__ -type d -prune -exec rm -rf {} +
find . -name '.env' -o -name '*.pem' -o -name '*.key'   # must print nothing
```

Publish from a **fresh git history** so old commits can't leak secrets/reports:

```bash
rm -rf .git && git init -b main
git add -A
git ls-files | grep -E 'reports/|login\.json|dast\.json|(^|/)\.env$'  # must be empty
gitleaks detect --source . --no-git -v        # secret-scan before first push
git commit -m "Fusen Community 0.1.0-alpha"
git remote add origin https://github.com/fusensec/fusen-community.git
git push -u origin main
```

## Automated publish (preferred)

`.github/workflows/publish.yml` runs on `v*` tags: GHCR images
`ghcr.io/fusensec/fusen-community-{api,web,worker}` tagged with the git tag,
`alpha` and `latest` (linux/amd64), plus PyPI via Trusted Publishing
(environment `pypi`). Commit the workflow BEFORE tagging. After the first
successful run make GHCR packages public and update README install claims. (Done for v0.1.0-alpha.3: GHCR public, PyPI 0.1.0a4 live.)

## 2. Build & publish the pip package

```bash
python -m pip install --upgrade build twine
python -m build                 # dist/*.whl + dist/*.tar.gz
twine check dist/*
# Smoke-test the wheel in a clean venv:
python -m venv /tmp/fusen-test && /tmp/fusen-test/bin/pip install dist/*.whl
/tmp/fusen-test/bin/fusen --help
```

Upload to **TestPyPI first**, verify, then PyPI:

```bash
twine upload --repository testpypi dist/*
pip install --index-url https://test.pypi.org/simple/ fusen-community
twine upload dist/*             # real PyPI
```

Preferred: **PyPI Trusted Publishing** (OIDC, no stored token) — register
the GitHub repo/workflow as a trusted publisher in PyPI project settings
and publish from a release workflow with `pypa/gh-action-pypi-publish`.
Bump `version` in `pyproject.toml` for every upload; PyPI never allows
re-uploading the same version. Only claim `pip install fusen-community`
in the README once the package is actually live.

## 3. Build & push Docker images (GHCR)

Images: `ghcr.io/fusensec/fusen-community-{api,worker,web}`.
Tag every release with the version **and** `latest`.

```bash
echo "$GHCR_TOKEN" | docker login ghcr.io -u fusensec --password-stdin
# token needs write:packages; never commit it

cd cloud/deploy/cloud
for svc in api worker web; do
  docker build -f Dockerfile.$svc \
    -t ghcr.io/fusensec/fusen-community-$svc:v0.1.0-alpha \
    -t ghcr.io/fusensec/fusen-community-$svc:latest ../..
  docker push ghcr.io/fusensec/fusen-community-$svc:v0.1.0-alpha
  docker push ghcr.io/fusensec/fusen-community-$svc:latest
done
```

Adjust Dockerfile names/build context to the repo layout if they differ,
then make the GHCR packages **public** (package settings → visibility)
and verify an anonymous pull works:
`docker pull ghcr.io/fusensec/fusen-community-api:latest`.

> ⚠️ **Compose project name = volumes.** `docker compose -p <name>` prefixes
> volume names (`<name>_pg_data`, …). Changing the project name (e.g.
> `securityscanner-cloud` → `fusen-cloud`) creates **new empty volumes** —
> it does not migrate data. To rename safely: back up (`pg_dump` + MinIO),
> restore into the new project, verify, then retire the old one.
> Never use `docker compose down -v` on a stack whose data you need.

## 4. Release checklist

- [ ] Version bumped (`pyproject.toml`, web `package.json`), CHANGELOG dated
- [ ] Tests + web typecheck + gitleaks green in CI
- [ ] Fresh-clone test: Docker stack up, register, SAST + DAST scan, report
- [ ] Wheel smoke-tested; TestPyPI → PyPI upload verified
- [ ] GHCR images pushed (`vX.Y.Z` + `latest`), public, anonymous pull OK
- [ ] GitHub release created from tag with Alpha/known-limitations notes
- [ ] README claims match reality (install commands, image names, URLs)
- [ ] fusensec.dev updated (Community link, demo/Early Access CTAs)
