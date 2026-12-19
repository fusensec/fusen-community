#!/usr/bin/env bash
# Fusen full local check — run after implementing a feature, before commit/push.
# Usage: scripts/check-all.sh [--quick]
#   --quick  auth/cli/scan-config tests that exist only; skips web build + audit
set -u
cd "$(dirname "$0")/.." || exit 1
FAIL=0
QUICK=0
[ "${1:-}" = "--quick" ] && QUICK=1
step() { echo; echo "=== $* ==="; }
run() { "$@" || FAIL=1; }

step "Identity / leftover check (expect no output)"
# --exclude=check-all.sh: this script contains the patterns it searches for,
# so without it the check would match itself and always fail.
if grep -rIn 'hamed-farid\|192\.168\.1\.156' . \
    --exclude=check-all.sh \
    --exclude-dir=.git --exclude-dir=node_modules \
    --exclude-dir=.venv --exclude-dir=venv \
    --exclude-dir=dist --exclude-dir=__pycache__ 2>/dev/null; then
  echo "FAIL: personal identity/LAN IP found"; FAIL=1
else echo "ok"; fi

step "Python compile"
COMPILE_PATHS=""
for p in main.py dast cloud sast shared core; do
  [ -e "$p" ] && COMPILE_PATHS="$COMPILE_PATHS $p"
done
# shellcheck disable=SC2086
run python3 -m compileall -q $COMPILE_PATHS

step "fusen doctor"
if command -v fusen >/dev/null; then run fusen doctor
else echo "skip: fusen not on PATH (activate venv)"; fi

step "pytest"
if [ "$QUICK" -eq 1 ]; then
  QUICK_TESTS=""
  for t in tests/test_auth_config.py tests/test_recorded_auth.py \
           tests/test_scan_config.py tests/test_cli.py; do
    [ -f "$t" ] && QUICK_TESTS="$QUICK_TESTS $t"
  done
  if [ -n "$QUICK_TESTS" ]; then
    # shellcheck disable=SC2086
    run python3 -m pytest $QUICK_TESTS -q
  else echo "skip: no quick test files found"; fi
else
  run python3 -m pytest -q
fi

step "gitleaks (secret scan)"
if command -v gitleaks >/dev/null; then
  run bash -c 'cd "$(git rev-parse --show-toplevel)" && gitleaks detect --source . --no-banner --redact'
elif [ -x "$HOME/.local/bin/gitleaks" ]; then
  run "$HOME/.local/bin/gitleaks" detect --source . --no-banner --redact
else echo "skip: gitleaks not installed (fusen setup)"; fi

step "Web build + production audit"
if [ "$QUICK" -eq 1 ]; then
  echo "skip: --quick"
elif [ -d web ]; then
  ( cd web && { [ -d node_modules ] || npm install; } && npm run build && npm audit --omit=dev ) || FAIL=1
else echo "skip: no web/"; fi

step "Extension JS syntax"
for f in extensions/*/popup.js extensions/*/content.js; do
  [ -f "$f" ] && { node --check "$f" && echo "ok $f" || FAIL=1; }
done

step "Git status"
if git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  git status --short || true
else echo "skip: not a git repo"; fi

echo
if [ "$FAIL" -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "SOME CHECKS FAILED"; fi
exit "$FAIL"
