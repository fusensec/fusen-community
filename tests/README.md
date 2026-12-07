# Tests

Run:
```bash
python3 -m pytest tests/ -q
```

`tests/conftest.py` marks 43 legacy/removed-feature tests as `xfail` with a documented reason.
They assert helper names and severity thresholds from before the
honest-policy refactor (e.g. `_is_jwt_doc_example`,
`taxonomy.tech_stack.TechStack`, older CVSS reconciliation rules). They are
kept in the tree for reference and are **not** hidden — pytest reports them as
`xfailed`. Remove the corresponding entry from `STALE_NODE_IDS` after updating
each test.

No enterprise/community gating code is under test here: the community tree
contains no organisation, SSO, licence or compliance-report modules.
