import pytest
from main import build_parser, _EDITION

def parse(argv):
    return build_parser().parse_args(argv)

def test_sast_defaults_and_org():
    a = parse(["sast", "./src", "--fail-on", "high", "--format", "json,sarif"])
    assert a.mode == "sast" and a.fail_on == "HIGH"
    assert a.fail_sast_on == a.fail_dast_on == "HIGH"
    assert a.sarif and a.report_format == {"json"}
    if _EDITION == "community":
        assert a.org_id == "default"

def test_dast_checks_and_headed():
    a = parse(["dast", "https://example.com", "--checks", "xss"])
    assert a.scan_type == "xss" and a.headless is None
    a = parse(["dast", "https://example.com", "--headed"])
    assert a.headless is False

def test_scan_type_removed(capsys):
    with pytest.raises(SystemExit):
        parse(["dast", "https://x", "--scan-type", "xss"])
    assert "--checks" in capsys.readouterr().err

def test_bulk_parsing():
    a = parse(["dast", "bulk", "targets.txt", "--skip-failed", "--max-attempts", "2"])
    assert a.mode == "dast-bulk" and a.targets_file == "targets.txt"
    assert a.skip_failed and a.max_attempts == 2
    a = parse(["dast", "--targets-file", "targets.txt"])
    assert a.mode == "dast-bulk"

def test_aliases_and_typo(capsys):
    assert parse(["update"]).mode == "update-data"
    assert parse(["check"]).mode == "doctor"
    with pytest.raises(SystemExit):
        parse(["updat-data"])
    assert "Did you mean 'update-data'" in capsys.readouterr().err

def test_bulk_flags_not_on_single_dast():
    with pytest.raises(SystemExit):
        parse(["dast", "https://x", "--skip-failed"])

def test_org_id_rules(monkeypatch):
    monkeypatch.delenv("FUSEN_API_KEY", raising=False)
    if _EDITION == "enterprise":
        with pytest.raises(SystemExit):
            parse(["sast", "./src", "--server", "http://s", "--api-key", "k"])
        a = parse(["sast", "./src", "--server", "http://s", "--api-key", "k",
                   "--org-id", "org-1"])
        assert a.org_id == "org-1"
        # No server: org not required
        assert parse(["sast", "./src"]).org_id == ""
    else:
        a = parse(["sast", "./src", "--server", "http://s", "--api-key", "k"])
        assert a.org_id == "default"

def test_all_positional_url():
    a = parse(["all", "./src", "https://example.com"])
    assert a.dast_url == "https://example.com"
