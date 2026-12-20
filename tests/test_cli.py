"""CLI parser/normalisation tests."""
import main


def _parse(argv):
    parser = main.build_parser()
    args = parser.parse_args(argv)
    main._normalize_args(parser, args)
    return args


def test_sca_mode_selects_only_sca_phase():
    a = _parse(["sca", "."])
    assert (a.no_sast, a.no_sca, a.no_secrets) == (True, False, True)


def test_secrets_mode_selects_only_secrets_phase():
    a = _parse(["secrets", "."])
    assert (a.no_sast, a.no_sca, a.no_secrets) == (True, True, False)


def test_fail_on_fills_both_gates():
    a = _parse(["all", ".", "https://example.com", "--fail-on", "high"])
    assert a.fail_sast_on == a.fail_dast_on == "HIGH"


def test_specific_gate_removed():
    import pytest
    with pytest.raises(SystemExit):
        _parse(["all", ".", "https://example.com", "--fail-dast-on", "critical"])


def test_checks_alias_and_format_sarif():
    a = _parse(["dast", "https://example.com", "--checks", "xss",
                "--format", "json,sarif"])
    assert a.scan_type == "xss" and a.sarif is True


def test_utility_modes_parse():
    for mode in ("doctor", "init", "update-data"):
        assert _parse([mode]).mode == mode
