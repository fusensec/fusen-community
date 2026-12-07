"""Verify the JWT-in-documentation filter."""
from core.models import Finding
from sast.orchestrator import SastOrchestrator


JWT_RULE = (
    "generic.secrets.security.detected-jwt-token.detected-jwt-token"
)


def _jwt(file_path: str) -> Finding:
    return Finding(
        source="SAST",
        rule_id=JWT_RULE,
        file_path=file_path,
        start_line=21,
        severity="HIGH",
        cwe=["CWE-321"],
    )


# --- Dropped: doc files -------------------------------------------
def test_adoc_file_is_dropped():
    assert SastOrchestrator._is_jwt_doc_example(
        _jwt("src/main/resources/lessons/jwt/documentation/JWT_decode.adoc")
    )


def test_markdown_file_is_dropped():
    assert SastOrchestrator._is_jwt_doc_example(
        _jwt("docs/api/auth.md")
    )


def test_rst_file_is_dropped():
    assert SastOrchestrator._is_jwt_doc_example(
        _jwt("README.rst")
    )


def test_txt_file_in_docs_path_is_dropped():
    assert SastOrchestrator._is_jwt_doc_example(
        _jwt("docs/examples/logs.txt")
    )


def test_doc_path_token_with_other_extension_is_dropped():
    assert SastOrchestrator._is_jwt_doc_example(
        _jwt("documentation/snippets/example.html")
    )


# --- Kept: real source files -------------------------------------
def test_java_file_is_kept():
    assert not SastOrchestrator._is_jwt_doc_example(
        _jwt("src/main/java/org/example/JwtTest.java")
    )


def test_yaml_file_is_kept():
    assert not SastOrchestrator._is_jwt_doc_example(
        _jwt("config/secrets.yaml")
    )


def test_html_file_is_kept():
    """An HTML file with a real embedded JWT must be flagged."""
    assert not SastOrchestrator._is_jwt_doc_example(
        _jwt("src/main/resources/templates/dashboard.html")
    )


# --- Kept: non-JWT rules in doc files ----------------------------
def test_non_jwt_rule_in_doc_file_is_kept():
    f = Finding(
        source="SAST",
        rule_id="generic.secrets.security.detected-aws-access-key-id",
        file_path="docs/setup.md",
        severity="CRITICAL",
        cwe=["CWE-798"],
    )
    assert not SastOrchestrator._is_jwt_doc_example(f)


# --- Filter wrapper preserves the drop list ----------------------
def test_filter_preserves_dropped_for_audit():
    kept, dropped = SastOrchestrator._filter_jwt_doc_examples([
        _jwt("docs/JWT_example.adoc"),
        _jwt("src/main/java/JwtHandler.java"),
    ])
    assert len(kept) == 1
    assert len(dropped) == 1
    assert dropped[0].file_path.endswith(".java") is False