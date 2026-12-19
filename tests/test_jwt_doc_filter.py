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
# --- Kept: real source files -------------------------------------
# --- Kept: non-JWT rules in doc files ----------------------------
# --- Filter wrapper preserves the drop list ----------------------
