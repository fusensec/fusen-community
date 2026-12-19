"""Normalize a user-supplied container image source for Trivy.

Accepts plain OCI references, saved ``.tar`` paths, ``docker://`` refs and
web-style registry URLs (including Docker Hub repository links). Everything
is converted to a Trivy-compatible reference before the scan runs.
"""
from __future__ import annotations

from urllib.parse import unquote, urlsplit

_DOCKER_HUB_HOSTS = frozenset({
    "hub.docker.com", "docker.io", "www.docker.com", "index.docker.io",
})


def _query_tag(query: str) -> str:
    for part in query.split("&"):
        key, _, value = part.partition("=")
        if key.strip().lower() == "tag" and value.strip():
            return value.strip()
    return ""


def normalize_image_ref(value: str) -> str:
    """Return a Trivy-compatible image reference from any supported source.

    Raises ``ValueError`` with a user-facing message for invalid input.
    """
    ref = (value or "").strip()
    if not ref:
        raise ValueError("Image source is required.")

    if ref.lower().startswith("docker://"):
        rest = ref[len("docker://"):].strip()
        if not rest:
            raise ValueError("docker:// URL must include an image reference.")
        return rest

    if not ref.lower().startswith(("http://", "https://")):
        return ref

    parts = urlsplit(ref)
    host = (parts.netloc or "").lower()
    path = unquote(parts.path).strip("/")
    if not host:
        raise ValueError("URL must include a registry host.")
    if not path:
        raise ValueError("URL must include an image name after the host.")

    segments = [s for s in path.split("/") if s]

    if host in _DOCKER_HUB_HOSTS:
        # Docker Hub web UI: /r/<namespace>/<repo> or /_/<repo>
        if segments and segments[0] in ("r", "_"):
            segments = segments[1:]
        if not segments:
            raise ValueError("Docker Hub URL does not contain an image name.")
        ref = "/".join(segments)
        tag = _query_tag(parts.query)
        if tag and ":" not in ref.rsplit("/", 1)[-1]:
            ref = f"{ref}:{tag}"
        return ref

    # Generic registry URL: https://ghcr.io/org/image:tag
    ref = f"{host}/{'/'.join(segments)}"
    tag = _query_tag(parts.query)
    if tag and ":" not in ref.rsplit("/", 1)[-1]:
        ref = f"{ref}:{tag}"
    return ref
