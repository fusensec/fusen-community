"""Exposed-archive findings need real archive bytes, not a header substring."""
from __future__ import annotations

import asyncio

from dast.checks.backup_file_checks import _matches_candidate_shape


class _Page:
    def __init__(self, url):
        self.url = url

    async def content(self):
        return "<html><body>OK</body></html>"


class _Response:
    status = 200

    def __init__(self, body, ctype):
        self._body = body
        self._ctype = ctype

    async def all_headers(self):
        return {"content-type": self._ctype}

    async def body(self):
        return self._body


def _matches(candidate, body, ctype="application/zip, text/plain"):
    url = f"http://localhost:8888/health/{candidate}"
    return asyncio.run(_matches_candidate_shape(
        _Page(url), _Response(body, ctype), url, candidate,
    ))


def test_health_endpoint_ok_body_is_not_an_archive():
    assert _matches("backup.zip", b"OK") is False
    assert _matches("www.zip", b"OK") is False
    assert _matches("site.tar.gz", b"OK") is False


def test_real_zip_magic_bytes_are_accepted():
    assert _matches("backup.zip", b"PK\x03\x04" + b"\x00" * 64) is True


def test_real_gzip_magic_bytes_are_accepted():
    assert _matches("site.tar.gz", b"\x1f\x8b\x08" + b"\x00" * 64) is True


def test_zip_magic_with_html_content_type_still_accepted():
    # The bytes are definitive even if a proxy mislabels the response.
    assert _matches(
        "backup.zip", b"PK\x03\x04" + b"\x00" * 64, "text/html",
    ) is True
