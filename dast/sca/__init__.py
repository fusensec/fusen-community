"""SCA integration for DAST.

Two independent paths:

  * Local source SCA (``scanner.DastScaRunner``) — runs Trivy against
    a directory and returns dependency CVEs. Used when ``--source``
    is provided on the CLI.

  * Client-side library SCA (``LibraryDetector`` + ``osv_client``) —
    discovers libraries the browser actually loads, fingerprints
    their versions, and queries the OSV API. Runs on every DAST scan.
"""
from .scanner import DastScaRunner
from .library_check import ClientLibraryCheck

__all__ = ["DastScaRunner", "ClientLibraryCheck"]