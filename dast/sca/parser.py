"""Extract (library, version) pairs from script URLs and file content.

Three-tier priority:

  1. Query parameter (?v=3.6.0, ?ver=, ?version=)
  2. Filename pattern (jquery-3.6.0.min.js)
  3. Content banner (/*! jQuery v3.6.0 ... */)

The content-banner path is what catches legacy libraries whose
filenames carry no version — Prototype.js, Scriptaculous,
Mootools, and older jQuery versions all ship version banners.

Also exposes ``is_known_library_url`` used by the DAST check to
decide whether to fingerprint a same-origin script whose filename
matches a well-known library.
"""
from __future__ import annotations

import re
from typing import Optional, Tuple
from urllib.parse import urlparse, parse_qs


# ====================================================================
# Filename patterns
# ====================================================================
# FIXED: The version group no longer uses `(?:[-.][\w.]+)?` which 
# greedily swallowed ".min". It now uses `(?:-[a-zA-Z0-9.]+)?` so
# it only matches hyphenated pre-releases like "-beta.1", leaving
# ".min" to be caught by the explicit `(?:\.min)?` group.
_FILENAME_AT_VERSION = re.compile(
    r"^(?P<name>[a-zA-Z][\w.-]*?)@"
    r"(?P<version>\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?)"
    r"(?:\.min)?\.(?P<ext>js|css|mjs)$"
)

_FILENAME_DASH_VERSION = re.compile(
    r"^(?P<name>[a-zA-Z][\w.-]*?)[-._]"
    r"(?P<version>\d+\.\d+(?:\.\d+)?(?:-[a-zA-Z0-9.]+)?)"
    r"(?:\.min)?\.(?P<ext>js|css|mjs)$"
)

_FILENAME_DOT_VERSION = re.compile(
    r"^(?P<name>[a-z][a-z0-9]*?)"
    r"\.(?P<version>\d+\.\d+(?:\.\d+)?)"
    r"\.(?P<ext>js|css|mjs)$"
)

_FILENAME_PATTERNS = (
    _FILENAME_AT_VERSION,
    _FILENAME_DASH_VERSION,
    _FILENAME_DOT_VERSION,
)


# ====================================================================
# Names that should never be treated as a library
# ====================================================================
_FALSE_POSITIVE_NAMES = {
    "index", "main", "app", "bundle", "vendor", "runtime",
    "polyfills", "scripts", "styles", "common", "chunk",
    "manifest", "init", "startup", "core", "module",
    "langutility", "utility", "utilities", "helpers", "util",
}


# ====================================================================
# Known library names
# ====================================================================
_KNOWN_LIBRARY_NAMES = {
    # Modern
    "jquery", "jquery-ui", "jquery-migrate",
    "bootstrap", "bootstrap.min",
    "angular", "angularjs", "angular-animate", "angular-route",
    "react", "react-dom", "react-router", "react-router-dom",
    "vue", "vue-router", "vuex",
    "moment", "dayjs", "luxon",
    "lodash", "underscore",
    "axios", "superagent",
    "d3", "three", "chart.js", "echarts", "highcharts",
    "handlebars", "mustache",
    "popper", "popper.js",
    "socket.io", "sockjs",
    "core-js", "regenerator-runtime",
    "babel-polyfill",
    "backbone", "ember", "knockout",
    # Legacy
    "prototype", "scriptaculous", "mootools",
    "yui", "ext-core", "dojo",
    "modernizr",
    "select2", "chosen",
    "tinymce", "ckeditor", "quill",
    "datatables", "fullcalendar",
    "swiper", "slick",
    "animate.css", "font-awesome", "fontawesome",
    "normalize.css", "reset.css",
}


# ====================================================================
# Content banner patterns
# ====================================================================
_VERSION = (
    r"(?P<version>\d+\.\d+(?:\.\d+){0,2}(?:[-.][a-zA-Z0-9.]+)?)"
)

_BANNER_PATTERNS = [
    # --- jQuery family ---
    (re.compile(
        rf"/\*!\s*jQuery\s+v{_VERSION}",
        re.IGNORECASE,
    ), "jquery"),
    (re.compile(
        rf"jQuery\s+JavaScript\s+Library\s+v?{_VERSION}",
        re.IGNORECASE,
    ), "jquery"),
    (re.compile(
        rf"jQuery\s+UI\s+-\s+v?{_VERSION}",
        re.IGNORECASE,
    ), "jquery-ui"),

    # --- Bootstrap ---
    (re.compile(
        rf"/\*!\s*Bootstrap\s+v{_VERSION}",
        re.IGNORECASE,
    ), "bootstrap"),

    # --- Prototype.js (comment banner) ---
    (re.compile(
        rf"Prototype\s+JavaScript\s+framework,\s*version\s+{_VERSION}",
        re.IGNORECASE,
    ), "prototype"),
    # --- Prototype.js (variable banner) ---
    (re.compile(
        rf"var\s+Prototype\s*=\s*\{{\s*Version\s*:\s*['\"]{_VERSION}",
        re.IGNORECASE,
    ), "prototype"),

    # --- Scriptaculous ---
    (re.compile(
        rf"script\.aculo\.us\s+v?{_VERSION}",
        re.IGNORECASE,
    ), "scriptaculous"),
    (re.compile(
        rf"//\s*script\.aculo\.us\s+{_VERSION}",
        re.IGNORECASE,
    ), "scriptaculous"),

    # --- Mootools ---
    (re.compile(
        rf"MooTools.*?version:?\s*{_VERSION}",
        re.IGNORECASE | re.DOTALL,
    ), "mootools"),
    (re.compile(
        rf"/\*!\s*MooTools\s+v?{_VERSION}",
        re.IGNORECASE,
    ), "mootools"),

    # --- Moment.js ---
    (re.compile(
        rf"/\*!\s*moment\.js\s*(?:version\s*:?\s*)?v?{_VERSION}",
        re.IGNORECASE,
    ), "moment"),

    # --- React / Vue / Lodash ---
    (re.compile(
        rf"@license\s+React\s+v{_VERSION}",
        re.IGNORECASE,
    ), "react"),
    (re.compile(
        rf"/\*!\s*Vue\.js\s+v?{_VERSION}",
        re.IGNORECASE,
    ), "vue"),
    (re.compile(
        rf"/\*!\s*[Ll]odash\s+{_VERSION}",
        re.IGNORECASE,
    ), "lodash"),

    # --- Angular ---
    (re.compile(
        rf"@license\s+AngularJS\s+v{_VERSION}",
        re.IGNORECASE,
    ), "angular"),
    (re.compile(
        rf"angular\.js\s+v{_VERSION}",
        re.IGNORECASE,
    ), "angular"),

    # --- Modernizr ---
    (re.compile(
        rf"Modernizr\s+{_VERSION}",
        re.IGNORECASE,
    ), "modernizr"),

    # --- YUI ---
    (re.compile(
        rf"YUI\s+{_VERSION}",
        re.IGNORECASE,
    ), "yui"),

    # --- Generic /*! <Name> vX.Y.Z ---
    (re.compile(
        rf"/\*!\s*(?P<name>[A-Za-z][\w.-]{{1,40}}?)\s+v{_VERSION}",
    ), None),

    # --- Generic //! <Name> vX.Y.Z on its own line ---
    (re.compile(
        rf"^\s*//!?\s*(?P<name>[A-Za-z][\w.-]{{1,40}}?)\s+v{_VERSION}",
        re.MULTILINE,
    ), None),
]


# ====================================================================
# Public API
# ====================================================================
def extract_library(url: str) -> Optional[Tuple[str, str]]:
    """Return (name, version) for a script/CSS URL, or None."""
    try:
        p = urlparse(url)
    except Exception:
        return None

    # Tier 1: query parameter.
    qs = parse_qs(p.query)
    for key in ("v", "ver", "version", "_v"):
        if key in qs:
            version = qs[key][0].strip()
            name = _name_from_path(p.path)
            if name and _looks_like_version(version):
                return name, version

    # Tier 2: filename pattern.
    filename = p.path.rsplit("/", 1)[-1]
    if not filename:
        return None
    for pat in _FILENAME_PATTERNS:
        m = pat.match(filename)
        if m:
            name = m.group("name").lower()
            if name in _FALSE_POSITIVE_NAMES:
                return None
            if len(name) < 2:
                return None
            
            version = m.group("version")
            # Defensive strip, just in case a weird regex edge-case
            # leaves a dot-suffix on the end.
            for suffix in (".min",):
                if version.endswith(suffix):
                    version = version[:-len(suffix)]
                    
            return name, version
    return None


def extract_from_content(content: str) -> Optional[Tuple[str, str]]:
    """Match content banners like ``/*! jQuery v3.6.0``.

    Reads the first 8 KB. Returns (name, version) or None.
    """
    if not content:
        return None
    head = content[:8192]
    for pat, name in _BANNER_PATTERNS:
        m = pat.search(head)
        if m:
            n = name or (m.group("name") or "").lower()
            n = n.strip().lower()
            if n in _FALSE_POSITIVE_NAMES or len(n) < 2:
                continue
            version = m.group("version")
            if not version:
                continue
            return n, version
    return None


def is_known_library_url(url: str) -> bool:
    """Return True if the URL's basename matches a known library."""
    try:
        path = urlparse(url).path
    except Exception:
        return False
    name = path.rsplit("/", 1)[-1].lower()
    for ext in (".js", ".css", ".mjs"):
        if name.endswith(ext):
            name = name[: -len(ext)]
            break
    if name.endswith(".min"):
        name = name[:-4]
    name = re.sub(r"[-._]\d[\d.]*.*$", "", name)
    if not name:
        return False
    if name in _KNOWN_LIBRARY_NAMES:
        return True
    for known in _KNOWN_LIBRARY_NAMES:
        if name.startswith(known):
            return True
    return False


def is_third_party(url: str, target_host: str) -> bool:
    """True if the URL is not same-origin."""
    try:
        p = urlparse(url)
        host = p.hostname or ""
        return host != target_host
    except Exception:
        return True


# ====================================================================
# Helpers
# ====================================================================
def _name_from_path(path: str) -> Optional[str]:
    filename = path.rsplit("/", 1)[-1]
    for ext in (".js", ".css", ".mjs"):
        if filename.lower().endswith(ext):
            filename = filename[: -len(ext)]
            break
    if filename.lower().endswith(".min"):
        filename = filename[:-4]
    for pat in _FILENAME_PATTERNS:
        m = pat.match(filename + ".js")
        if m:
            name = m.group("name").lower()
            if name in _FALSE_POSITIVE_NAMES:
                return None
            return name
    return filename.lower() or None


def _looks_like_version(s: str) -> bool:
    return bool(re.match(r"^\d+\.\d+", s))