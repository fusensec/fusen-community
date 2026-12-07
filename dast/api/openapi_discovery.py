"""Discover and parse an OpenAPI or Swagger spec.

Tries a fixed list of well-known spec paths against the target's
origin, parses whichever format is found (JSON or YAML), and returns
a normalized ``OpenAPISpec`` the walker consumes.

Only the fields the walker needs are extracted:

  * base URL (from ``servers[0].url`` in 3.x, ``basePath`` in 2.0)
  * path -> method -> parameters (path, query, header, body)
  * body schema properties for JSON endpoints
  * example values for header parameters (used for auth tokens)
  * security requirement (so auth-gated endpoints can be skipped)

Discovery never raises. A target without a spec returns ``None``
and the walker is not run.

Safe exception stringification
------------------------------
Some Playwright exception objects raise from ``__str__`` when the
event loop state has already been torn down. Every ``logger.…``
call in the ``except`` blocks therefore stringifies defensively:
``type(e).__name__`` always succeeds, and ``str(e)[:200]`` is
guarded by a nested try/except.

``$ref`` resolution
-------------------
Body schemas that use ``$ref`` to point at ``components/schemas``
are resolved one level deep. That covers the vast majority of real
specs; deeper resolution adds complexity for marginal benefit.
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlparse

import yaml
from playwright.async_api import BrowserContext

logger = logging.getLogger(__name__)


_SPEC_PATHS = (
    "/openapi.json",
    "/openapi.yaml",
    "/openapi.yml",
    "/swagger.json",
    "/swagger.yaml",
    "/swagger/v1/swagger.json",
    "/api-docs",
    "/api-docs.json",
    "/api/openapi.json",
    "/.well-known/openapi.json",
    "/v3/api-docs",
)


def _safe_exc_str(e: BaseException) -> str:
    """Return a printable exception string that never raises."""
    try:
        text = str(e)
    except Exception:
        return f"<unprintable {type(e).__name__}>"
    return text[:200]


@dataclass
class APIParameter:
    name: str
    location: str       # "path" | "query" | "header" | "cookie" | "body"
    required: bool = False
    schema_type: str = "string"
    example: str = ""


@dataclass
class APIEndpoint:
    path: str
    method: str
    parameters: list[APIParameter] = field(default_factory=list)
    body_properties: dict[str, Any] = field(default_factory=dict)
    body_content_type: str = ""
    requires_auth: bool = False


@dataclass
class OpenAPISpec:
    spec_url: str
    base_url: str
    version: str
    endpoints: list[APIEndpoint] = field(default_factory=list)

    @property
    def endpoint_count(self) -> int:
        return len(self.endpoints)


async def discover_spec(
    target_url: str,
    context: BrowserContext,
) -> Optional[OpenAPISpec]:
    """Try every well-known spec path. Return the first that parses."""
    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for path in _SPEC_PATHS:
        spec_url = origin + path
        try:
            resp = await context.request.get(
                spec_url, timeout=8000, max_redirects=2,
            )
            if resp.status != 200:
                continue

            ctype = (resp.headers.get("content-type") or "").lower()
            text = await resp.text()
            if not text or len(text) < 50:
                continue

            stripped = text.lstrip()
            if "text/html" in ctype and not stripped.startswith("{"):
                continue

            spec = _parse_spec(text, spec_url, origin)
            if spec and spec.endpoint_count > 0:
                logger.info(
                    "OpenAPI spec discovered at %s "
                    "(%d endpoints, version %s)",
                    spec_url, spec.endpoint_count, spec.version,
                )
                return spec
        except Exception as e:
            # Playwright exception __str__ can raise on certain
            # event-loop states; stringify defensively so a failed
            # log call cannot abort the discovery loop.
            logger.debug(
                "Spec probe failed at %s (%s): %s",
                spec_url,
                type(e).__name__,
                _safe_exc_str(e),
            )
            continue

    logger.info("No OpenAPI spec found on %s", origin)
    return None


def _parse_spec(
    text: str, spec_url: str, origin: str,
) -> Optional[OpenAPISpec]:
    data = _load_structured(text)
    if not isinstance(data, dict):
        return None
    if "openapi" in data:
        version = str(data.get("openapi") or "3.0.0")
        return _parse_spec_common(
            data, spec_url, origin, version, is_v3=True,
        )
    if "swagger" in data:
        version = str(data.get("swagger") or "2.0")
        return _parse_spec_common(
            data, spec_url, origin, version, is_v3=False,
        )
    return None


def _parse_spec_common(
    data: dict, spec_url: str, origin: str,
    version: str, is_v3: bool,
) -> OpenAPISpec:
    base_url = _resolve_base_url(data, origin, is_v3)
    endpoints = _extract_paths(data.get("paths") or {}, is_v3, data)
    return OpenAPISpec(
        spec_url=spec_url,
        base_url=base_url,
        version=version,
        endpoints=endpoints,
    )


def _load_structured(text: str) -> Any:
    stripped = text.lstrip()
    if stripped.startswith("{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    try:
        return yaml.safe_load(text)
    except yaml.YAMLError:
        return None


def _resolve_base_url(data: dict, origin: str, is_v3: bool) -> str:
    if is_v3:
        servers = data.get("servers") or []
        if isinstance(servers, list) and servers:
            s = servers[0]
            if isinstance(s, dict):
                url = s.get("url")
                if isinstance(url, str) and url:
                    if url.startswith(("http://", "https://")):
                        return url.rstrip("/")
                    return (
                        origin + "/" + url.lstrip("/")
                    ).rstrip("/")
        return origin

    base_path = str(data.get("basePath") or "")
    host = str(data.get("host") or "")
    scheme = "https"
    schemes = data.get("schemes") or []
    if isinstance(schemes, list) and schemes:
        scheme = str(schemes[0])
    if host:
        return f"{scheme}://{host}{base_path}".rstrip("/")
    if base_path:
        return (origin + base_path).rstrip("/")
    return origin


_METHODS = (
    "get", "post", "put", "patch", "delete", "options", "head",
)


def _extract_paths(
    paths: dict, is_v3: bool, spec_root: dict,
) -> list[APIEndpoint]:
    out: list[APIEndpoint] = []
    for path, path_item in (paths or {}).items():
        if not isinstance(path_item, dict):
            continue
        path_level_params = path_item.get("parameters") or []

        for method in _METHODS:
            op = path_item.get(method)
            if not isinstance(op, dict):
                continue

            params: list[APIParameter] = []
            for raw in (
                list(op.get("parameters") or [])
                + list(path_level_params)
            ):
                p = _parse_parameter(raw)
                if p:
                    params.append(p)

            body_props: dict[str, Any] = {}
            body_ctype = "application/json"
            if is_v3:
                content = (
                    op.get("requestBody") or {}
                ).get("content") or {}
                for ctype, cdef in content.items():
                    if isinstance(cdef, dict):
                        body_ctype = str(ctype)
                        body_props = _flatten_schema_props(
                            cdef.get("schema") or {}, spec_root,
                        )
                        break
            else:
                for raw in (op.get("parameters") or []):
                    if (
                        isinstance(raw, dict)
                        and raw.get("in") == "body"
                    ):
                        body_props = _flatten_schema_props(
                            raw.get("schema") or {}, spec_root,
                        )
                        body_ctype = "application/json"
                        break

            out.append(APIEndpoint(
                path=str(path),
                method=method.upper(),
                parameters=params,
                body_properties=body_props,
                body_content_type=body_ctype,
                requires_auth=bool(op.get("security")),
            ))
    return out


def _parse_parameter(raw: Any) -> Optional[APIParameter]:
    if not isinstance(raw, dict):
        return None
    name = raw.get("name")
    loc = raw.get("in")
    if not name or loc not in (
        "path", "query", "header", "cookie",
    ):
        return None

    schema = raw.get("schema") or {}
    stype = ""
    if isinstance(schema, dict):
        stype = str(schema.get("type") or "")

    example_raw = raw.get("example")
    if example_raw is None and isinstance(schema, dict):
        example_raw = schema.get("example")
    if example_raw is None:
        example_raw = raw.get("default")
    if example_raw is None and isinstance(schema, dict):
        example_raw = schema.get("default")
    example = (
        str(example_raw) if example_raw is not None else ""
    )

    return APIParameter(
        name=str(name),
        location=str(loc),
        required=bool(raw.get("required")),
        schema_type=stype or "string",
        example=example,
    )


def _flatten_schema_props(
    schema: Any, spec_root: Optional[dict],
) -> dict[str, Any]:
    """Return top-level properties of a body schema, resolving one
    level of ``$ref``."""
    if not isinstance(schema, dict):
        return {}

    ref = schema.get("$ref")
    if (
        isinstance(ref, str)
        and ref.startswith("#/")
        and spec_root
    ):
        node: Any = spec_root
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if isinstance(node, dict):
                node = node.get(part)
            else:
                node = None
                break
        if isinstance(node, dict):
            schema = node

    props = schema.get("properties")
    if not isinstance(props, dict):
        return {}

    out: dict[str, Any] = {}
    for name, prop in props.items():
        if not isinstance(prop, dict):
            out[str(name)] = "string"
            continue
        out[str(name)] = str(prop.get("type") or "string")
    return out