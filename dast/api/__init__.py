"""API-aware DAST modules.

Runs after the HTML crawl finishes. These walkers enumerate non-HTML
attack surfaces:

  * REST via OpenAPI / Swagger specs
  * GraphQL via introspection
  * Any endpoint JavaScript calls via fetch/XHR (captured by the
    crawler's init-script hook)

The HTML injector handles ``<form>`` fields and URL query
parameters. These modules handle everything else.
"""
from .openapi_discovery import discover_spec, OpenAPISpec
from .openapi_walker import OpenAPIWalker
from .graphql_walker import GraphQLWalker
from .xhr_walker import XHRWalker

__all__ = [
    "discover_spec",
    "OpenAPISpec",
    "OpenAPIWalker",
    "GraphQLWalker",
    "XHRWalker",
]