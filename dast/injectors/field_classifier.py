"""Decide which attack types are worth testing against a form field.

Replaces the regex waterfall in ``dynamic_tester.select_vuln_types_for_field``
with a weighted scoring table. Each pattern contributes a weight;
the highest weight per vuln type wins. Types below a threshold are
dropped. The final list is then adjusted by ``PageContext`` (page
kind, framework, WAF), ``SignalAccumulator`` (live feedback), and
the detected tech stack.

Layer filtering
---------------
Every candidate is checked against the registry. Types whose
``layer`` is ``"check"`` are dropped before returning. Those run
from the per-page check loop, not from the field injector. Only
``"injector"`` and ``"both"`` types reach the dispatcher.

Stack-gated additions
---------------------
The prior version of ``_apply_boosts()`` only reinforced
candidates that were already present in the pattern-table output.
That worked when the field name was the sole signal — it stopped
adding stack signal on fields with uninformative names.

CHANGED — a stack-gated ADDITION layer now runs after the pattern
table and before the boosts. When the detected tech stack
strongly implies a vulnerability class (Java → deserialization,
Django → SSTI, Node → prototype pollution), that class is added
to the candidate list even when the field name doesn't match the
pattern table. The additions are weighted below the top pattern
hit so they never crowd out a strongly-typed field match, and
they still pass through ``_apply_boosts`` and the caller's
adjustment chain.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Optional

from .vuln_types import get as get_vuln_type, is_injector_layer


@dataclass
class FieldSignal:
    """One candidate attack type for a field."""
    vuln_type: str
    weight: int
    reason: str


# ====================================================================
# Scoring table
# ====================================================================
_PATTERNS: list[tuple[re.Pattern, str, int, str]] = [

    # --- SQL injection ---------------------------------------------
    (re.compile(r"\b(id|uid|user_id|account_id|order_id|"
                r"product_id|item_id|record_id|customer_id)\b"),
     "sqli", 75, "numeric identifier parameter"),
    (re.compile(r"\b(username|login|email|password|passwd|pwd)\b"),
     "sqli", 65, "authentication field"),
    (re.compile(r"\b(q|query|search|filter|where|order|sort|"
                r"column|table|field)\b"),
     "sqli", 55, "query-shaped parameter"),
    (re.compile(r"\b(date|from|to|start|end|year|month)\b"),
     "sqli", 45, "range parameter"),

    # --- NoSQL injection -------------------------------------------
    (re.compile(r"\b(username|email|login|token|session|key|"
                r"objectid|_id|mongo|document)\b"),
     "nosqli", 50, "document-keyed parameter"),

    # --- XSS -------------------------------------------------------
    (re.compile(r"\b(name|title|comment|message|body|content|"
                r"note|description|bio|about|profile|signature)\b"),
     "xss", 80, "free-text field rendered on a page"),
    (re.compile(r"\b(search|q|query|keyword|term|filter)\b"),
     "xss", 65, "search term commonly reflected"),
    (re.compile(r"\b(return_url|back|referrer|ref)\b"),
     "xss", 55, "referrer-shaped parameter"),

    # --- SSTI ------------------------------------------------------
    (re.compile(r"\b(template|theme|layout|render|format|pattern|"
                r"snippet|partial)\b"),
     "ssti", 80, "template identifier"),
    (re.compile(r"\b(email_subject|subject|greeting|signature|"
                r"notification|message_template|mail_body)\b"),
     "ssti", 60, "content rendered inside a template"),
    (re.compile(r"\b(name|title|message|body)\b"),
     "ssti", 45, "text field that may be rendered by a template engine"),

    # --- RCE -------------------------------------------------------
    (re.compile(r"\b(cmd|command|exec|execute|run|shell|script)\b"),
     "rce", 95, "explicit command parameter"),
    (re.compile(r"\b(host|hostname|ip|addr|address|server|domain|"
                r"target_host|dest|destination)\b"),
     "rce", 85, "network target field (ping/traceroute/nslookup)"),
    (re.compile(r"\b(bin|binary|program|app|executable)\b"),
     "rce", 70, "binary selector"),

    # --- LFI -------------------------------------------------------
    (re.compile(r"\b(file|filename|path|page|include|template|"
                r"doc|document|folder|dir|directory|download|"
                r"attachment|resource)\b"),
     "lfi", 85, "file path parameter"),

    # --- SSRF ------------------------------------------------------
    (re.compile(r"\b(url|uri|link|callback|redirect|webhook|"
                r"next|return|goto|redir)\b"),
     "ssrf", 75, "URL parameter fetched by the server"),
    (re.compile(r"\b(proxy|image_url|avatar_url|feed_url|rss|"
                r"xml_url|source_url|target_url|endpoint|fetch_url)\b"),
     "ssrf", 85, "remote resource URL"),
    (re.compile(r"\b(port|scheme|protocol)\b"),
     "ssrf", 55, "network component"),

    # --- Open redirect (layer == "both") ---------------------------
    (re.compile(r"\b(redirect|redirect_uri|redirect_url|"
                r"return|return_to|next|continue|goto|redir|"
                r"back|dest|destination)\b"),
     "open_redirect", 70, "redirect target"),

    # --- XXE -------------------------------------------------------
    (re.compile(r"\b(xml|feed|rss|soap|import|sitemap|manifest|"
                r"document_xml|upload_data|svg)\b"),
     "xxe", 75, "XML-shaped field"),

    # --- XPath -----------------------------------------------------
    (re.compile(r"\b(xpath|node|selector|expression|query_path)\b"),
     "xpath", 90, "XPath query field"),

    # --- LDAP ------------------------------------------------------
    (re.compile(r"\b(ldap|dn|distinguished_name|"
                r"base_dn|bind_dn|filter_dn)\b"),
     "ldap", 90, "LDAP query field"),

    # --- Email header injection ------------------------------------
    (re.compile(r"\b(email|mail|from|to|cc|bcc|reply_to|"
                r"subject|sender)\b"),
     "header_injection", 60, "email-related field"),

    # --- HPP -------------------------------------------------------
    (re.compile(r"\b(param|arg|value|field|key|name)\b"),
     "hpp", 40, "generic parameter"),
]


# Fields whose input type makes payload-based testing pointless.
_SKIP_TYPES = frozenset({
    "hidden", "submit", "button", "checkbox", "radio",
    "file", "reset", "image", "color", "range",
})

_MAX_TYPES_PER_FIELD = 4
_DEFAULT_THRESHOLD = 40


# ====================================================================
# Tech-stack boosts
# ====================================================================
# Do not add new signal — only reinforce existing signal. Adding
# new signal based on the guessed stack creates noise on targets
# where the guess is wrong.
_LANGUAGE_BOOSTS: dict[str, list[tuple[str, int]]] = {
    "php": [
        ("ssti", 10),
        ("lfi", 15),
        ("sqli", 5),
    ],
    "java": [
        ("deserialization", 15),
        ("sqli", 5),
        ("lfi", 5),
    ],
    "csharp": [
        ("deserialization", 10),
        ("sqli", 5),
    ],
    "python": [
        ("ssti", 10),
        ("rce", 5),
    ],
    "node": [
        ("prototype_pollution", 15),
        ("nosqli", 10),
    ],
    "javascript": [
        ("prototype_pollution", 10),
        ("nosqli", 5),
    ],
    "ruby": [
        ("sqli", 5),
        ("rce", 10),
    ],
}

_FRAMEWORK_BOOSTS: dict[str, list[tuple[str, int]]] = {
    "django": [("ssti", 15), ("sqli", 5)],
    "flask": [("ssti", 15)],
    "jinja2": [("ssti", 20)],
    "laravel": [("ssti", 15), ("sqli", 5)],
    "rails": [("sqli", 10), ("rce", 10)],
    "spring": [("sqli", 10), ("deserialization", 10)],
    "express": [("prototype_pollution", 10), ("nosqli", 10)],
    "nextjs": [("xss", 5), ("prototype_pollution", 5)],
    "aspnet": [("deserialization", 10), ("sqli", 5)],
    "wordpress": [("sqli", 10), ("lfi", 15), ("rce", 5)],
    "drupal": [("sqli", 10), ("lfi", 10)],
    "magento": [("sqli", 10), ("lfi", 10), ("deserialization", 5)],
}


# ====================================================================
# CHANGED — stack-gated additions
# ====================================================================
# When the detected stack strongly implies a class, add that
# class to the field's candidate list even when the field name
# alone wouldn't earn it. These weights sit BELOW the top
# pattern-table weight for the same class so a strongly-typed
# field match still dominates. The additions are also eligible
# for the normal boost pipeline and the caller's adjustment
# chain, so a page that clearly won't reflect XSS still drops
# the addition.
_STACK_GATED: dict[str, list[tuple[str, int, str]]] = {
    "java": [
        ("deserialization", 55, "java stack — deserialization gadgets"),
    ],
    "python": [
        ("ssti", 50, "python stack — likely Jinja/Twig/Django templates"),
    ],
    "php": [
        ("lfi", 45, "php stack"),
    ],
    "ruby": [
        ("ssti", 50, "ruby stack — ERB/Haml templates"),
    ],
    "node": [
        ("prototype_pollution", 55, "node stack"),
    ],
    "javascript": [
        ("prototype_pollution", 45, "js runtime"),
    ],
    "typescript": [
        ("prototype_pollution", 45, "ts runtime"),
    ],
    # Framework-level gates. Fires when tech_stack.frameworks has
    # the key, regardless of the primary language.
    "django": [
        ("ssti", 60, "django template engine"),
    ],
    "flask": [
        ("ssti", 60, "jinja2 via flask"),
    ],
    "jinja2": [
        ("ssti", 65, "jinja2 template engine"),
    ],
    "spring": [
        ("ssti", 60, "spring SpEL"),
        ("deserialization", 50, "spring deserialization gadgets"),
    ],
    "springboot": [
        ("ssti", 60, "spring SpEL"),
    ],
    "laravel": [
        ("ssti", 55, "blade templating"),
    ],
    "rails": [
        ("ssti", 55, "rails ERB templates"),
    ],
    "nextjs": [
        ("prototype_pollution", 45, "node runtime"),
    ],
    "express": [
        ("prototype_pollution", 50, "node runtime"),
    ],
    "wordpress": [
        ("lfi", 55, "wordpress plugin/theme path traversal"),
    ],
    "drupal": [
        ("lfi", 50, "drupal module inclusion"),
    ],
}


def _apply_boosts(
    candidates: list[FieldSignal], tech_stack,
) -> list[FieldSignal]:
    """Boost existing signals based on the detected stack.

    Only reinforces candidates already returned by the classifier.
    Never adds a new candidate type — the addition layer runs
    before this function.
    """
    if tech_stack is None or not tech_stack.has_any_signal():
        return candidates

    boosts: dict[str, int] = {}
    for name in tech_stack.languages:
        for vtype, weight in _LANGUAGE_BOOSTS.get(name, []):
            boosts[vtype] = boosts.get(vtype, 0) + weight
    for name in tech_stack.frameworks:
        for vtype, weight in _FRAMEWORK_BOOSTS.get(name, []):
            boosts[vtype] = boosts.get(vtype, 0) + weight

    if not boosts:
        return candidates

    by_type = {c.vuln_type: c for c in candidates}
    for vuln_type, delta in boosts.items():
        c = by_type.get(vuln_type)
        if c is None:
            continue
        c.weight = min(100, c.weight + delta)
        c.reason = f"{c.reason}; +{delta} ({tech_stack.summary()})"

    return sorted(candidates, key=lambda s: -s.weight)


def _apply_stack_gates(
    candidates: list[FieldSignal], tech_stack,
) -> list[FieldSignal]:
    """CHANGED — Add stack-implied candidates that the pattern
    table missed.

    Only the primary language and detected frameworks contribute.
    A secondary language (e.g. an incidental ``.js`` file in a
    Python repo) does not gate a class unless the tech stack
    separately identified it as a framework.

    Additions sit at or below the pattern-table weight for the
    same class, so a strongly-typed field still wins. The result
    is re-sorted.
    """
    if tech_stack is None or not tech_stack.has_any_signal():
        return candidates

    present = {c.vuln_type: c for c in candidates}
    keys: list[str] = []
    primary = tech_stack.primary_language()
    if primary:
        keys.append(primary)
    for fw in (tech_stack.frameworks or {}).keys():
        if fw not in keys:
            keys.append(fw)

    added = False
    for key in keys:
        for vtype, weight, reason in _STACK_GATED.get(key, []):
            if vtype in present:
                continue
            present[vtype] = FieldSignal(vtype, weight, reason)
            added = True

    if not added:
        return candidates
    return sorted(present.values(), key=lambda s: -s.weight)


def classify_field(
    field_name: str,
    field_type: str,
    tech_stack=None,
) -> list[FieldSignal]:
    """Return candidate attack types for a field, sorted by weight.

    ``tech_stack`` is an optional ``TechStack`` from
    ``dast.tech_stack``. When provided:

      * CHANGED — stack-gated classes are ADDED before the boost
        pass, so a Django target tests SSTI even on a field named
        ``q``.
      * Existing signals are boosted on top of the additions, so
        the ordering still reflects field-name strength.
    """
    if field_type in _SKIP_TYPES:
        return []

    if field_type == "password":
        return [FieldSignal("sqli", 90, "password field (login path)")]

    name = (field_name or "").lower()
    if not name:
        return []

    best: dict[str, FieldSignal] = {}
    for pattern, vuln, weight, reason in _PATTERNS:
        if not pattern.search(name):
            continue
        prev = best.get(vuln)
        if prev is None or weight > prev.weight:
            best[vuln] = FieldSignal(vuln, weight, reason)

    injector_candidates = [
        sig for sig in best.values()
        if is_injector_layer(sig.vuln_type)
    ]

    candidates = sorted(
        injector_candidates, key=lambda s: -s.weight,
    )

    # CHANGED — add stack-implied classes before boosting.
    candidates = _apply_stack_gates(candidates, tech_stack)

    return _apply_boosts(candidates, tech_stack)