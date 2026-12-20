"""CycloneDX SBOM generation from full Trivy package inventory."""
from __future__ import annotations
import json, re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

def _s(v): return str(v or "").strip()

def extract_components(data: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """All packages from Trivy JSON (requires --list-all-pkgs)."""
    out, seen = [], set()
    for result in (data or {}).get("Results", []) or []:
        target, ptype = _s(result.get("Target")), _s(result.get("Type"))
        for pkg in result.get("Packages", []) or []:
            name, ver = _s(pkg.get("Name")), _s(pkg.get("Version"))
            if not name: continue
            ident = pkg.get("PkgIdentifier") or {}
            purl = _s(ident.get("PURL") or pkg.get("PURL"))
            licenses = pkg.get("Licenses") or []
            if isinstance(licenses, str): licenses = [licenses]
            key = (purl or f"{ptype}:{name}@{ver}", target)
            if key in seen: continue
            seen.add(key)
            out.append({"name": name, "version": ver, "purl": purl,
                        "licenses": [_s(x) for x in licenses if _s(x)],
                        "type": ptype, "target": target,
                        "file_path": _s(pkg.get("FilePath"))})
    return sorted(out, key=lambda c: (c["name"].lower(), c["version"]))

def _finding_get(f, key, default=""):
    return f.get(key, default) if isinstance(f, dict) else getattr(f, key, default)

def components_from_findings(findings: Iterable[Any]) -> List[Dict[str, Any]]:
    """Fallback for pre-inventory scans: vulnerable packages only."""
    out, seen = [], set()
    for f in findings or []:
        if _s(_finding_get(f, "source")).upper() not in ("SCA", "IMAGE"): continue
        ev = _s(_finding_get(f, "evidence")) + "\n" + _s(_finding_get(f, "description"))
        m = re.search(r"Package:\s*(\S+)", ev); v = re.search(r"Installed version:\s*(\S+)", ev)
        name = m.group(1) if m else _s(_finding_get(f, "rule_id")).split(":")[-1]
        ver = v.group(1) if v else ""
        if not name or (name, ver) in seen: continue
        seen.add((name, ver))
        out.append({"name": name, "version": ver, "purl": "", "licenses": [],
                    "type": "", "target": _s(_finding_get(f, "file_path")), "file_path": ""})
    return out

def build_cyclonedx(components, findings=(), *, name="fusen-scan",
                    serial=None, full_inventory=True) -> Dict[str, Any]:
    comps, refs = [], {}
    for c in components or []:
        ref = c.get("purl") or f"pkg:{c.get('type') or 'generic'}/{c['name']}@{c.get('version','')}"
        refs[(c["name"].lower(), c.get("version", ""))] = ref
        item = {"type": "library", "bom-ref": ref, "name": c["name"]}
        if c.get("version"): item["version"] = c["version"]
        if c.get("purl"): item["purl"] = c["purl"]
        if c.get("licenses"):
            item["licenses"] = [{"license": {"name": x}} for x in c["licenses"]]
        props = [{"name": f"fusen:{k}", "value": c[k]} for k in ("type", "target", "file_path") if c.get(k)]
        if props: item["properties"] = props
        comps.append(item)
    vulns, seen = [], set()
    for f in findings or []:
        if _s(_finding_get(f, "source")).upper() not in ("SCA", "IMAGE"): continue
        rule = _s(_finding_get(f, "rule_id"))
        vid = rule.split(":", 1)[-1] if ":" in rule else rule
        if not vid or vid.startswith("LICENSE"): continue
        ev = _s(_finding_get(f, "evidence")) + "\n" + _s(_finding_get(f, "description"))
        m = re.search(r"Package:\s*(\S+)", ev); v = re.search(r"Installed version:\s*(\S+)", ev)
        affects = []
        if m:
            ref = refs.get((m.group(1).lower(), v.group(1) if v else ""))
            if ref: affects = [{"ref": ref}]
        if (vid, tuple(a["ref"] for a in affects)) in seen: continue
        seen.add((vid, tuple(a["ref"] for a in affects)))
        sev = _s(_finding_get(f, "severity")).lower()
        vuln = {"bom-ref": f"vuln:{vid}:{len(vulns)}", "id": vid,
                "ratings": [{"severity": sev if sev in
                    ("critical","high","medium","low","info","unknown") else "unknown"}],
                "description": _s(_finding_get(f, "description"))[:1000]}
        refs_url = _finding_get(f, "references", []) or []
        if refs_url: vuln["references"] = [{"id": vid, "url": str(refs_url[0])}]
        if affects: vuln["affects"] = affects
        vulns.append(vuln)
    bom = {"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
           "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(),
               "tools": [{"vendor": "Fusen", "name": "fusen", "version": "0.1.0"}],
               "component": {"type": "application", "name": str(name)},
               "properties": [{"name": "fusen:inventory",
                   "value": "full" if full_inventory else
                   "findings-only (scan predates full inventory capture)"}]},
           "components": comps, "vulnerabilities": vulns}
    if serial: bom["serialNumber"] = f"urn:uuid:{serial}"
    return bom

def write_sbom(path, components, findings=(), **kw) -> Path:
    p = Path(path); p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(build_cyclonedx(components, findings, **kw), indent=2), encoding="utf-8")
    return p
