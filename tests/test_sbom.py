from shared.sbom import build_cyclonedx, extract_components
SAMPLE = {"Results": [{"Target": "requirements.txt", "Type": "pip", "Packages": [
    {"Name": "requests", "Version": "2.31.0", "Licenses": ["Apache-2.0"],
     "PkgIdentifier": {"PURL": "pkg:pypi/requests@2.31.0"}},
    {"Name": "safe-pkg", "Version": "1.0", "PkgIdentifier": {"PURL": "pkg:pypi/safe-pkg@1.0"}}],
    "Vulnerabilities": []}]}
def test_full_inventory_and_vuln_link():
    comps = extract_components(SAMPLE)
    assert [c["name"] for c in comps] == ["requests", "safe-pkg"]
    bom = build_cyclonedx(comps, [{"source": "SCA", "rule_id": "SCA:CVE-1",
        "severity": "HIGH", "evidence": "Package: requests\nInstalled version: 2.31.0",
        "description": "x", "references": []}])
    assert bom["components"][0]["purl"] == "pkg:pypi/requests@2.31.0"
    assert bom["components"][0]["licenses"][0]["license"]["name"] == "Apache-2.0"
    assert bom["vulnerabilities"][0]["affects"][0]["ref"] == "pkg:pypi/requests@2.31.0"
