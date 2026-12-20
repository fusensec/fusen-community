import pathlib, re
p=pathlib.Path("README.md"); s=p.read_text()
header='''<p align="center">
  <img src="assets/logo.png" alt="Fusen" width="180">
</p>

<h1 align="center">Fusen Community</h1>

<p align="center">
  <strong>SAST + DAST + SCA + secrets. Correlated, with proof.</strong><br>
  Open-source application security scanner — CLI and self-hosted GUI.
  Your code and scan data never leave your infrastructure.
</p>

<p align="center">
  <a href="https://github.com/fusensec/fusen-community/actions"><img src="https://github.com/fusensec/fusen-community/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0-blue.svg" alt="License AGPL-3.0"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-green.svg" alt="Python 3.10+">
  <img src="https://img.shields.io/badge/status-0.1.0%20Alpha-orange.svg" alt="Alpha">
  <a href="https://fusensec.dev"><img src="https://img.shields.io/badge/website-fusensec.dev-blue.svg" alt="Website"></a>
</p>

<p align="center">
  <a href="#fast-installation">Install</a> ·
  <a href="docs/">Docs</a> ·
  <a href="https://fusensec.dev">Website</a> ·
  <a href="https://demo.fusensec.dev">Enterprise demo</a> ·
  <a href="mailto:hello@fusensec.dev">Enterprise Early Access</a>
</p>

```bash
git clone https://github.com/fusensec/fusen-community.git
cd fusen-community
pip install -e . && fusen setup && fusen doctor
fusen sast ./your-project
fusen dast https://your-app.example.com
```

---
'''
# remove old title + badge block up to first blank-line paragraph start
s=re.sub(r'^# Fusen Community\n(?:\n\[!\[.*?\]\(.*?\)\]\(.*?\)\n)+', header+"\n", s, count=1, flags=re.S)
if "assets/logo.png" not in s:
    s=header+"\n"+s
p.write_text(s); print("header inserted")
