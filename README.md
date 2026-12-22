<h1 align="center">🦉 OTraefikX</h1>

<p align="center"><b>Modern Reverse-Proxy Configuration Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OWeb-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OWeb"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OTraefikX is an offline, read-only Traefik v2/v3 configuration auditor that parses static YAML/TOML and dynamic configuration, Docker-label providers and command-line flags with local parsers. It flags the insecure API/dashboard, the Docker-socket provider, missing TLS options, weak entrypoints, exposed metrics and Let's Encrypt storage issues. Findings are mapped to CWE and MITRE ATT&CK, scored and graded, and exported as TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- Static and dynamic config parsers (YAML/TOML subset) plus Docker-label and CLI-flag providers
- API/dashboard checks: api.insecure, unauthenticated dashboard, exposed debug and ping endpoints
- Provider risk: Docker socket mounted/exposed, exposedByDefault, file provider watch and KV backends
- TLS checks: minVersion, cipher suites, default cert, sniStrict and missing TLS on routers
- Entrypoint, middleware (auth/headers/rate-limit), metrics/tracing exposure and ACME storage perms
- CWE+ATT&CK mapping, score/grade and TXT/MD/JSON/CSV/SARIF export with --fail-on gating

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**. Python 3.8–3.10 requires `tomli` (installed automatically by pip). For direct source use, run `python3 -m pip install "tomli>=1.1.0"` on those versions. Python 3.11+ uses the standard library.

## 📥 Install

```bash
git clone https://github.com/owlsecx/OTraefikX.git
cd OTraefikX
pip install .          # installs the `OTraefikX` command
# or run it without installing:
python3 -m otraefikx
```

## 🚀 Usage

```bash
OTraefikX --traefik /etc/traefik
OTraefikX --traefik traefik.yml --traefik dynamic/ --docker docker-compose.yml
OTraefikX --docker inspect.json
OTraefikX --caddy /etc/caddy/Caddyfile
OTraefikX --traefik /srv/edge --sarif -o otraefikx.sarif --min-severity medium --fail-on high
OTraefikX --list-rules --format md
OTraefikX --explain OTX-001
OTraefikX --template caddy > Caddyfile.hardened
OTraefikX --demo
OTraefikX --help

# without installing:
python3 -m otraefikx --help
```

## 🗂️ Project layout

A Python package (`otraefikx/`): `audit`, `caddy_model`, `caddyfile_parser`, `cli`, `config`, `constants`, `demo`, `deps`, `entry_point`, `evaluators`, `export`, `finding_model`, `helpers`, `inputs`, `interactive`, `knowledge`, `menu`, `paths`, `render`, `rules`, `save`, `templates`, `toml_json_parser`, `traefik_checks`, `traefik_model`, `ui`, `yaml_parser`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OTraefikX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
