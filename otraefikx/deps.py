

#!/usr/bin/env python3
# ============================================================
#   OTraefikX — Modern Reverse-Proxy Configuration Auditor
#              Traefik v2 / v3  |  Caddy v2
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+  (tomli on Python < 3.11)
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Stdlib YAML-subset / TOML / JSON / Caddyfile parsers,
#          Traefik CLI-flag + TRAEFIK_* env and Docker-label models
#   [NEW]  Traefik: API/dashboard, entryPoints, TLS options,
#          transports, middlewares, providers, ACME, logging
#   [NEW]  Docker: compose / inspect — docker.sock, privileged,
#          published dashboard, implicit exposure, inline secrets
#   [NEW]  Caddy: Caddyfile + JSON — admin API, auto_https, TLS,
#          basicauth hashes, file_server, headers, on-demand TLS
#   [NEW]  Score + grade A+…F, CWE + MITRE ATT&CK per rule
#   [NEW]  Export TXT / Markdown / JSON / CSV / SARIF 2.1.0
#   [NEW]  Self-test --demo, CI gates --fail-on / --min-severity
#   [NEW]  Offline & read-only: no network, files never modified
# ============================================================

from __future__ import annotations

import argparse, base64, binascii, csv, difflib, io, ipaddress, json, os, re
import concurrent.futures as cf
import shutil, stat, sys, tempfile, textwrap, time, traceback

if sys.version_info >= (3, 11):
    import tomllib
else:
    import tomli as tomllib

from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit
