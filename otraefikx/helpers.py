

from __future__ import annotations
from .deps import Any, List, Optional, Tuple, base64, binascii, ipaddress, re, urlsplit
from .config import CONFIG
from .knowledge import _LEGACY_TLS_RE, _WEAK_CIPHER_RE

# ═══════════════════════════════════════════════════════════════
# GENERIC VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.msg = msg
        self.line = line

def tb(v: Any) -> Optional[bool]:
    """Tri-state boolean: None when unset / unparsable."""
    v = v.get("_value") if isinstance(v, dict) else v
    if v is None or isinstance(v, bool):
        return v
    if isinstance(v, (int, float)):
        return v != 0
    s = str(v).strip().lower()
    return True if s in ("true", "1", "yes", "on", "enabled") else \
        (False if s in ("false", "0", "no", "off", "disabled", "") else None)

def as_list(v: Any) -> List[Any]:
    """Traefik accepts lists, comma strings and label-style maps {"0": a, "1": b}."""
    if v is None:
        return []
    if isinstance(v, list):
        return v
    if isinstance(v, dict):
        if "_value" in v and len(v) == 1:
            return as_list(v["_value"])
        if all(re.fullmatch(r"\d+", str(k)) for k in v):
            return [v[k] for k in sorted(v, key=lambda x: int(x))]
        return [v]
    return [x.strip() for x in str(v).split(",") if x.strip()]

def sval(v: Any) -> str:
    v = v.get("_value", "") if isinstance(v, dict) else v
    return "" if v is None else str(v)

def host_scope(h: str) -> str:
    h = (h or "").strip().strip("[]")
    if not h or h in ("0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0"):
        return "wildcard"
    if h.startswith("unix") or h.startswith("/"):
        return "unix"
    if h.lower() in ("localhost", "ip6-localhost"):
        return "loopback"
    try:
        ip = ipaddress.ip_address(h)
    except ValueError:
        hl = h.lower()
        if "." not in hl or hl.endswith((".local", ".internal", ".lan", ".svc", ".cluster.local", ".home.arpa",
                                         ".localhost", ".docker", ".test", ".invalid")):
            return "internal-name"
        return "hostname"
    return "loopback" if ip.is_loopback else ("private" if ip.is_private or ip.is_link_local else "public")

def split_hostport(addr: str) -> Tuple[str, Optional[int]]:
    a = re.sub(r"/(tcp|udp)$", "", (addr or "").strip().strip('"'))
    m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", a)
    if a.startswith("unix") or not (m or a.count(":") == 1 or a.isdigit()):
        return a, None
    if m:
        return m.group(1), int(m.group(2)) if m.group(2) else None
    h, _, p = a.rpartition(":") if ":" in a else ("", "", a)
    return h, int(p) if p.isdigit() else None

def parse_url(u: str) -> Tuple[str, str, Optional[int]]:
    u = (u or "").strip()
    u = u if "://" in u else "http://" + u
    try:
        sp = urlsplit(u)
        return (sp.scheme.lower(), sp.hostname or "", sp.port)
    except ValueError:
        return ("?", "", None)

def is_external_host(h: str) -> bool:
    return host_scope(h) in ("public", "hostname")

def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets") or not s:
        return s or "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    return "*" * len(s) if len(s) <= 6 else s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]

def mask_hash(h: str) -> str:
    """Keep the algorithm prefix of a password hash, mask the rest."""
    if CONFIG.get("show_secrets"):
        return h
    m = re.match(r"^(\$[0-9a-z]+\$(?:\d{1,2}\$)?|\{[A-Z0-9-]+\})", h)
    return (m.group(1) if m else "") + "*" * 8 + "(" + str(len(h)) + " chars)"

def is_reference(v: Any) -> bool:
    """Values pulled from env / files / templates are not inline secrets."""
    s = str(v or "").strip()
    return bool(re.match(r"^(\$\{|\{\{|\{env\.|\{\$|env\(|file\(|@|vault:|<|/run/secrets/)", s)) or \
        s.lower() in ("", "changeme-from-env")

def tls_version_weak(v: Any) -> bool:
    s = sval(v).strip().replace(" ", "").lower()
    return bool(s) and bool(_LEGACY_TLS_RE.match(s))

def weak_ciphers(v: Any) -> List[str]:
    return [str(c).strip() for c in as_list(v) if str(c).strip() and
            _WEAK_CIPHER_RE.search(str(c).strip().upper().replace("-", "_"))]

def classify_hash(h: str) -> Tuple[str, int]:
    """Return (kind, bcrypt_cost). kind: bcrypt|argon2|sha512crypt|sha256crypt|md5|sha1|des|plain|scrypt."""
    h = h.strip()
    m = re.match(r"^\$2[abxy]?\$(\d{2})\$", h)
    if m:
        return "bcrypt", int(m.group(1))
    for pre, kind in (("$argon2", "argon2"), ("$6$", "sha512crypt"), ("$5$", "sha256crypt"), ("$apr1$", "md5"),
                      ("$1$", "md5"), ("{SHA}", "sha1"), ("{SSHA}", "sha1")):
        if h.upper().startswith(pre.upper()):
            return kind, 0
    if re.fullmatch(r"[./0-9A-Za-z]{13}", h):
        return "des", 0
    if re.fullmatch(r"[A-Za-z0-9+/]{40,}={0,2}", h):
        try:
            dec = base64.b64decode(h, validate=True).decode("ascii", "replace")
            if dec.startswith("$2"):
                return classify_hash(dec)
            return "scrypt", 0
        except (binascii.Error, ValueError):
            pass
    return "plain", 0
