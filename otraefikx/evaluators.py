

from __future__ import annotations
from .deps import Dict, List, Optional, Tuple, re
from .config import CONFIG
from .helpers import classify_hash, mask_hash, mask_secret

# ═══════════════════════════════════════════════════════════════
# SHARED EVALUATORS  (password hashes, response headers)
# ═══════════════════════════════════════════════════════════════

def eval_hash(user: str, h: str, algo: str = "") -> Optional[Tuple[str, str]]:
    """(rule, evidence) for a weak basic-auth credential, None when acceptable. Secrets stay masked."""
    kind, cost = classify_hash(h)
    if algo == "scrypt" or kind == "scrypt" or kind in ("sha256crypt", "sha512crypt") and algo:
        return "OTX-048", "user " + user + " " + (algo or kind) + " " + mask_hash(h)
    if kind == "plain":
        return "OTX-040", "user " + user + " password " + mask_secret(h)
    if kind == "md5":
        return "OTX-041", "user " + user + " " + mask_hash(h)
    if kind in ("sha1", "des"):
        return "OTX-042", "user " + user + " " + kind + " " + mask_hash(h)
    if kind == "bcrypt" and cost < int(CONFIG.get("min_bcrypt_cost", 10)):
        return "OTX-043", "user " + user + " bcrypt cost=" + str(cost)
    return None

def eval_headers(hdr: Dict[str, str], https: bool, where: str) -> List[Tuple[str, str]]:
    """Evaluate a merged response-header map (lower-case names) → [(rule, evidence)]."""
    out: List[Tuple[str, str]] = []
    sts = hdr.get("strict-transport-security", "")
    mm = re.search(r"max-age\s*=\s*(\d+)", sts)
    age = int(mm.group(1)) if mm else 0
    if https and age <= 0:
        out.append(("OTX-051", where + ": Strict-Transport-Security not set"))
    elif https and age < int(CONFIG.get("min_hsts_seconds", 31536000)):
        out.append(("OTX-052", where + ": max-age=" + str(age)))
    csp = hdr.get("content-security-policy", "")
    frame = bool(hdr.get("x-frame-options")) or "frame-ancestors" in csp
    nosniff = "nosniff" in hdr.get("x-content-type-options", "").lower()
    if not frame:
        out.append(("OTX-053", where + ": no X-Frame-Options / frame-ancestors"))
    if not nosniff:
        out.append(("OTX-054", where + ": no X-Content-Type-Options"))
    if not csp:
        out.append(("OTX-055", where + ": no Content-Security-Policy"))
    if hdr.get("access-control-allow-origin", "").strip() in ("*", "{http.request.header.origin}") and \
            hdr.get("access-control-allow-credentials", "").strip().lower() == "true":
        out.append(("OTX-056", where + ": Allow-Origin * + Allow-Credentials true"))
    if (age > 0 or not https) and frame and nosniff:
        out.append(("OTX-150", where + ": HSTS " + str(age) + "s, anti-framing, nosniff"))
    return out
