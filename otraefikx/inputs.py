

from __future__ import annotations
from .deps import List, Path, Set, os

# ═══════════════════════════════════════════════════════════════
# INPUT EXPANSION
# ═══════════════════════════════════════════════════════════════

_SKIP_DIRS: Set[str] = {".git", "__pycache__", "node_modules", "certs", "letsencrypt", "acme", ".cache"}

def is_caddy_name(p: Path) -> bool:
    n = p.name.lower()
    return n == "caddyfile" or n.startswith("caddyfile.") or n.endswith((".caddyfile", ".caddy")) or \
        (n.endswith(".json") and "caddy" in (n + str(p.parent).lower()))

def expand_input(p: Path, product: str) -> List[Path]:
    """A directory expands to its config files (max depth 3); acme.json and key material are skipped."""
    if not p.is_dir():
        return [p]
    out: List[Path] = []
    for dp, dn, fns in os.walk(p):
        dn[:] = sorted(x for x in dn if x not in _SKIP_DIRS and len(Path(dp).parts) - len(p.parts) < 3)
        for fn in sorted(fns):
            fp = Path(dp) / fn
            if product == "caddy" and is_caddy_name(fp):
                out.append(fp)
            elif product == "traefik" and fp.suffix.lower() in (".yml", ".yaml", ".toml", ".json") and \
                    fn.lower() != "acme.json":
                out.append(fp)
    return out
