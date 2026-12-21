

from __future__ import annotations
from .deps import Optional, Path, stat

# ═══════════════════════════════════════════════════════════════
# PATH HELPERS (--root aware)
# ═══════════════════════════════════════════════════════════════

class Ctx:
    """Audit context: resolves paths referenced inside configs (key files, acme.json, usersFile)."""
    def real(self, p: str, base: Optional[Path] = None) -> Path:
        pp = Path((p or "").strip())
        if pp.is_absolute() or base is None:
            return pp
        return base / pp
    @staticmethod
    def display(real_path: Path) -> str:
        return str(real_path)

def file_mode(p: Path) -> Optional[int]:
    try:
        return stat.S_IMODE(p.stat().st_mode)
    except OSError:
        return None

def mode_str(p: Path) -> str:
    m = file_mode(p)
    return "?" if m is None else oct(m)[2:].zfill(4)
