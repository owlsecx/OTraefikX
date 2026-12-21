

from __future__ import annotations
from .deps import Any, Dict, Path, json
from .ui import err

# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OTraefikX"
_CONFIG_FILE  = _APP_DIR / "config.json"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":      "info",
    "fail_on":           "none",
    "max_depth":         8,
    "max_files":         400,
    "check_perms":       True,
    "min_hsts_seconds":  31536000,
    "min_bcrypt_cost":   10,
    "require_ratelimit": True,
    "require_accesslog": True,
    "show_secrets":      False,
    "save_dir":          str(_APP_DIR),
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                cfg.update({k: v for k, v in data.items() if k in cfg and isinstance(v, type(cfg[k]))})
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
