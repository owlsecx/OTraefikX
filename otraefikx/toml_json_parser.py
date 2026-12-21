

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Tuple, json, re, tomllib
from .helpers import ParseError
from .yaml_parser import yaml_scalar

# ═══════════════════════════════════════════════════════════════
# TOML (tomllib) + LINE MAP, JSON LINE MAP
# ═══════════════════════════════════════════════════════════════

def parse_toml(text: str) -> Tuple[Dict[str, Any], Dict[str, int]]:
    try:
        data = tomllib.loads(text)
    except Exception as e:                        # tomllib.TOMLDecodeError
        mm = re.search(r"line (\d+)", str(e))
        raise ParseError(str(e).split("(")[0].strip(), int(mm.group(1)) if mm else 0)
    lines: Dict[str, int] = {}
    table: List[str] = []
    for n, raw in enumerate(text.split("\n"), 1):
        s = raw.strip()
        m = re.match(r"^\[\[?\s*([^\]]+?)\s*\]\]?", s)
        if m:
            table = [p.strip().strip('"') for p in m.group(1).split(".")]
            lines.setdefault(".".join(table), n)
            continue
        m = re.match(r"""^([A-Za-z0-9_."\-]+)\s*=""", s)
        if m:
            keys = table + [k.strip().strip('"') for k in m.group(1).split(".")]
            lines.setdefault(".".join(keys), n)
    return data, lines

def json_lines(text: str, data: Any) -> Dict[str, int]:
    """Approximate dotted-path → line map for JSON by locating each key in order."""
    import bisect
    out: Dict[str, int] = {}
    starts = [0] + [m.end() for m in re.finditer("\n", text)]
    cursor = [0]
    def rec(node: Any, prefix: List[str]) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                idx = text.find(json.dumps(k), cursor[0])
                if idx >= 0:
                    cursor[0] = idx + 1
                    out[".".join(prefix + [str(k)])] = bisect.bisect_right(starts, idx)
                rec(v, prefix + [str(k)])
        elif isinstance(node, list):
            for i, x in enumerate(node):
                rec(x, prefix + [str(i)])
    rec(data, [])
    return out

def lower_keys(node: Any, lines: Dict[str, int], prefix: str = "",
               out_lines: Optional[Dict[str, int]] = None) -> Any:
    """Traefik keys are case-insensitive: normalise to lower-case, keeping the line map in sync."""
    out_lines = {} if out_lines is None else out_lines
    if isinstance(node, dict):
        res: Dict[str, Any] = {}
        for k, v in node.items():
            orig = (prefix + "." + str(k)) if prefix else str(k)
            if orig in lines:
                out_lines[orig.lower()] = lines[orig]
            res[str(k).lower()] = lower_keys(v, lines, orig, out_lines)
        return res
    if isinstance(node, list):
        return [lower_keys(x, lines, (prefix + "." + str(i)) if prefix else str(i), out_lines)
                for i, x in enumerate(node)]
    return node

def set_path(d: Dict[str, Any], parts: List[str], value: Any) -> None:
    node = d
    for p in parts[:-1]:
        nxt = node.get(p)
        if not isinstance(nxt, dict):
            nxt = {} if nxt is None else {"_value": nxt}
            node[p] = nxt
        node = nxt
    if isinstance(node.get(parts[-1]), dict):
        node[parts[-1]]["_value"] = value
    else:
        node[parts[-1]] = value

def flags_to_tree(flags: List[Tuple[str, Any]]) -> Dict[str, Any]:
    tree: Dict[str, Any] = {}
    for k, v in flags:
        if [p for p in k.lower().split(".") if p]:
            set_path(tree, [p for p in k.lower().split(".") if p], v)
    return tree

_FLAG_RE = re.compile(r"""^--?([A-Za-z][A-Za-z0-9_.\-]*)(?:=(.*))?$""")

def parse_cli_flags(args: List[str]) -> List[Tuple[str, Any]]:
    ms = [_FLAG_RE.match(str(a).strip().strip("'\"")) for a in args]
    return [(m.group(1), yaml_scalar(m.group(2)) if m.group(2) is not None else True) for m in ms if m]

def env_to_flags(env: Dict[str, str]) -> List[Tuple[str, Any]]:
    """TRAEFIK_API_INSECURE=true → ("api.insecure", True)."""
    return [(k[8:].lower().replace("_", "."), yaml_scalar(str(v))) for k, v in env.items()
            if k.upper().startswith("TRAEFIK_")]

def split_cmd(v: Any) -> List[str]:
    if v is None or isinstance(v, list):
        return [str(x) for x in v or []]
    return re.findall(r"""(?:[^\s"']+|"[^"]*"|'[^']*')+""", str(v))
