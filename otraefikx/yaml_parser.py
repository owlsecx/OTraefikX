

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, json, re
from .helpers import ParseError

# ═══════════════════════════════════════════════════════════════
# YAML SUBSET PARSER  (block maps / lists / flow / block scalars)
# ═══════════════════════════════════════════════════════════════

def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if not v:
        return None
    if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
        inner = v[1:-1]
        if v[0] == '"':
            inner = inner.replace('\\"', '"').replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
        else:
            inner = inner.replace("''", "'")
        return inner
    if v.startswith("[") and v.endswith("]") or v.startswith("{") and v.endswith("}"):
        return _yaml_flow(v)
    low = v.lower()
    if low in ("true", "yes", "on", "false", "no", "off", "null", "~"):
        return None if low in ("null", "~") else low in ("true", "yes", "on")
    if re.fullmatch(r"-?\d+", v):
        return int(v)
    return float(v) if re.fullmatch(r"-?\d+\.\d+", v) else v

def _split_flow(s: str) -> List[str]:
    parts: List[str] = []
    depth, q, cur = 0, "", ""
    for ch in s:
        if q:
            q = "" if ch == q else q
        elif ch in ("'", '"', "`"):
            q = ch
        elif ch in "[{]}":
            depth += 1 if ch in "[{" else -1
        elif ch == "," and depth == 0:
            parts.append(cur)
            cur = ""
            continue
        cur += ch
    return [p.strip() for p in parts + [cur] if p.strip()]

def _yaml_flow(v: str) -> Any:
    inner = v[1:-1].strip()
    if v[0] == "[":
        return [yaml_scalar(x) for x in _split_flow(inner)]
    out: Dict[str, Any] = {}
    for item in _split_flow(inner):
        m = re.match(r"""^("[^"]*"|'[^']*'|[^:]+?)\s*:\s*(.*)$""", item)
        if m:
            out[str(yaml_scalar(m.group(1)))] = yaml_scalar(m.group(2))
    return out

def _yaml_strip_comment(s: str) -> str:
    q = ""
    for i, ch in enumerate(s):
        if q:
            q = "" if ch == q else q
        elif ch in ("'", '"', "`"):
            q = ch
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()

_YAML_KEY_RE = re.compile(r"""^("(?:[^"\\]|\\.)*"|'[^']*'|[^\s#'"][^#]*?)\s*:(?:\s+(.*)|$)""")

class _YLine:
    __slots__ = ("indent", "text", "line")
    def __init__(self, indent: int, text: str, line: int) -> None:
        self.indent, self.text, self.line = indent, text, line

def _yaml_lines(text: str) -> List[List[_YLine]]:
    """Pre-process into documents of significant lines; fold block scalars into quoted text."""
    docs: List[List[_YLine]] = [[]]
    raw = text.replace("\t", "  ").split("\n")
    i = 0
    while i < len(raw):
        ln = raw[i]
        s = ln.strip()
        if s in ("---", "...") or s.startswith("--- "):
            if docs[-1]:
                docs.append([])
            i += 1
            continue
        if not s or s.startswith("#") or s.startswith("%"):
            i += 1
            continue
        ind = len(ln) - len(ln.lstrip(" "))
        body = _yaml_strip_comment(ln.strip())
        m = re.search(r"(:|^-|\s-)\s+([|>][-+0-9]*)$", body)
        if m:
            blk: List[str] = []
            j = i + 1
            while j < len(raw) and (not raw[j].strip() or len(raw[j]) - len(raw[j].lstrip(" ")) > ind):
                blk.append(raw[j].strip())
                j += 1
            joined = ("\n" if m.group(2).startswith("|") else " ").join(blk).strip()
            body = body[:m.start(2)] + json.dumps(joined)
            docs[-1].append(_YLine(ind, body, i + 1))
            i = j
            continue
        docs[-1].append(_YLine(ind, body, i + 1))
        i += 1
    return [d for d in docs if d]

class YamlLite:
    """Small, forgiving YAML block parser good enough for Traefik / compose / Caddy-adjacent files."""
    def __init__(self, lines: List[_YLine]) -> None:
        self.L = lines
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []
    def parse(self) -> Any:
        return self._node(0, self.L[0].indent, [])[0] if self.L else {}
    @staticmethod
    def _is_item(t: str) -> bool:
        return t == "-" or t.startswith("- ")
    def _node(self, i: int, ind: int, path: List[str]) -> Tuple[Any, int]:
        if self._is_item(self.L[i].text):
            return self._list(i, ind, path)
        if _YAML_KEY_RE.match(self.L[i].text) and not self.L[i].text.startswith(("[", "{", '"', "'")) or \
                re.match(r"""^("[^"]*"|'[^']*')\s*:""", self.L[i].text):
            return self._map(i, ind, path)
        return yaml_scalar(self.L[i].text), i + 1
    def _map(self, i: int, ind: int, path: List[str]) -> Tuple[Dict[str, Any], int]:
        out: Dict[str, Any] = {}
        while i < len(self.L) and self.L[i].indent == ind and not self._is_item(self.L[i].text):
            ln = self.L[i]
            m = _YAML_KEY_RE.match(ln.text)
            if not m:
                raise ParseError("cannot parse line: " + ln.text[:60], ln.line)
            key = str(yaml_scalar(m.group(1)))
            rest = (m.group(2) or "").strip()
            kp = path + [key]
            dotted = ".".join(kp)
            if key in out:
                self.dups.append((dotted, ln.line))
            self.lines[dotted] = ln.line
            i += 1
            if rest and not rest.startswith("&"):
                out[key] = None if rest.startswith("*") else yaml_scalar(rest)
                continue
            if i < len(self.L) and self.L[i].indent > ind:
                out[key], i = self._node(i, self.L[i].indent, kp)
            elif i < len(self.L) and self.L[i].indent == ind and self._is_item(self.L[i].text):
                out[key], i = self._list(i, ind, kp)
            else:
                out[key] = None
        return out, i
    def _list(self, i: int, ind: int, path: List[str]) -> Tuple[List[Any], int]:
        out: List[Any] = []
        while i < len(self.L) and self.L[i].indent == ind and self._is_item(self.L[i].text):
            ln = self.L[i]
            item = ln.text[1:].strip()
            ip = path + [str(len(out))]
            self.lines[".".join(ip)] = ln.line
            if not item:
                i += 1
                v, i = self._node(i, self.L[i].indent, ip) if i < len(self.L) and self.L[i].indent > ind else (None, i)
                out.append(v)
                continue
            if (_YAML_KEY_RE.match(item) and not item.startswith(("[", "{", '"', "'"))
                    and not re.match(r"^[^:]*=", item)) or re.match(r"""^("[^"]*"|'[^']*')\s*:\s""", item):
                off = ind + (len(ln.text) - len(item))
                self.L[i] = _YLine(off, item, ln.line)
                v, i = self._map(i, off, ip)
                out.append(v)
                continue
            out.append(yaml_scalar(item))
            i += 1
        return out, i

def parse_yaml_lite(text: str) -> Tuple[Any, Dict[str, int], List[Tuple[str, int]]]:
    merged: Any = None
    lines: Dict[str, int] = {}
    dups: List[Tuple[str, int]] = []
    for d in _yaml_lines(text):
        y = YamlLite(d)
        v = y.parse()
        lines.update(y.lines)
        dups.extend(y.dups)
        if merged is None:
            merged = v
        elif isinstance(merged, dict) and isinstance(v, dict):
            deep_merge(merged, v)
    return merged if merged is not None else {}, lines, dups

def deep_merge(dst: Dict[str, Any], src: Dict[str, Any]) -> Dict[str, Any]:
    for k, v in src.items():
        if k in dst and isinstance(dst[k], dict) and isinstance(v, dict):
            deep_merge(dst[k], v)
        elif k in dst and isinstance(dst[k], dict) and not isinstance(v, dict):
            dst[k]["_value"] = v
        elif k in dst and not isinstance(dst[k], dict) and isinstance(v, dict) and dst[k] is not None:
            dst[k] = dict(v, _value=v.get("_value", dst[k]))
        else:
            dst[k] = v
    return dst
