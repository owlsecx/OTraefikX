

from __future__ import annotations
from .deps import Dict, List, Optional, Tuple
from .helpers import ParseError, split_hostport

# ═══════════════════════════════════════════════════════════════
# CADDYFILE PARSER
# ═══════════════════════════════════════════════════════════════

class CNode:
    """One Caddyfile line / directive with its (optional) sub-block."""
    __slots__ = ("name", "args", "line", "children", "file")
    def __init__(self, name: str, args: List[str], line: int, file: str = "") -> None:
        self.name, self.args, self.line, self.file = name, args, line, file
        self.children: List["CNode"] = []
    def walk(self) -> List["CNode"]:
        return [x for c in self.children for x in [c] + c.walk()]

def caddy_tokenize(text: str) -> List[Tuple[int, List[str]]]:
    """Split a Caddyfile into logical lines of tokens (quotes, backticks, comments, continuations)."""
    out: List[Tuple[int, List[str]]] = []
    toks: List[str] = []
    cur, in_tok, q = "", False, ""
    line = tok_line = 1
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if q:
            if ch == "\\" and i + 1 < n and text[i + 1] == q:
                cur += q
                i += 2
                continue
            if ch == q:
                q = ""
            else:
                line += ch == "\n"
                cur += ch
            i += 1
            continue
        if ch in ('"', "`") and not cur:
            q = ch
            in_tok = True
            tok_line = line
            i += 1
            continue
        if ch == "#" and not cur and not in_tok:
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] == "\n":
            i, line = i + 2, line + 1
            continue
        if ch in " \t\r\n":
            if in_tok or cur:
                toks.append(cur)
                cur, in_tok = "", False
            if ch == "\n":
                out += [(tok_line, toks)] if toks else []
                toks, line = [], line + 1
            i += 1
            continue
        if not toks and not cur:
            tok_line = line
        cur += ch
        in_tok = True
        i += 1
    toks += [cur] if cur or in_tok else []
    return out + ([(tok_line, toks)] if toks else [])

def parse_caddyfile(text: str, disp: str = "") -> CNode:
    root = CNode("<root>", [], 0, disp)
    stack = [root]
    for ln, toks in caddy_tokenize(text):
        while toks and toks[0] == "}":
            if len(stack) == 1:
                raise ParseError("unexpected '}'", ln)
            stack.pop()
            toks = toks[1:]
        if not toks:
            continue
        opens = toks[-1] == "{"
        toks = toks[:-1] if opens else toks
        if not opens and len(toks) >= 2 and "{" in toks and toks[-1] == "}":
            # one-line block: name args { sub args }
            k = toks.index("{")
            node = CNode(toks[0] if k > 0 else "", toks[1:k], ln, disp)
            node.children += [CNode(toks[k + 1], toks[k + 2:-1], ln, disp)] if k + 1 < len(toks) - 1 else []
            stack[-1].children.append(node)
            continue
        node = CNode(toks[0] if toks else "", toks[1:], ln, disp)
        stack[-1].children.append(node)
        if opens:
            stack.append(node)
    if len(stack) != 1:
        raise ParseError("unclosed '{' block", stack[-1].line)
    return root

class CaddyModel:
    """Caddyfile split into global options, snippets and site blocks (imports expanded)."""
    def __init__(self, root: CNode) -> None:
        self.global_opts: Optional[CNode] = None
        self.snippets: Dict[str, CNode] = {}
        self.sites: List[CNode] = []
        tops = list(root.children)
        if tops and tops[0].name == "" and tops[0].children is not None and not tops[0].args:
            self.global_opts = tops.pop(0)
        self.snippets = {t.name[1:-1]: t for t in tops if t.name.startswith("(") and t.name.endswith(")")}
        rest = [t for t in tops if t.name[1:-1] not in self.snippets or not t.name.startswith("(")]
        if rest and not any(t.children for t in rest) and len(rest) > 1:
            # single-site Caddyfile without braces: first line = addresses
            site = rest[0]
            site.children = rest[1:]
            rest = [site]
        self.sites = [t for t in rest if not (t.name == "import" and not t.children)]
        for s in self.sites + ([self.global_opts] if self.global_opts else []):
            self._expand(s, 0)
    def _expand(self, node: CNode, depth: int) -> None:
        if depth > 8:
            return
        new: List[CNode] = []
        for c in node.children:
            if c.name == "import" and c.args and c.args[0] in self.snippets:
                sn = self.snippets[c.args[0]]
                for sc in sn.children:
                    cp = CNode(sc.name, list(sc.args), sc.line, sc.file)
                    cp.children = sc.children
                    new.append(cp)
            else:
                new.append(c)
        node.children = new
        for c in node.children:
            self._expand(c, depth + 1)
    def gopt(self, name: str) -> Optional[CNode]:
        return next((c for c in self.global_opts.children if c.name == name), None) if self.global_opts else None

def site_addresses(site: CNode) -> List[str]:
    return [x for t in [site.name] + site.args for x in t.split(",") if x]

def addr_info(a: str) -> Tuple[str, str, Optional[int]]:
    """(scheme, host, port) of a Caddy site address."""
    scheme, _, rest = a.strip().rpartition("://")
    host, port = split_hostport(rest.split("/", 1)[0])
    return (scheme or ("http" if port == 80 else "https")).lower(), host.lower(), port
