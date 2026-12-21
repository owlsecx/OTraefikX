

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, difflib, json, re
from .caddyfile_parser import CNode, CaddyModel, addr_info, parse_caddyfile, site_addresses
from .config import CONFIG
from .evaluators import eval_hash, eval_headers
from .helpers import ParseError, host_scope, is_external_host, mask_secret, parse_url, split_hostport, tls_version_weak, weak_ciphers
from .knowledge import CADDY_GLOBAL_OPTIONS, _PLACEHOLDER_EMAIL_RE, _SENSITIVE_ROOTS
from .paths import Ctx, file_mode, mode_str
from .rules import finding
from .toml_json_parser import json_lines

# ═══════════════════════════════════════════════════════════════
# CADDY MODEL  (Caddyfile + native JSON)
# ═══════════════════════════════════════════════════════════════

_MATCHER_TOK_RE = re.compile(r"^(@|/|\*)")
_ANY_NET = ("0.0.0.0/0", "::/0", "private_ranges_and_all")

def _sensitive_root(path: str) -> bool:
    return path.rstrip("/") in [x.rstrip("/") for x in _SENSITIVE_ROOTS] or path == "/"

class CaddyDoc:
    """One Caddy configuration file (Caddyfile or JSON)."""
    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path, self.ctx, self.display, self.kind, self.text, self.read_error = path, ctx, str(path), "caddyfile", "", ""
        self.model: Optional[CaddyModel] = None
        self.json: Dict[str, Any] = {}
        self.jlines: Dict[str, int] = {}
        self.errors: List[Tuple[str, int]] = []
    def load(self) -> "CaddyDoc":
        try:
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return self
        try:
            if self.text.lstrip().startswith("{") and re.search(r'"(apps|admin|logging|storage)"\s*:', self.text):
                self.kind = "json"
                raw = json.loads(self.text)
                self.json = raw if isinstance(raw, dict) else {}
                self.jlines = json_lines(self.text, self.json)
            else:
                self.model = CaddyModel(parse_caddyfile(self.text, self.display))
        except ParseError as e:
            self.errors.append((e.msg, e.line))
        except ValueError as e:
            self.errors.append((str(e).split(":")[0], getattr(e, "lineno", 0)))
        return self
    def fn(self, rid: str, node: Optional[CNode], evidence: str = "", **kw: Any) -> Dict[str, Any]:
        return finding(rid, evidence=evidence, file=self.display, line=node.line if node else 0, **kw)
    def fj(self, rid: str, path: str, evidence: str = "", **kw: Any) -> Dict[str, Any]:
        parts = path.split(".")
        while parts and ".".join(parts) not in self.jlines:
            parts.pop()
        return finding(rid, evidence=evidence, file=self.display, line=self.jlines.get(".".join(parts), 0), **kw)

def _dir_args(n: CNode) -> List[str]:
    """Directive arguments without a leading matcher token."""
    return n.args[1:] if n.args and _MATCHER_TOK_RE.match(n.args[0]) else list(n.args)

def _find(nodes: List[CNode], *names: str) -> List[CNode]:
    return [n for n in nodes if n.name in names]

def _has_child(n: Optional[CNode], name: str) -> Optional[CNode]:
    return next((c for c in n.walk() if c.name == name), None) if n else None

def _collect_headers(nodes: List[CNode]) -> Tuple[Dict[str, str], Set[str], bool]:
    """Return (set headers name→value, removed headers, any header directive)."""
    out: Dict[str, str] = {}
    removed: Set[str] = set()
    hdr_nodes = _find(nodes, "header")
    for h in hdr_nodes:
        for e in ([_dir_args(h)] if _dir_args(h) else []) + [[c.name] + c.args for c in h.children]:
            if not e or not e[0] or e[0] == "defer":
                continue
            if e[0].startswith("-"):
                removed.add(e[0][1:].lower())
            else:
                out[e[0].lstrip("+>?~").lower()] = " ".join(e[1:]).strip('"')
    return out, removed, bool(hdr_nodes)

def _site_public(addrs: List[Tuple[str, str, Optional[int]]]) -> bool:
    return any(h and is_external_host(h.lstrip("*.")) for _s, h, _p in addrs)

# ── Caddyfile checks ───────────────────────────────────────────

def check_caddyfile_global(doc: CaddyDoc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    m = doc.model
    if m is None:
        return ff
    g = m.global_opts
    adm = m.gopt("admin")
    a0 = adm.args[0] if adm is not None and adm.args else "localhost:2019"
    if a0 == "off" or a0.startswith("unix/"):
        ff.append(doc.fn("OTX-152", adm, "admin " + a0))
    elif host_scope(split_hostport(a0)[0]) == "loopback":
        ff.append(doc.fn("OTX-101", adm or g, "admin " + a0 + ("" if adm else " (default)")))
    else:
        ff.append(doc.fn("OTX-100", adm, "admin " + a0 + (" (enforce_origin set)" if _has_child(adm, "enforce_origin") else "")))
    for n in _find(g.children if g else [], "debug"):
        ff.append(doc.fn("OTX-102", n, "global option debug"))
    ah = m.gopt("auto_https")
    if ah is not None and ah.args and ah.args[0] in ("off", "disable_redirects"):
        ff.append(doc.fn("OTX-083" if ah.args[0] == "off" else "OTX-084", ah, "auto_https " + ah.args[0]))
    ca = m.gopt("acme_ca")
    if ca is not None and ca.args and "staging" in ca.args[0].lower():
        ff.append(doc.fn("OTX-080", ca, "acme_ca " + ca.args[0]))
    odt = m.gopt("on_demand_tls")
    on_demand = [t for s in m.sites for t in _find(s.walk(), "tls") if _has_child(t, "on_demand")]
    if on_demand and not (_has_child(odt, "ask") or _has_child(odt, "permission")):
        ff.append(doc.fn("OTX-086", odt or on_demand[0], "tls on_demand without on_demand_tls { ask … }"))
    srv = m.gopt("servers")
    for tp in [c for c in (srv.walk() if srv else []) if c.name == "trusted_proxies"]:
        if any(x in _ANY_NET for x in tp.args):
            ff.append(doc.fn("OTX-061", tp, "trusted_proxies " + " ".join(tp.args)))
    if _has_child(srv, "metrics"):
        ff.append(doc.fn("OTX-105", srv, "servers { metrics }"))
    for n in (g.children if g else []):
        if n.name and n.name not in CADDY_GLOBAL_OPTIONS:
            sug = difflib.get_close_matches(n.name, sorted(CADDY_GLOBAL_OPTIONS), n=1, cutoff=0.75)
            ff.append(doc.fn("OTX-142", n, n.name + (" (did you mean " + sug[0] + "?)" if sug else "")))
    public = [s for s in m.sites if _site_public([addr_info(a) for a in site_addresses(s)])]
    lc = m.gopt("local_certs")
    if lc is not None and public:
        ff.append(doc.fn("OTX-085", lc, "local_certs with public site " + site_addresses(public[0])[0]))
    em = m.gopt("email")
    site_email = any(t.args and "@" in t.args[0] for s in m.sites for t in _find(s.walk(), "tls"))
    if public and lc is None and not (ah is not None and ah.args[:1] == ["off"]) and not site_email:
        if em is None or not em.args or _PLACEHOLDER_EMAIL_RE.search(em.args[0]):
            ff.append(doc.fn("OTX-081", em or g, "email " + (em.args[0] if em is not None and em.args else "not set")))
    return ff

def check_caddyfile_sites(doc: CaddyDoc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    m = doc.model
    if m is None:
        return ff
    auto_off = (m.gopt("auto_https").args[:1] if m.gopt("auto_https") else []) == ["off"]  # type: ignore[union-attr]
    https_hosts = {addr_info(a)[1] for s in m.sites for a in site_addresses(s) if addr_info(a)[0] == "https"}
    for site in m.sites:
        raw = site_addresses(site)
        addrs = [addr_info(a) for a in raw]
        label = ", ".join(raw)[:60]
        nodes = site.walk()
        public = _site_public(addrs)
        http_only = all(s == "http" for s, _h, _p in addrs) or auto_off
        redirects = any(n.name == "redir" and any(x.startswith("https://") for x in n.args) for n in nodes)
        hosts = [h for _s, h, _p in addrs if h]
        if http_only and not redirects and hosts and not all(h in https_hosts for h in hosts) and \
                not all(host_scope(h) == "loopback" for h in hosts):
            ff.append(doc.fn("OTX-094", site, "site " + label))
        for t in _find(nodes, "tls"):
            if t.args[:1] == ["internal"] and public:
                ff.append(doc.fn("OTX-085", t, "tls internal on " + label))
            for c in t.walk():
                if c.name == "protocols" and c.args and tls_version_weak(c.args[0]):
                    ff.append(doc.fn("OTX-020", c, "tls protocols " + " ".join(c.args) + " on " + label))
                elif c.name == "ciphers" and weak_ciphers(c.args):
                    ff.append(doc.fn("OTX-021", c, ", ".join(weak_ciphers(c.args)[:4])))
                elif c.name == "mode" and c.args[:1] in (["request"], ["require"], ["verify_if_given"]):
                    ff.append(doc.fn("OTX-024", c, "client_auth mode " + c.args[0]))
            if len(t.args) >= 2 and "/" in t.args[1] and CONFIG.get("check_perms", True):
                rp = doc.ctx.real(t.args[1], doc.path.parent)
                mo = file_mode(rp)
                if mo is not None and mo & 0o044:
                    ff.append(doc.fn("OTX-026", t, t.args[1] + " mode " + mode_str(rp)))
        for rp in _find(nodes, "reverse_proxy"):
            ups = _dir_args(rp) + [u for c in rp.children if c.name == "to" for u in c.args]
            for u in ups:
                if u.startswith("http://") and is_external_host(parse_url(u)[1]):
                    ff.append(doc.fn("OTX-031", rp, "reverse_proxy " + u))
            for c in rp.walk():
                if c.name == "tls_insecure_skip_verify":
                    ff.append(doc.fn("OTX-103", c, "reverse_proxy " + " ".join(ups[:2]) + " tls_insecure_skip_verify"))
                elif c.name == "trusted_proxies" and any(x in _ANY_NET for x in c.args):
                    ff.append(doc.fn("OTX-061", c, "trusted_proxies " + " ".join(c.args)))
        for ba in _find(nodes, "basicauth", "basic_auth"):
            algo = (_dir_args(ba)[:1] or [""])[0].lower()
            for c in ba.children:
                res = eval_hash(c.name, c.args[0], algo) if c.args else None
                if res:
                    ff.append(doc.fn(res[0], c, res[1]))
            if http_only and not redirects:
                ff.append(doc.fn("OTX-044", ba, "basic_auth on " + label))
        for r in _find(nodes, "root"):
            if _dir_args(r) and _sensitive_root(_dir_args(r)[-1]):
                ff.append(doc.fn("OTX-091", r, "root " + _dir_args(r)[-1]))
        for fs in _find(nodes, "file_server"):
            if "browse" in fs.args or _has_child(fs, "browse"):
                ff.append(doc.fn("OTX-090", fs, "file_server browse on " + label))
            if not _find(nodes, "hide"):
                ff.append(doc.fn("OTX-092", fs, "file_server without hide on " + label))
        for t in _find(nodes, "templates"):
            ff.append(doc.fn("OTX-093", t, "templates on " + label))
        for t in _find(nodes, "metrics"):
            ff.append(doc.fn("OTX-105", t, "metrics on " + label))
        hdr, _removed, any_hdr = _collect_headers(nodes)
        if not any_hdr:
            ff.append(doc.fn("OTX-050", site, "no header directive in " + label))
        for rid, ev in eval_headers(hdr, not http_only, label) if any_hdr else []:
            ff.append(doc.fn(rid, site, ev))
        if not _find(nodes, "log") and CONFIG.get("require_accesslog", True):
            ff.append(doc.fn("OTX-110", site, "no log directive in " + label))
        if _find(nodes, "rate_limit"):
            ff.append(doc.fn("OTX-155", site, "rate_limit on " + label))
        elif _find(nodes, "reverse_proxy", "php_fastcgi", "basicauth", "basic_auth") and CONFIG.get("require_ratelimit", True):
            ff.append(doc.fn("OTX-120", site, label))
    return ff

# ── Caddy JSON checks ──────────────────────────────────────────

def _jwalk(node: Any, path: str = "") -> List[Tuple[str, Dict[str, Any]]]:
    """All handler objects (recursing into subroutes) with their dotted JSON path."""
    out: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(node, dict):
        if "handler" in node:
            out.append((path, node))
        for k, v in node.items():
            out.extend(_jwalk(v, (path + "." + k) if path else k))
    elif isinstance(node, list):
        for i, x in enumerate(node):
            out.extend(_jwalk(x, path + "." + str(i)))
    return out

def _check_caddy_handler(doc: CaddyDoc, hp: str, h: Dict[str, Any], hdr: Dict[str, str]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    t = h.get("handler")
    if t == "reverse_proxy":
        if ((h.get("transport") or {}).get("tls") or {}).get("insecure_skip_verify"):
            ff.append(doc.fj("OTX-103", hp + ".transport.tls", "reverse_proxy → " +
                             ",".join(str(u.get("dial", "?")) for u in h.get("upstreams") or [])))
        if any(x in _ANY_NET for x in h.get("trusted_proxies") or []):
            ff.append(doc.fj("OTX-061", hp + ".trusted_proxies", ",".join(h.get("trusted_proxies"))))
    elif t == "file_server":
        if h.get("browse") is not None:
            ff.append(doc.fj("OTX-090", hp + ".browse", "file_server browse"))
        if not h.get("hide"):
            ff.append(doc.fj("OTX-092", hp, "file_server without hide"))
    elif t == "authentication":
        hb = (h.get("providers") or {}).get("http_basic") or {}
        algo = str((hb.get("hash") or {}).get("algorithm", "")).lower()
        for k, acc in enumerate(hb.get("accounts") or []):
            res = eval_hash(str(acc.get("username", "?")), str(acc.get("password", "")), algo)
            if res:
                ff.append(doc.fj(res[0], hp + ".providers.http_basic.accounts." + str(k), res[1]))
    elif t == "headers":
        resp = h.get("response") or {}
        for sec in ("set", "add"):
            for k, v in (resp.get(sec) or {}).items():
                hdr[k.lower()] = " ".join(str(x) for x in (v if isinstance(v, list) else [v]))
    elif t in ("templates", "metrics"):
        ff.append(doc.fj("OTX-093" if t == "templates" else "OTX-105", hp, t + " handler"))
    if t in ("file_server", "vars") and h.get("root") and _sensitive_root(str(h.get("root"))):
        ff.append(doc.fj("OTX-091", hp + ".root", "root " + str(h.get("root"))))
    return ff

def check_caddy_json(doc: CaddyDoc) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    j = doc.json
    adm = j.get("admin") if isinstance(j.get("admin"), dict) else {}
    lis = str(adm.get("listen", "localhost:2019"))
    if adm.get("disabled") or lis.startswith("unix/"):
        ff.append(doc.fj("OTX-152", "admin", "admin disabled" if adm.get("disabled") else "admin.listen=" + lis))
    else:
        loop = host_scope(split_hostport(lis)[0]) == "loopback"
        ff.append(doc.fj("OTX-101" if loop else "OTX-100", "admin.listen", "admin.listen=" + lis))
    for n, lg in ((j.get("logging") or {}).get("logs") or {}).items():
        if isinstance(lg, dict) and str(lg.get("level", "")).upper() == "DEBUG":
            ff.append(doc.fj("OTX-102", "logging.logs." + n + ".level", "logging.logs." + n + ".level=DEBUG"))
    for sn, srv in (((j.get("apps") or {}).get("http") or {}).get("servers") or {}).items():
        if not isinstance(srv, dict):
            continue
        base, ah = "apps.http.servers." + sn, srv.get("automatic_https") or {}
        if ah.get("disable") or ah.get("disable_redirects"):
            ff.append(doc.fj("OTX-083" if ah.get("disable") else "OTX-084", base + ".automatic_https",
                             "server " + sn + " automatic_https." + ("disable" if ah.get("disable") else "disable_redirects")))
        listen = [str(x) for x in srv.get("listen") or []]
        if listen and all(x.endswith(":80") for x in listen):
            ff.append(doc.fj("OTX-094", base + ".listen", "server " + sn + " listen " + ",".join(listen)))
        if "logs" not in srv and CONFIG.get("require_accesslog", True):
            ff.append(doc.fj("OTX-110", base, "server " + sn + " has no logs section"))
        if any(r in _ANY_NET for r in (srv.get("trusted_proxies") or {}).get("ranges", []) or []):
            ff.append(doc.fj("OTX-061", base + ".trusted_proxies", "server " + sn + " trusted_proxies"))
        if srv.get("metrics") is not None:
            ff.append(doc.fj("OTX-105", base + ".metrics", "server " + sn + " metrics enabled"))
        for i, cp in enumerate(srv.get("tls_connection_policies") or []):
            cpp = base + ".tls_connection_policies." + str(i)
            if tls_version_weak(cp.get("protocol_min", "")):
                ff.append(doc.fj("OTX-020", cpp + ".protocol_min", "protocol_min=" + str(cp.get("protocol_min"))))
            if weak_ciphers(cp.get("cipher_suites")):
                ff.append(doc.fj("OTX-021", cpp + ".cipher_suites", ", ".join(weak_ciphers(cp.get("cipher_suites"))[:4])))
            mode = str((cp.get("client_authentication") or {}).get("mode", ""))
            if mode in ("request", "require", "verify_if_given"):
                ff.append(doc.fj("OTX-024", cpp + ".client_authentication", "client_authentication.mode=" + mode))
        handlers = _jwalk(srv.get("routes") or [], base + ".routes")
        hdr: Dict[str, str] = {}
        for hp, h in handlers:
            ff.extend(_check_caddy_handler(doc, hp, h, hdr))
        names = [h.get("handler") for _p, h in handlers]
        if handlers and not hdr:
            ff.append(doc.fj("OTX-050", base + ".routes", "server " + sn + " has no headers handler"))
        for rid, ev in eval_headers(hdr, not listen or not all(x.endswith(":80") for x in listen), "server " + sn) if hdr else []:
            ff.append(doc.fj(rid, base + ".routes", ev))
        if "rate_limit" in names:
            ff.append(doc.fj("OTX-155", base + ".routes", "rate_limit handler"))
        elif ("reverse_proxy" in names or "authentication" in names) and CONFIG.get("require_ratelimit", True):
            ff.append(doc.fj("OTX-120", base + ".routes", "server " + sn))
    auto = ((j.get("apps") or {}).get("tls") or {}).get("automation") or {}
    on_demand = False
    for i, pol in enumerate(auto.get("policies") or []):
        pp, subj = "apps.tls.automation.policies." + str(i), [str(s) for s in pol.get("subjects") or []]
        public = any(is_external_host(s.lstrip("*.")) for s in subj) or not subj
        on_demand = on_demand or bool(pol.get("on_demand"))
        for k, iss in enumerate(pol.get("issuers") or []):
            ip, mod = pp + ".issuers." + str(k), str(iss.get("module", ""))
            if mod == "internal" and public:
                ff.append(doc.fj("OTX-085", ip, "issuer internal for " + (",".join(subj[:3]) or "all names")))
            elif mod in ("acme", "zerossl"):
                if "staging" in str(iss.get("ca", "")).lower():
                    ff.append(doc.fj("OTX-080", ip + ".ca", "ca=" + str(iss.get("ca"))))
                if not iss.get("email") or _PLACEHOLDER_EMAIL_RE.search(str(iss.get("email"))):
                    ff.append(doc.fj("OTX-081", ip, "issuer email=" + str(iss.get("email") or "unset")))
    od = auto.get("on_demand") or {}
    if on_demand and not (od.get("ask") or od.get("permission")):
        ff.append(doc.fj("OTX-086", "apps.tls.automation", "on_demand policy without ask / permission"))
    for i, lp in enumerate((((j.get("apps") or {}).get("tls") or {}).get("certificates") or {}).get("load_pem") or []):
        if "PRIVATE KEY" in str(lp.get("key", "")):
            ff.append(doc.fj("OTX-025", "apps.tls.certificates.load_pem." + str(i), "load_pem key " + mask_secret(lp.get("key"))))
    return ff

def caddy_summary(doc: CaddyDoc) -> Dict[str, Any]:
    if doc.kind == "json":
        adm = doc.json.get("admin") or {}
        return {"role": "Caddy (JSON)",
                "servers": ", ".join(((doc.json.get("apps") or {}).get("http") or {}).get("servers") or {}) or "-",
                "admin": "disabled" if adm.get("disabled") else str(adm.get("listen", "localhost:2019")),
                "handlers": len(_jwalk(doc.json))}
    m = doc.model
    if m is None:
        return {"role": "Caddy"}
    adm = m.gopt("admin")
    return {"role": "Caddyfile", "sites": len(m.sites),
            "addresses": ", ".join(a for s in m.sites for a in site_addresses(s))[:120] or "-",
            "admin": adm.args[0] if adm is not None and adm.args else "localhost:2019 (default)",
            "snippets": len(m.snippets),
            "global_options": ", ".join(c.name for c in (m.global_opts.children if m.global_opts else [])) or "-"}
