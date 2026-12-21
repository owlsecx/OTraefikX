

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Set, Tuple, json, re
from .helpers import ParseError, as_list, split_hostport, sval, tb
from .knowledge import TRAEFIK_DYNAMIC_KEYS, TRAEFIK_STATIC_KEYS
from .paths import Ctx
from .rules import finding
from .toml_json_parser import env_to_flags, flags_to_tree, json_lines, lower_keys, parse_cli_flags, parse_toml, set_path, split_cmd
from .yaml_parser import deep_merge, parse_yaml_lite, yaml_scalar

# ═══════════════════════════════════════════════════════════════
# TRAEFIK STACK MODEL  (static + dynamic + Docker containers)
# ═══════════════════════════════════════════════════════════════

def _kv_list(v: Any) -> Dict[str, str]:
    """compose labels / environment: list of "K=V" or a mapping."""
    if isinstance(v, dict):
        return {str(k): "" if x is None else (str(x).lower() if isinstance(x, bool) else str(x)) for k, x in v.items()}
    out: Dict[str, str] = {}
    for x in v or []:
        k, _, val = str(x).partition("=")
        out[k.strip()] = val.strip().strip("\"'")
    return out

def _container(name: str, image: str, labels: Dict[str, str], env: Dict[str, str], mounts: List[Tuple[str, str, bool]],
               ports: List[Tuple[str, str, str]], cmd: List[str], privileged: bool, secopt: List[str],
               disp: str, line: int, lab_lines: Optional[Dict[str, int]] = None) -> Dict[str, Any]:
    return {"name": name, "image": image, "labels": labels, "env": env, "mounts": mounts, "ports": ports,
            "cmd": cmd, "privileged": privileged, "secopt": secopt, "file": disp, "line": line,
            "label_lines": lab_lines or {}}

def _container_from_compose(name: str, svc: Dict[str, Any], disp: str, lines: Dict[str, int]) -> Dict[str, Any]:
    mounts: List[Tuple[str, str, bool]] = []
    for v in svc.get("volumes") or []:
        if isinstance(v, dict):
            mounts.append((str(v.get("source", "")), str(v.get("target", "")), not tb(v.get("read_only"))))
        elif str(v).count(":") >= 1:
            parts = str(v).split(":")
            mounts.append((parts[0], parts[1], "ro" not in (parts[2] if len(parts) > 2 else "rw").split(",")))
    ports: List[Tuple[str, str, str]] = []
    for p in svc.get("ports") or []:
        if isinstance(p, dict):
            ports.append((str(p.get("host_ip", "")), str(p.get("published", "")), str(p.get("target", ""))))
        else:
            parts = str(p).split("/")[0].rsplit(":", 2)
            ports.append(tuple([""] * (3 - len(parts)) + [x.strip("[]") for x in parts]))  # type: ignore[arg-type]
    base = "services." + name
    raw = svc.get("labels")
    lab_lines = {str(x).partition("=")[0].strip(): lines.get(base + ".labels." + str(i), 0)
                 for i, x in enumerate(raw)} if isinstance(raw, list) else \
        {str(k): lines.get(base + ".labels." + str(k), 0) for k in (raw or {})}
    return _container(name, str(svc.get("image", "")), _kv_list(raw), _kv_list(svc.get("environment")), mounts, ports,
                      split_cmd(svc.get("entrypoint")) + split_cmd(svc.get("command")), bool(tb(svc.get("privileged"))),
                      [str(x) for x in svc.get("security_opt") or []], disp, lines.get(base, 0), lab_lines)

def _container_from_inspect(obj: Dict[str, Any], disp: str) -> Dict[str, Any]:
    cfg, hc = obj.get("Config") or {}, obj.get("HostConfig") or {}
    mounts = [(str(m.get("Source", "")), str(m.get("Destination", "")), bool(m.get("RW", True)))
              for m in obj.get("Mounts") or []]
    for b in hc.get("Binds") or []:
        parts = str(b).split(":")
        if len(parts) >= 2 and not any(x[0] == parts[0] and x[1] == parts[1] for x in mounts):
            mounts.append((parts[0], parts[1], "ro" not in (parts[2] if len(parts) > 2 else "").split(",")))
    ports = [(str(b.get("HostIp", "")), str(b.get("HostPort", "")), str(t).split("/")[0])
             for t, binds in (hc.get("PortBindings") or {}).items() for b in binds or []]
    cmd = [str(x) for x in (cfg.get("Entrypoint") or []) + (cfg.get("Cmd") or []) + (obj.get("Args") or [])]
    return _container(str(obj.get("Name", "?")).lstrip("/"), str(cfg.get("Image", "")),
                      {str(k): str(v) for k, v in (cfg.get("Labels") or {}).items()}, _kv_list(cfg.get("Env") or []),
                      mounts, ports, cmd, bool(hc.get("Privileged")), [str(x) for x in hc.get("SecurityOpt") or []],
                      disp, 0)

def is_traefik_container(c: Dict[str, Any]) -> bool:
    img = c["image"].lower()
    if "traefik" in img and "whoami" not in img:
        return True
    return any(re.match(r"^--(entrypoints|providers|api|certificatesresolvers)\.", a.lower()) for a in c["cmd"])

def is_socket_proxy(c: Dict[str, Any]) -> bool:
    return bool(re.search(r"socket[-_]?proxy|docker-?proxy", c["image"].lower() + " " + c["name"].lower()))

class TStack:
    """A Traefik deployment: static config, dynamic config and Docker containers, merged."""
    def __init__(self, paths: List[Path], ctx: Ctx, display: Optional[str] = None) -> None:
        self.paths, self.ctx = paths, ctx
        self.display = display or str(paths[0])
        self.static: Dict[str, Any] = {}
        self.dynamic: Dict[str, Any] = {}
        self.origin: Dict[str, Tuple[str, int]] = {}
        self.kinds: Dict[str, str] = {}
        self.texts: Dict[str, str] = {}
        self.containers: List[Dict[str, Any]] = []
        self.errors, self.read_errors, self.unknown = [], [], []  # type: ignore[var-annotated]
        self.static_dir: Optional[Path] = None
        self.have_static = False
    # ── loading ─────────────────────────────────────────────
    def load(self) -> "TStack":
        for p in self.paths:
            try:
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError as e:
                self.read_errors.append((str(p), str(e)))
                continue
            self.texts[str(p)] = text
            self.parse_text(text, str(p), p.suffix.lower(), p)
        return self
    def parse_text(self, text: str, disp: str, suffix: str = "", real: Optional[Path] = None) -> "TStack":
        try:
            if suffix == ".toml":
                data, lines = parse_toml(text)
                self._ingest_config(data, lines, disp, real)
            elif suffix == ".json" or text.lstrip().startswith(("{", "[")):
                raw = json.loads(text)
                objs = raw if isinstance(raw, list) else [raw]
                if objs and all(isinstance(o, dict) and "Config" in o for o in objs):
                    self.kinds[disp] = "docker-inspect"
                    for o in objs:
                        self._ingest_container(_container_from_inspect(o, disp))
                elif isinstance(raw, dict):
                    self._ingest_config(raw, json_lines(text, raw), disp, real)
            else:
                data, lines, _dups = parse_yaml_lite(text)
                svcs = data.get("services") if isinstance(data, dict) else None
                if isinstance(svcs, dict) and any(isinstance(s, dict) and ("image" in s or "labels" in s)
                                                  for s in svcs.values()):
                    self.kinds[disp] = "compose"
                    for name, svc in svcs.items():
                        if isinstance(svc, dict):
                            self._ingest_container(_container_from_compose(str(name), svc, disp, lines))
                elif isinstance(data, dict):
                    self._ingest_config(data, lines, disp, real)
        except ParseError as e:
            self.errors.append((disp, e.msg, e.line))
        except ValueError as e:          # json.JSONDecodeError
            self.errors.append((disp, str(e).split(":")[0], getattr(e, "lineno", 0)))
        return self
    def _ingest_config(self, data: Dict[str, Any], lines: Dict[str, int], disp: str, real: Optional[Path]) -> None:
        low_lines: Dict[str, int] = {}
        low = lower_keys(data, lines, "", low_lines)
        known = [k for k in low if k in TRAEFIK_STATIC_KEYS]
        dyn = {k: v for k, v in low.items() if k in TRAEFIK_DYNAMIC_KEYS}
        if not known and not dyn:
            return
        if known:
            self.have_static = True
            self.static_dir = self.static_dir or (real.parent if real else None)
            self.unknown += [(disp, k, low_lines.get(k, 0)) for k in low
                             if k not in TRAEFIK_STATIC_KEYS and k not in TRAEFIK_DYNAMIC_KEYS]
        self.kinds[disp] = "static" if not dyn else ("dynamic" if not known else "static+dynamic")
        deep_merge(self.static, {k: low[k] for k in known})
        deep_merge(self.dynamic, dyn)
        for k, ln in low_lines.items():
            self.origin[("d." if k.split(".")[0] in TRAEFIK_DYNAMIC_KEYS else "s.") + k] = (disp, ln)
    def _ingest_container(self, c: Dict[str, Any]) -> None:
        self.containers.append(c)
        tree: Dict[str, Any] = {}
        for k, v in c["labels"].items():
            parts = k.lower().split(".")
            if parts[0] != "traefik" or len(parts) < 3 or parts[1] not in TRAEFIK_DYNAMIC_KEYS:
                continue
            set_path(tree, parts[1:], yaml_scalar(v.replace("$$", "$")) if v else "")
            self.origin["d." + ".".join(parts[1:])] = (c["file"], c["label_lines"].get(k, c["line"]))
        deep_merge(self.dynamic, tree)
        if is_traefik_container(c):
            flags = parse_cli_flags(c["cmd"]) + env_to_flags(c["env"])
            st = {k: v for k, v in flags_to_tree(flags).items() if k in TRAEFIK_STATIC_KEYS}
            if st:
                self.have_static = True
                deep_merge(self.static, st)
                for k, _v in flags:
                    self.origin.setdefault("s." + k.lower(), (c["file"], c["line"]))
    # ── access ──────────────────────────────────────────────
    @staticmethod
    def _get(node: Any, path: str, default: Any = None) -> Any:
        for p in path.split("."):
            if not isinstance(node, dict) or p not in node:
                return default
            node = node[p]
        return node
    def s(self, path: str, default: Any = None) -> Any:
        return self._get(self.static, path, default)
    def d(self, path: str, default: Any = None) -> Any:
        return self._get(self.dynamic, path, default)
    def f(self, rid: str, key: Optional[str], evidence: str = "", **kw: Any) -> Dict[str, Any]:
        fl, ln = (str(self.paths[0]) if len(self.paths) == 1 else self.display), 0
        parts = (key or "").split(".")
        while len(parts) > 1:
            if ".".join(parts) in self.origin:
                fl, ln = self.origin[".".join(parts)]
                break
            parts.pop()
        return finding(rid, evidence=evidence, file=fl, line=ln, **kw)
    # ── semantic helpers ────────────────────────────────────
    def entrypoints(self) -> Dict[str, Dict[str, Any]]:
        return {k: (v if isinstance(v, dict) else {}) for k, v in (self.s("entrypoints") or {}).items() if k != "_value"}
    def routers(self) -> List[Tuple[str, str, Dict[str, Any]]]:
        return [(proto, n, r) for proto in ("http", "tcp") for n, r in (self.d(proto + ".routers") or {}).items()
                if isinstance(r, dict)]
    def middlewares(self) -> Dict[str, Tuple[str, Dict[str, Any]]]:
        out: Dict[str, Tuple[str, Dict[str, Any]]] = {}
        for n, m in (self.d("http.middlewares") or {}).items():
            types = [k for k in m if k != "_value"] if isinstance(m, dict) else []
            if types:
                out[n] = (types[0], m[types[0]] if isinstance(m[types[0]], dict) else {"_value": m[types[0]]})
        return out
    def ep_addr(self, name: str) -> Tuple[str, Optional[int]]:
        return split_hostport(sval(self.entrypoints().get(name, {}).get("address", "")))
    def ep_is_tls(self, name: str) -> bool:
        t = self._get(self.entrypoints().get(name, {}), "http.tls")
        return t is not None and tb(t) is not False
    def ep_redirects(self, name: str) -> bool:
        ep = self.entrypoints().get(name, {})
        red = self._get(ep, "http.redirections.entrypoint")
        if isinstance(red, dict) and red.get("to"):
            return sval(red.get("scheme", "https")).lower() != "http"
        return self._redirect_mw(as_list(self._get(ep, "http.middlewares")))
    def _redirect_mw(self, refs: List[Any]) -> bool:
        mws = self.middlewares()
        return any(mws.get(self.mw_name(str(m)), ("", {}))[0] == "redirectscheme" and
                   sval(mws[self.mw_name(str(m))][1].get("scheme", "")).lower() == "https" for m in refs)
    @staticmethod
    def mw_name(ref: str) -> str:
        r = ref.strip().lower()
        n, _, prov = r.partition("@")
        return n if prov in ("file", "docker", "swarm", "kubernetescrd", "consulcatalog", "nomad", "redis", "http") else r
    def router_eps(self, r: Dict[str, Any]) -> List[str]:
        return [str(e).lower() for e in as_list(r.get("entrypoints"))] or list(self.entrypoints())
    def router_tls(self, r: Dict[str, Any]) -> bool:
        if "tls" in r and tb(r["tls"]) is not False:
            return True
        eps = self.router_eps(r)
        return bool(eps) and all(self.ep_is_tls(e) for e in eps)
    def router_mw_types(self, r: Dict[str, Any]) -> List[str]:
        mws = self.middlewares()
        refs = [str(x) for x in as_list(r.get("middlewares"))]
        for e in self.router_eps(r):
            refs += [str(x) for x in as_list(self._get(self.entrypoints().get(e, {}), "http.middlewares"))]
        types: List[str] = []
        seen: Set[str] = set()
        while refs:
            ref = self.mw_name(refs.pop())
            if ref in seen:
                continue
            seen.add(ref)
            t, cfg = mws.get(ref, ("", {}))
            if t == "chain":
                refs += [str(x) for x in as_list(cfg.get("middlewares"))]
            elif t:
                types.append(t)
        return types
    def any_tls(self) -> bool:
        return any(self.ep_is_tls(e) for e in self.entrypoints()) or \
            any("tls" in r and tb(r["tls"]) is not False for _p, _n, r in self.routers())
