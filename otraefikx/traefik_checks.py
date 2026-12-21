

from __future__ import annotations
from .deps import Any, Dict, List, Path, difflib, re
from .config import CONFIG
from .evaluators import eval_hash, eval_headers
from .helpers import as_list, host_scope, is_external_host, is_reference, mask_secret, parse_url, sval, tb, tls_version_weak, weak_ciphers
from .knowledge import TRAEFIK_STATIC_KEYS, _ALLOW_MW_TYPES, _AUTH_MW_TYPES, _PLACEHOLDER_EMAIL_RE, _SECRET_ENV_RE
from .paths import file_mode, mode_str
from .rules import finding
from .traefik_model import TStack, is_socket_proxy, is_traefik_container

# ═══════════════════════════════════════════════════════════════
# TRAEFIK CHECKS
# ═══════════════════════════════════════════════════════════════

def check_traefik_api(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    api = st.s("api")
    apid = api if isinstance(api, dict) else {}
    insecure = api is not None and tb(api) is not False and bool(tb(apid.get("insecure")))
    if insecure:
        ff.append(st.f("OTX-001", "s.api.insecure", "api.insecure=true → dashboard/API on :8080 without auth"))
    if tb(apid.get("debug")):
        ff.append(st.f("OTX-003", "s.api.debug", "api.debug=true"))
    secured = 0
    for proto, n, r in st.routers():
        svc = sval(r.get("service")).lower()
        if svc in ("api@internal", "dashboard@internal"):
            types = st.router_mw_types(r)
            if set(types) & (_AUTH_MW_TYPES | _ALLOW_MW_TYPES):
                secured += 1
            else:
                ff.append(st.f("OTX-002", "d." + proto + ".routers." + n,
                               "router '" + n + "' → " + svc + " middlewares=" + (",".join(types) or "none")))
    tep = st.entrypoints().get("traefik")
    if tep is not None:
        uses = (["api"] if insecure else []) + \
            (["ping"] if st.s("ping") is not None and sval(st.s("ping.entrypoint", "traefik")).lower() == "traefik" else []) + \
            (["metrics"] if st.s("metrics.prometheus") is not None and
             sval(st.s("metrics.prometheus.entrypoint", "traefik")).lower() == "traefik" else [])
        if uses and host_scope(st.ep_addr("traefik")[0]) in ("wildcard", "public"):
            ff.append(st.f("OTX-004", "s.entrypoints.traefik.address", "traefik entryPoint " +
                           sval(tep.get("address", ":8080")) + " serves " + ",".join(uses)))
    if tb(st.s("providers.rest.insecure")):
        ff.append(st.f("OTX-073", "s.providers.rest.insecure", "providers.rest.insecure=true"))
    if st.have_static and not [x for x in ff if x["rule"] in ("OTX-001", "OTX-002")]:
        ff.append(st.f("OTX-152", "s.api", "dashboard routers authenticated: " + str(secured) if secured else
                       ("api not enabled" if api is None else "api not exposed insecurely")))
    return ff

def check_traefik_entrypoints(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    eps = st.entrypoints()
    routers = st.routers()
    redirect_ok = 0
    for name, ep in eps.items():
        base = "s.entrypoints." + name
        _host, port = st.ep_addr(name)
        if (port == 80 or name in ("web", "http", "insecure")) and not st.ep_is_tls(name):
            bound = [r for p, _n, r in routers if p == "http" and name in st.router_eps(r)]
            if st.ep_redirects(name) or (bound and all(st._redirect_mw(as_list(r.get("middlewares"))) for r in bound)):
                redirect_ok += 1
            else:
                ff.append(st.f("OTX-010", base + ".address", "entryPoint '" + name + "' " +
                               sval(ep.get("address", "?")) + " has no HTTPS redirection"))
        for sect, rid in (("forwardedheaders", "OTX-060"), ("proxyprotocol", "OTX-062")):
            cfg = ep.get(sect) if isinstance(ep.get(sect), dict) else {}
            if tb(cfg.get("insecure")):
                ff.append(st.f(rid, base + "." + sect + ".insecure", "entryPoints." + name + "." + sect + ".insecure=true"))
            for ip in as_list(cfg.get("trustedips")):
                if str(ip).strip() in ("0.0.0.0/0", "::/0"):
                    ff.append(st.f("OTX-061", base + "." + sect + ".trustedips",
                                   "entryPoints." + name + "." + sect + ".trustedIPs contains " + str(ip)))
    if (eps or routers) and st.have_static and not st.any_tls():
        ff.append(st.f("OTX-011", "s.entrypoints", "entryPoints: " + (", ".join(eps) or "none") + " — none terminates TLS"))
    if redirect_ok and not [x for x in ff if x["rule"] == "OTX-010"]:
        ff.append(st.f("OTX-151", "s.entrypoints", str(redirect_ok) + " plain-HTTP entryPoint(s) redirect to HTTPS"))
    for proto, n, r in routers:
        rule, svc = sval(r.get("rule")), sval(r.get("service")).lower()
        if proto == "http" and rule and not re.search(r"Host(Regexp|Header)?\s*\(", rule, re.I) and \
                not svc.endswith("@internal"):
            ff.append(st.f("OTX-013", "d.http.routers." + n + ".rule", "router '" + n + "' rule=" + rule[:80]))
    return ff

def check_traefik_tls(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    opts = st.d("tls.options") or {}
    for n, o in opts.items():
        if not isinstance(o, dict):
            continue
        key, before = "d.tls.options." + n, len(ff)
        if o.get("minversion") is not None and tls_version_weak(o.get("minversion")):
            ff.append(st.f("OTX-020", key + ".minversion", "tls.options." + n + ".minVersion=" + sval(o["minversion"])))
        bad = weak_ciphers(o.get("ciphersuites"))
        if bad:
            ff.append(st.f("OTX-021", key + ".ciphersuites", "tls.options." + n + ": " + ", ".join(bad[:4])))
        if n == "default" and not tb(o.get("snistrict")):
            ff.append(st.f("OTX-022", key, "tls.options.default.sniStrict=" + (sval(o.get("snistrict")) or "unset (false)")))
        cat = sval(st._get(o, "clientauth.clientauthtype"))
        if cat in ("RequestClientCert", "RequireAnyClientCert", "VerifyClientCertIfGiven"):
            ff.append(st.f("OTX-024", key + ".clientauth", "tls.options." + n + ".clientAuth.clientAuthType=" + cat))
        if n == "default" and len(ff) == before:
            ff.append(st.f("OTX-153", key, "tls.options.default: minVersion " + (sval(o.get("minversion")) or
                                                                               "default (TLS1.2)") + ", sniStrict"))
    if st.any_tls() and "default" not in opts and st.have_static:
        ff.append(st.f("OTX-022", "d.tls", "no tls.options.default — sniStrict defaults to false"))
    certs = [c for c in as_list(st.d("tls.certificates")) + [st.d("tls.stores.default.defaultcertificate")]
             if isinstance(c, dict) and sval(c.get("keyfile"))]
    for c in certs:
        kf = sval(c.get("keyfile"))
        if "PRIVATE KEY" in kf:
            ff.append(st.f("OTX-025", "d.tls.certificates", "inline PEM private key " + mask_secret(kf)))
        elif CONFIG.get("check_perms", True):
            rp = st.ctx.real(kf, st.static_dir)
            m = file_mode(rp)
            if m is not None and m & 0o044:
                ff.append(st.f("OTX-026", "d.tls.certificates", kf + " mode " + mode_str(rp)))
    return ff

def check_traefik_transport(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    cands = [("s.serverstransport.insecureskipverify", st.s("serverstransport.insecureskipverify"), "serversTransport"),
             ("s.tcpserverstransport.tls.insecureskipverify", st.s("tcpserverstransport.tls.insecureskipverify"),
              "tcpServersTransport.tls")]
    for proto, sub in (("http", "insecureskipverify"), ("tcp", "tls.insecureskipverify")):
        for n, t in (st.d(proto + ".serverstransports") or {}).items():
            cands.append(("d." + proto + ".serverstransports." + n, st._get(t, sub), proto + ".serversTransports." + n))
    for key, v, label in cands:
        if tb(v):
            ff.append(st.f("OTX-030", key, label + ".insecureSkipVerify=true"))
    for n, s in (st.d("http.services") or {}).items():
        for sv in as_list(st._get(s, "loadbalancer.servers")):
            url = sval(sv.get("url")) if isinstance(sv, dict) else ""
            sch, host, _p = parse_url(url) if url else ("", "", None)
            if sch == "http" and is_external_host(host):
                ff.append(st.f("OTX-031", "d.http.services." + n, "service '" + n + "' → " + url))
    return ff

def traefik_headers_map(c: Dict[str, Any]) -> Dict[str, str]:
    """Translate a Traefik headers middleware into the equivalent response-header map."""
    hdr = {str(k).lower(): sval(v) for k, v in (c.get("customresponseheaders") or {}).items()
           if isinstance(c.get("customresponseheaders"), dict)}
    if sval(c.get("stsseconds")).strip() not in ("", "0"):
        hdr["strict-transport-security"] = "max-age=" + sval(c.get("stsseconds"))
    if tb(c.get("framedeny")) or sval(c.get("customframeoptionsvalue")):
        hdr["x-frame-options"] = sval(c.get("customframeoptionsvalue")) or "DENY"
    if tb(c.get("contenttypenosniff")):
        hdr["x-content-type-options"] = "nosniff"
    if sval(c.get("contentsecuritypolicy")):
        hdr["content-security-policy"] = sval(c.get("contentsecuritypolicy"))
    origins = [str(x) for x in as_list(c.get("accesscontrolalloworiginlist"))]
    if origins:
        hdr["access-control-allow-origin"] = ",".join(origins)
    if tb(c.get("accesscontrolallowcredentials")):
        hdr["access-control-allow-credentials"] = "true"
    return hdr

def check_traefik_middlewares(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    mws = st.middlewares()
    routers = [x for x in st.routers() if x[0] == "http"]
    for n, (t, c) in mws.items():
        key = "d.http.middlewares." + n + "." + t
        if t == "basicauth":
            users = [str(u) for u in as_list(c.get("users"))]
            if sval(c.get("usersfile")):
                try:
                    users += [x.strip() for x in st.ctx.real(sval(c.get("usersfile")), st.static_dir)
                              .read_text(encoding="utf-8", errors="replace").splitlines() if x.strip() and x[0] != "#"]
                except OSError:
                    pass
            for u in users:
                user, _, h = u.partition(":")
                res = eval_hash(user, h)
                if res:
                    ff.append(st.f(res[0], key + ".users", "middleware '" + n + "' " + res[1]))
        elif t == "digestauth":
            ff.append(st.f("OTX-045", key, "middleware '" + n + "' digestAuth"))
        elif t == "forwardauth":
            addr = sval(c.get("address"))
            sch, host, _p = parse_url(addr) if addr else ("", "", None)
            if sch == "http" and is_external_host(host):
                ff.append(st.f("OTX-033", key + ".address", "forwardAuth '" + n + "' → " + addr))
            if tb(st._get(c, "tls.insecureskipverify")):
                ff.append(st.f("OTX-032", key + ".tls", "forwardAuth '" + n + "' tls.insecureSkipVerify=true"))
            if tb(c.get("trustforwardheader")):
                ff.append(st.f("OTX-046", key + ".trustforwardheader", "forwardAuth '" + n + "' trustForwardHeader=true"))
        elif t in _ALLOW_MW_TYPES:
            for r in as_list(c.get("sourcerange")):
                if str(r).strip() in ("0.0.0.0/0", "::/0"):
                    ff.append(st.f("OTX-047", key + ".sourcerange", "middleware '" + n + "' sourceRange " + str(r)))
        elif t == "redirectscheme" and sval(c.get("scheme")).lower() == "http":
            ff.append(st.f("OTX-058", key + ".scheme", "redirectScheme '" + n + "' scheme=http"))
    for _p, rn, r in routers:
        if "basicauth" in st.router_mw_types(r) and not st.router_tls(r) and \
                not all(st.ep_redirects(e) for e in st.router_eps(r) or ["?"]):
            ff.append(st.f("OTX-044", "d.http.routers." + rn, "router '" + rn + "' basicAuth on " +
                           (",".join(st.router_eps(r)) or "all entryPoints") + " without TLS"))
    hdrs = [(n, c) for n, (t, c) in mws.items() if t == "headers"]
    if (routers or mws) and not hdrs:
        ff.append(st.f("OTX-050", "d.http.middlewares", "no headers middleware among " + str(len(mws)) + " middleware(s)"))
    elif hdrs:
        merged: Dict[str, str] = {}
        for n, c in hdrs:
            hm = traefik_headers_map(c)
            if hm.get("access-control-allow-origin") == "*" and hm.get("access-control-allow-credentials") == "true":
                ff.append(st.f("OTX-056", "d.http.middlewares." + n, "headers '" + n + "' allowOrigin=* + credentials"))
            for k, v in hm.items():
                if k == "strict-transport-security" and k in merged:
                    v = max(merged[k], v, key=lambda x: int(re.sub(r"\D", "", x) or 0))
                merged[k] = v
        merged.pop("access-control-allow-origin", None)
        for rid, ev in eval_headers(merged, True, "headers middlewares " + ",".join(n for n, _c in hdrs)):
            ff.append(st.f(rid, "d.http.middlewares." + hdrs[0][0], ev))
    rl = [n for n, (t, _c) in mws.items() if t == "ratelimit" and sval(_c.get("average")).strip() not in ("0", "0.0")]
    if rl:
        ff.append(st.f("OTX-155", "d.http.middlewares." + rl[0], "rateLimit middleware(s): " + ", ".join(rl)))
    elif routers and CONFIG.get("require_ratelimit", True):
        ff.append(st.f("OTX-120", "d.http.middlewares", str(len(routers)) + " HTTP router(s), no effective rateLimit"))
    return ff

def check_traefik_providers(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for kind in ("docker", "swarm"):
        dp = st.s("providers." + kind)
        if dp is None:
            continue
        dpd, base = (dp if isinstance(dp, dict) else {}), "s.providers." + kind
        ebd = tb(dpd.get("exposedbydefault"))
        if ebd is False:
            ff.append(st.f("OTX-154", base + ".exposedbydefault", "providers." + kind + ".exposedByDefault=false"))
        else:
            ff.append(st.f("OTX-070", base, "providers." + kind + ".exposedByDefault=" +
                           ("true" if ebd else "unset (default true)")))
        ep = sval(dpd.get("endpoint")) or "unix:///var/run/docker.sock"
        _s, host, _p = parse_url(re.sub(r"^tcp://", "http://", ep))
        if ep.startswith(("tcp://", "http://")) and not isinstance(dpd.get("tls"), dict) and \
                "proxy" not in host.lower() and host_scope(host) != "loopback":
            ff.append(st.f("OTX-071", base + ".endpoint", "endpoint=" + ep + " without tls"))
        elif ep.startswith("unix://") and not any(is_socket_proxy(c) for c in st.containers):
            ff.append(st.f("OTX-072", base + ".endpoint", "endpoint=" + ep))
    return ff

def check_traefik_acme(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for n, r in (st.s("certificatesresolvers") or {}).items():
        acme = r.get("acme") if isinstance(r, dict) else None
        if not isinstance(acme, dict):
            continue
        base = "s.certificatesresolvers." + n + ".acme"
        ca, em = sval(acme.get("caserver")), sval(acme.get("email"))
        if "staging" in ca.lower():
            ff.append(st.f("OTX-080", base + ".caserver", "resolver '" + n + "' caServer=" + ca))
        if not em or _PLACEHOLDER_EMAIL_RE.search(em):
            ff.append(st.f("OTX-081", base, "resolver '" + n + "' email=" + (em or "unset")))
        storage = sval(acme.get("storage")) or "acme.json"
        rp = st.ctx.real(storage, st.static_dir)
        m = file_mode(rp)
        if CONFIG.get("check_perms", True) and m is not None and rp.is_file() and m & 0o077:
            ff.append(st.f("OTX-082", base + ".storage", storage + " mode " + mode_str(rp)))
    return ff

def check_traefik_logging(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    if not st.have_static:
        return ff
    if st.s("accesslog") is None and CONFIG.get("require_accesslog", True):
        ff.append(st.f("OTX-110", None, "accessLog section absent"))
    if sval(st.s("log.level")).lower() in ("debug", "trace"):
        ff.append(st.f("OTX-111", "s.log.level", "log.level=" + sval(st.s("log.level")).upper()))
    prom = st.s("metrics.prometheus")
    if prom is not None and not tb(st.s("metrics.prometheus.manualrouting")):
        epn = sval(st.s("metrics.prometheus.entrypoint")).lower() or "traefik"
        host, port = st.ep_addr(epn)
        if epn in ("web", "websecure", "http", "https") or port in (80, 443) or \
                (epn != "traefik" and epn in st.entrypoints() and host_scope(host) in ("wildcard", "public")):
            ff.append(st.f("OTX-112", "s.metrics.prometheus", "metrics.prometheus.entryPoint=" + epn))
    if st.s("pilot") is not None:
        ff.append(st.f("OTX-114", "s.pilot", "pilot section (token " + mask_secret(sval(st.s("pilot.token"))) + ")"))
    if tb(st.s("global.sendanonymoususage")):
        ff.append(st.f("OTX-114", "s.global.sendanonymoususage", "global.sendAnonymousUsage=true"))
    cnv = tb(st.s("global.checknewversion"))
    if cnv is not False:
        ff.append(st.f("OTX-115", "s.global.checknewversion", "global.checkNewVersion=" +
                       ("true" if cnv else "unset (default true)")))
    plugins = st.s("experimental.plugins")
    if isinstance(plugins, dict) and plugins:
        ff.append(st.f("OTX-116", "s.experimental.plugins", "plugins: " + ", ".join(plugins)))
    return ff

def check_traefik_containers(st: TStack) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    ebd = (lambda dp: None if dp is None else tb((dp if isinstance(dp, dict) else {}).get("exposedbydefault")) is not False)(
        st.s("providers.docker"))
    for c in st.containers:
        cn, is_tr = "container '" + c["name"] + "' ", is_traefik_container(c)
        loc = {"file": c["file"], "line": c["line"]}
        for src, dst, rw in c["mounts"]:
            if "docker.sock" in src + dst and not is_socket_proxy(c):
                ff.append(finding("OTX-074" if rw else "OTX-075", evidence=cn + src + ":" + dst + (":rw" if rw else ":ro"),
                                  **loc))
        if c["privileged"] and (is_tr or is_socket_proxy(c)):
            ff.append(finding("OTX-076", evidence=cn + "privileged=true", **loc))
        if is_tr:
            for hip, hport, target in c["ports"]:
                if target == "8080" and hip in ("", "0.0.0.0", "::") and hport:
                    ff.append(finding("OTX-077", evidence=cn + "publishes " + (hip or "0.0.0.0") + ":" + hport + "→8080",
                                      **loc))
            if not any("no-new-privileges" in s for s in c["secopt"]):
                ff.append(finding("OTX-079", evidence=cn + "security_opt=" + (",".join(c["secopt"]) or "none"), **loc))
        elif ebd and not is_socket_proxy(c) and tb(c["labels"].get("traefik.enable")) is None:
            ff.append(finding("OTX-078", evidence=cn + "(" + (c["image"] or "?") + ") has no traefik.enable", **loc))
        for k, v in list(c["env"].items()) + [(k, v) for k, v in c["labels"].items() if not k.lower().startswith("traefik.")]:
            if _SECRET_ENV_RE.search(k.split(".")[-1]) and v and not is_reference(v) and not k.upper().endswith("_FILE"):
                ff.append(finding("OTX-130", evidence=cn + k + "=" + mask_secret(v), **loc))
    return ff

def check_traefik_hygiene(st: TStack) -> List[Dict[str, Any]]:
    ff = [finding("OTX-140", file=disp, line=ln, evidence=msg[:120]) for disp, msg, ln in st.errors]
    for disp, k, ln in st.unknown:
        sug = difflib.get_close_matches(k, sorted(TRAEFIK_STATIC_KEYS), n=1, cutoff=0.75)
        ff.append(finding("OTX-141", file=disp, line=ln, evidence=k + (" (did you mean " + sug[0] + "?)" if sug else "")))
    return ff

def check_perms_files(paths: List[Path], texts: Dict[str, str]) -> List[Dict[str, Any]]:
    ff: List[Dict[str, Any]] = []
    for p in paths if CONFIG.get("check_perms", True) else []:
        m = file_mode(p)
        if m is None:
            continue
        if m & 0o022:
            ff.append(finding("OTX-132" if m & 0o002 else "OTX-133", file=str(p), evidence="mode " + mode_str(p)))
        if m & 0o004 and re.search(r"(\$2[aby]?\$|\$apr1\$|PRIVATE KEY|basic_?auth|token\s*[:=]\s*\S{8,}|password\s*[:=])",
                                   texts.get(str(p), ""), re.I):
            ff.append(finding("OTX-131", file=str(p), evidence="mode " + mode_str(p) + ", contains credentials"))
    return ff

def traefik_summary(st: TStack) -> Dict[str, Any]:
    api = st.s("api")
    return {
        "role": "Traefik stack", "inputs": ", ".join(sorted(set(st.kinds.values()))) or "-",
        "entrypoints": ", ".join(k + "=" + sval(v.get("address", "?")) + ("+tls" if st.ep_is_tls(k) else "")
                                 for k, v in st.entrypoints().items()) or "-",
        "api": "disabled" if api is None else ("insecure" if tb(st.s("api.insecure")) else "enabled"),
        "providers": ", ".join(k for k in (st.s("providers") or {}) if k != "_value") or "-",
        "routers": len(st.routers()), "middlewares": len(st.middlewares()),
        "tls_options": ", ".join(st.d("tls.options") or {}) or "-", "containers": len(st.containers),
    }

TRAEFIK_CHECKS = [check_traefik_hygiene, check_traefik_api, check_traefik_entrypoints, check_traefik_tls,
                  check_traefik_transport, check_traefik_middlewares, check_traefik_providers, check_traefik_acme,
                  check_traefik_logging, check_traefik_containers]
