

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path, Tuple, json, os, re, shutil, tempfile, textwrap
from .audit import audit_targets, compute_score
from .config import CONFIG
from .constants import __version__
from .export import EXPORTERS
from .finding_model import CATEGORIES, PRODUCTS
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES
from .ui import err, info, ok, print_header, section, stamp

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = [
    "SuperSecretAdminPw!", "pl41nT3xtPassw0rd", "cf-tok-9f8e7d6c5b4a39281706aabbcc",
    "pilot-tok-0123456789abcdef0011", "MIIEvQIBADANBgkqhkiG9w0DEMOKEY", "hunter2-demo-password",
    "$apr1$H6uskkkW$IgXLP6ewTrSuBkTrqE8wj/", "dgst-tok-77665544332211", "caddyPlainPw-123",
]

_DEMO_TRAEFIK_STATIC = """# OTraefikX demo — deliberately insecure Traefik static config (flow-style YAML)
global: {sendAnonymousUsage: true}
log: {level: DEBUG}
api: {insecure: true, dashboard: true, debug: true}
entryPoints:
  web: {address: ":80", forwardedHeaders: {insecure: true}, transport: {respondingTimeouts: {readTimeout: 0}}}
  websecure: {address: ":443", http: {tls: {}}, proxyProtocol: {insecure: true}, forwardedHeaders: {trustedIPs: ["0.0.0.0/0"]}}
  traefik: {address: "0.0.0.0:8080"}
serversTransport: {insecureSkipVerify: true}
providers:
  docker: {endpoint: "tcp://10.0.0.7:2375"}
  rest: {insecure: true}
metrics: {prometheus: {entryPoint: websecure}}
pilot: {token: "pilot-tok-0123456789abcdef0011"}
experimental: {plugins: {sablier: {moduleName: github.com/acouvreur/sablier, version: v1.4.0}}}
certificatesResolvers:
  le:
    acme: {email: admin@example.com, caServer: "https://acme-staging-v02.api.letsencrypt.org/directory", storage: acme.json}
"""

_DEMO_TRAEFIK_DYNAMIC = """# OTraefikX demo — insecure dynamic configuration (file provider)
http:
  routers:
    dashboard: {rule: "PathPrefix(`/dashboard`)", service: api@internal, entryPoints: [web]}
    open: {rule: "PathPrefix(`/api`)", service: legacy, entryPoints: [websecure]}
    admin: {rule: "Host(`admin.example.com`)", entryPoints: [web], middlewares: [admin-auth, cors], service: legacy}
    sso: {rule: "Host(`sso.example.com`)", middlewares: [sso-auth, everyone, slow, downgrade, digest, ghost-mw], tls: {}}
  middlewares:
    admin-auth:
      basicAuth:
        users:
          - "admin:SuperSecretAdminPw!"
          - "ops:$apr1$H6uskkkW$IgXLP6ewTrSuBkTrqE8wj/"
          - "old:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g="
          - "weak:$2y$05$abcdefghijklmnopqrstuuG5Y7l1QJr3c5xg1bU0r4kXl2m3n4o5p"
    digest: {digestAuth: {users: ["test:traefik:a2688e031edb4be6a3797f3882655c05"]}}
    sso-auth: {forwardAuth: {address: "http://auth.example.net/verify", trustForwardHeader: true, tls: {insecureSkipVerify: true}}}
    everyone: {ipAllowList: {sourceRange: ["0.0.0.0/0"]}}
    slow: {rateLimit: {average: 0}}
    downgrade: {redirectScheme: {scheme: http}}
    cors: {headers: {accessControlAllowOriginList: ["*"], accessControlAllowCredentials: true, stsSeconds: 3600}}
  services:
    legacy: {loadBalancer: {servers: [{url: "http://legacy.example.com:8080"}]}}
  serversTransports:
    insecure: {insecureSkipVerify: true}
tcp:
  routers:
    db: {rule: "HostSNI(`*`)", service: db, entryPoints: [web]}
tls:
  options:
    default: {minVersion: VersionTLS10, cipherSuites: [TLS_RSA_WITH_3DES_EDE_CBC_SHA, TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA]}
    legacy: {maxVersion: VersionTLS12, clientAuth: {clientAuthType: RequestClientCert}}
  certificates:
    - certFile: /etc/traefik/certs/site.crt
      keyFile: |
        -----BEGIN PRIVATE KEY-----
        MIIEvQIBADANBgkqhkiG9w0DEMOKEY
        -----END PRIVATE KEY-----
"""

_DEMO_COMPOSE = """# OTraefikX demo — insecure docker compose stack
services:
  traefik:
    image: traefik:v2.11
    privileged: true
    command: [--api.insecure=true, --providers.docker=true, "--entrypoints.web.address=:80"]
    ports: ["80:80", "8080:8080"]
    environment: [CF_API_EMAIL=ops@example.org, CF_API_TOKEN=cf-tok-9f8e7d6c5b4a39281706aabbcc]
    volumes: ["/var/run/docker.sock:/var/run/docker.sock"]
  app:
    image: ghcr.io/acme/app:1.2
    labels:
      - traefik.http.routers.app.rule=Host(`app.example.com`)
      - traefik.http.routers.app.middlewares=app-auth
      - "traefik.http.middlewares.app-auth.basicauth.users=bob:$$apr1$$Fq9vT2aX$$k2vQq3hY1uZ8WlR0eT4bN/"
  db: {image: "postgres:16", environment: {POSTGRES_PASSWORD: hunter2-demo-password}}
"""

_DEMO_INSPECT = [{"Name": "/edge-proxy", "Config": {"Image": "traefik:v3.0", "Labels": {"com.example.team": "edge"},
    "Cmd": ["--providers.docker.exposedbydefault=true", "--entrypoints.web.address=:80"], "Env": ["TRAEFIK_LOG_LEVEL=TRACE", "PATH=/usr/bin"]},
    "HostConfig": {"Privileged": False, "Binds": ["/var/run/docker.sock:/var/run/docker.sock:ro"],
                   "PortBindings": {"8080/tcp": [{"HostIp": "", "HostPort": "8080"}]}, "SecurityOpt": None},
    "Mounts": [{"Source": "/var/run/docker.sock", "Destination": "/var/run/docker.sock", "RW": False}]}]

_DEMO_TRAEFIK_TOML = """# OTraefikX demo — legacy TOML static config
[api]
  insecure = true
[entryPoints]
  [entryPoints.web]
    address = ":80"
[providers.docker]
  watch = true
[entrypoint]
  typo = true
"""

_DEMO_CADDYFILE = """# OTraefikX demo — deliberately insecure Caddyfile
{
	debug
	admin 0.0.0.0:2019
	acme_ca https://acme-staging-v02.api.letsencrypt.org/directory
	servers {
		trusted_proxies static 0.0.0.0/0
	}
	on_demand_tls {
		interval 2m
	}
	emial ops@example.com
}

(cors) {
	header Access-Control-Allow-Origin *
	header Access-Control-Allow-Credentials true
}

shop.example.com {
	tls internal {
		protocols tls1.0
		ciphers TLS_RSA_WITH_AES_128_CBC_SHA TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
		client_auth {
			mode request
		}
	}
	import cors
	basicauth /admin/* {
		admin caddyPlainPw-123
		ops $apr1$H6uskkkW$IgXLP6ewTrSuBkTrqE8wj/
	}
	reverse_proxy https://10.0.0.20:8443 {
		transport http {
			tls_insecure_skip_verify
		}
	}
	templates
	metrics /metrics
}

files.example.com {
	root * /etc
	file_server browse
}

http://legacy.example.com {
	basic_auth {
		bob $2a$14$Zk3QbL0mVx7Rt2Yc9WnPeO8sJ4dHfG6uA1iK5oM3qN7rT0vB2xE6y
	}
	reverse_proxy http://93.184.216.34:8080
}

*.tenants.example.com {
	tls {
		on_demand
	}
	reverse_proxy 127.0.0.1:9000
}
"""

_DEMO_CADDYFILE_OFF = """{
	auto_https off
	admin localhost:2019
}

example.org {
	file_server
}
"""

_DEMO_CADDY_JSON = {
    "admin": {"listen": "0.0.0.0:2019"}, "logging": {"logs": {"default": {"level": "DEBUG"}}},
    "apps": {
        "http": {"servers": {"srv0": {
            "listen": [":443"], "automatic_https": {"disable_redirects": True}, "routes": [{"handle": [
                {"handler": "authentication", "providers": {"http_basic": {"accounts": [
                    {"username": "admin", "password": "pl41nT3xtPassw0rd"}]}}},
                {"handler": "reverse_proxy", "upstreams": [{"dial": "10.0.0.9:443"}],
                 "transport": {"protocol": "http", "tls": {"insecure_skip_verify": True}}},
                {"handler": "file_server", "root": "/", "browse": {}}]}], "tls_connection_policies": [{"protocol_min": "tls1.1"}]}}},
        "tls": {"automation": {"policies": [
            {"subjects": ["api.example.com"], "issuers": [{"module": "internal"}]},
            {"subjects": ["www.example.com"], "issuers": [{"module": "acme", "ca": "https://acme-staging-v02.api.letsencrypt.org/directory"}]}]}}}}

_DEMO_EXPECT: Dict[str, List[Tuple[str, str]]] = {
    'traefik-weak': [
        ('OTX-001', 'api.insecure'), ('OTX-002', 'dashboard router without auth'), ('OTX-003', 'api.debug'), ('OTX-004', 'traefik entryPoint on 0.0.0.0'),
        ('OTX-010', 'web entryPoint without redirect'), ('OTX-013', 'router without Host()'), ('OTX-020', 'TLS 1.0'), ('OTX-021', '3DES / CBC ciphers'),
        ('OTX-022', 'sniStrict false'), ('OTX-024', 'RequestClientCert'), ('OTX-025', 'inline key'), ('OTX-030', 'insecureSkipVerify'),
        ('OTX-031', 'http:// external backend'), ('OTX-032', 'forwardAuth insecureSkipVerify'), ('OTX-033', 'forwardAuth over http'), ('OTX-040', 'plaintext basicAuth'),
        ('OTX-041', 'apr1 hash'), ('OTX-042', '{SHA} hash'), ('OTX-043', 'bcrypt cost 5'), ('OTX-044', 'basicAuth on plain HTTP'), ('OTX-045', 'digestAuth'),
        ('OTX-046', 'trustForwardHeader'), ('OTX-047', 'ipAllowList 0.0.0.0/0'), ('OTX-052', 'HSTS 3600s'), ('OTX-053', 'no frameDeny'), ('OTX-054', 'no nosniff'),
        ('OTX-056', 'CORS * + credentials'), ('OTX-058', 'redirectScheme http'), ('OTX-060', 'forwardedHeaders.insecure'), ('OTX-061', 'trustedIPs 0.0.0.0/0'),
        ('OTX-062', 'proxyProtocol.insecure'), ('OTX-070', 'exposedByDefault'), ('OTX-071', 'docker tcp no TLS'), ('OTX-073', 'rest insecure'), ('OTX-074', 'docker.sock rw'),
        ('OTX-075', 'docker.sock ro'), ('OTX-076', 'privileged traefik'), ('OTX-077', '8080 published'), ('OTX-078', 'implicit exposure'), ('OTX-079', 'no no-new-privileges'),
        ('OTX-080', 'ACME staging'), ('OTX-081', 'example.com email'), ('OTX-082', 'acme.json 0644'), ('OTX-110', 'no accessLog'), ('OTX-111', 'log DEBUG'),
        ('OTX-112', 'metrics on websecure'), ('OTX-114', 'anonymous usage'), ('OTX-115', 'checkNewVersion default'), ('OTX-116', 'plugins'),
        ('OTX-130', 'CF_API_TOKEN inline'), ('OTX-131', 'world-readable secrets'), ('OTX-132', 'world-writable dynamic config'),
    ],
    'traefik-toml': [
        ('OTX-001', 'TOML api.insecure'), ('OTX-010', 'TOML web entryPoint'), ('OTX-070', 'TOML docker provider default exposure'), ('OTX-141', "unknown key 'entrypoint'"),
    ],
    'caddy-weak': [
        ('OTX-100', 'admin 0.0.0.0:2019'), ('OTX-102', 'debug'), ('OTX-080', 'acme_ca staging'), ('OTX-061', 'trusted_proxies 0.0.0.0/0'),
        ('OTX-086', 'on_demand without ask'), ('OTX-142', "typo 'emial'"), ('OTX-085', 'tls internal on public site'), ('OTX-020', 'tls1.0'), ('OTX-021', 'RSA CBC cipher'),
        ('OTX-024', 'client_auth mode request'), ('OTX-056', 'CORS * + creds'), ('OTX-040', 'plaintext basicauth'), ('OTX-041', 'apr1 basicauth'),
        ('OTX-103', 'tls_insecure_skip_verify'), ('OTX-093', 'templates'), ('OTX-105', 'metrics'), ('OTX-091', 'root /etc'), ('OTX-090', 'browse'), ('OTX-092', 'no hide'),
        ('OTX-094', 'http:// site'), ('OTX-044', 'basic auth over http'), ('OTX-031', 'http upstream to public IP'), ('OTX-050', 'no headers'), ('OTX-110', 'no log'),
        ('OTX-120', 'no rate_limit'), ('OTX-081', 'email missing'),
    ],
    'caddy-off': [
        ('OTX-083', 'auto_https off'), ('OTX-101', 'admin on localhost'),
    ],
    'caddy-json': [
        ('OTX-100', 'admin.listen 0.0.0.0'), ('OTX-102', 'DEBUG logs'), ('OTX-084', 'disable_redirects'), ('OTX-040', 'plaintext http_basic'),
        ('OTX-103', 'insecure_skip_verify'), ('OTX-090', 'browse'), ('OTX-091', 'root /'), ('OTX-020', 'protocol_min tls1.1'), ('OTX-085', 'internal issuer'),
        ('OTX-080', 'staging CA'), ('OTX-081', 'issuer email'), ('OTX-110', 'no logs'),
    ],
}

_DEMO_EXPECT_PASS = {"traefik": ["OTX-150", "OTX-151", "OTX-152", "OTX-153", "OTX-154", "OTX-155"], "caddy": ["OTX-150", "OTX-152", "OTX-155"]}

def _demo_write(p: Path, text: str, mode: int) -> Path:
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def _demo_check(rep: Optional[Dict[str, Any]], expect: List[Tuple[str, str]], missed: List[str]) -> None:
    got = {f["rule"] for f in (rep or {}).get("findings", [])}
    for rid, why in expect:
        (ok if rid in got else err)(rid + ("  detected — " if rid in got else "  MISSED   — ") + why)
        if rid not in got:
            missed.append(rid)

def _demo_build(tmp: Path) -> Dict[str, Any]:
    w, h = tmp / "weak", tmp / "hard"
    wt, ht, T = w / "traefik", h / "traefik", HARDENED_TEMPLATES
    weak = {
        "traefik-weak": [
            _demo_write(wt / "traefik.yml", _DEMO_TRAEFIK_STATIC, 0o644),
            _demo_write(wt / "dynamic" / "routers.yml", _DEMO_TRAEFIK_DYNAMIC, 0o666),
            _demo_write(wt / "docker-compose.yml", _DEMO_COMPOSE, 0o644),
            _demo_write(wt / "inspect.json", json.dumps(_DEMO_INSPECT, indent=2), 0o640),
        ],
        "traefik-toml": [_demo_write(w / "legacy" / "traefik.toml", _DEMO_TRAEFIK_TOML, 0o640)],
        "caddy-weak": _demo_write(w / "caddy" / "Caddyfile", _DEMO_CADDYFILE, 0o640),
        "caddy-off": _demo_write(w / "caddy-off" / "Caddyfile", _DEMO_CADDYFILE_OFF, 0o640),
        "caddy-json": _demo_write(w / "caddy-json" / "caddy.json", json.dumps(_DEMO_CADDY_JSON, indent=2), 0o640),
    }
    _demo_write(wt / "acme.json", '{"le": {"Account": {"PrivateKey": "DEMO"}}}\n', 0o644)
    hard = {"traefik": [_demo_write(ht / "traefik.yml", T["traefik"][1], 0o640),
                        _demo_write(ht / "dynamic" / "dynamic.yml", T["traefik-dynamic"][1], 0o640),
                        _demo_write(ht / "docker-compose.yml", T["compose"][1], 0o640)],
            "caddy": _demo_write(h / "caddy" / "Caddyfile", T["caddy"][1], 0o640)}
    return {"weak": weak, "hard": hard}

def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="otraefikx-demo-"))
    rc = 0
    saved_cfg = dict(CONFIG)
    CONFIG.update({"check_perms": True, "require_ratelimit": True, "require_accesslog": True,
                   "min_bcrypt_cost": 10, "min_hsts_seconds": 31536000, "show_secrets": False})
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        wp, hp = built["weak"], built["hard"]
        ctx = Ctx()
        reps: Dict[str, Dict[str, Any]] = {}
        allw: List[Dict[str, Any]] = []
        for key, paths in wp.items():
            res = audit_targets({"traefik": paths} if key.startswith("traefik") else {"caddy": [paths]}, ctx)
            reps[key] = res["reports"][0]
            allw.extend(res["reports"])
        res_w = {"tool": "OTraefikX", "version": __version__, "generated": stamp(utc=True) + "Z",
                 "reports": allw, "overall": compute_score([f for r in allw for f in r["findings"]])}
        res_h = audit_targets({"traefik": hp["traefik"], "caddy": [hp["caddy"]]}, ctx)
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + key)
            _demo_check(reps.get(key), exp, missed)
            r = reps.get(key)
            if r and key in ("traefik-weak", "caddy-weak", "caddy-json") and r["score"]["grade"] not in ("E", "F"):
                err(key + " graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (Traefik stack + Caddyfile)")
        for r in res_h["reports"]:
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["kind"])
            else:
                ok("hardened " + r["kind"].ljust(8) + " no medium/high/critical findings (grade " +
                   r["score"]["grade"] + ", score " + str(r["score"]["score"]) + ")")
            got = {f["rule"] for f in r["findings"]}
            for rid in _DEMO_EXPECT_PASS.get(r["kind"], []):
                (ok if rid in got else err)(rid + ("  recognised — " if rid in got else "  not recognised — ") + RULES[rid]["title"])
                if rid not in got:
                    missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if any(s in txt for s in _DEMO_SECRETS):
                        raise ValueError("secret leaked into export")
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok("export " + fmt.upper().ljust(5) + " valid, no secret leakage")
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            total = sum(len(v) for v in _DEMO_EXPECT.values())
            ok("Self-test passed — " + str(total) + " expected detections present, hardened sets clean.")
    finally:
        CONFIG.clear(); CONFIG.update(saved_cfg)
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc

def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OTX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + {"all": "Traefik / Caddy"}.get(r["product"], PRODUCTS.get(r["product"], r["product"])),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)
