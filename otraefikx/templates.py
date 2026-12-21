

from __future__ import annotations
from .deps import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

_DEMO_BCRYPT = "$2y$12$Q9mZ1cVt8sKpLr4WnXb2EeT7yUo3HfJ6gDk0aSl5PqRz8MvNc1BxO"

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "traefik": ("traefik-hardened.yml", """# ── OTraefikX hardened baseline — Traefik v3 static configuration ──
global:
  checkNewVersion: false
  sendAnonymousUsage: false

log:
  level: INFO
accessLog:
  filePath: /var/log/traefik/access.log
  format: json

api:
  dashboard: true            # published only via the authenticated 'dashboard' router
  insecure: false

entryPoints:
  web:
    address: ":80"
    http:
      redirections:
        entryPoint:
          to: websecure
          scheme: https
  websecure:
    address: ":443"
    http:
      tls:
        certResolver: le
        options: default
    forwardedHeaders:
      trustedIPs: ["10.0.0.0/8"]       # your load balancer / CDN ranges only
    transport:
      respondingTimeouts:
        readTimeout: 60s
        idleTimeout: 180s
  metrics:
    address: "127.0.0.1:8082"

metrics:
  prometheus:
    entryPoint: metrics

providers:
  docker:
    endpoint: "tcp://socket-proxy:2375"  # filtered, read-only docker-socket-proxy
    exposedByDefault: false
    network: proxy
  file:
    directory: /etc/traefik/dynamic
    watch: true

certificatesResolvers:
  le:
    acme:
      email: security@owlsec.org
      storage: /letsencrypt/acme.json  # chmod 600
      tlsChallenge: {}
"""),
    "traefik-dynamic": ("traefik-dynamic-hardened.yml", """# ── OTraefikX hardened baseline — Traefik v3 dynamic (file provider) ──
http:
  routers:
    dashboard:
      rule: "Host(`traefik.example.com`)"
      entryPoints: [websecure]
      service: api@internal
      middlewares: [secure-headers, dash-auth, dash-allow, rl]
      tls:
        certResolver: le

  middlewares:
    secure-headers:
      headers:
        stsSeconds: 63072000
        stsIncludeSubdomains: true
        stsPreload: true
        frameDeny: true
        contentTypeNosniff: true
        referrerPolicy: strict-origin-when-cross-origin
        contentSecurityPolicy: "default-src 'self'; frame-ancestors 'none'"
        permissionsPolicy: "geolocation=(), camera=(), microphone=()"
        customResponseHeaders:
          Server: ""
          X-Powered-By: ""
    dash-auth:
      basicAuth:
        users:
          - "admin:@BCRYPT@"    # htpasswd -nbB admin '<password>'
    dash-allow:
      ipAllowList:
        sourceRange: ["10.0.0.0/8"]
    rl:
      rateLimit:
        average: 50
        burst: 100

tls:
  options:
    default:
      minVersion: VersionTLS12
      sniStrict: true
      cipherSuites:
        - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
        - TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305
        - TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305
""".replace("@BCRYPT@", _DEMO_BCRYPT)),
    "compose": ("docker-compose-hardened.yml", """# ── OTraefikX hardened baseline — Traefik behind a docker-socket-proxy ──
services:
  socket-proxy:
    image: tecnativa/docker-socket-proxy:0.2
    environment:
      CONTAINERS: 1
      NETWORKS: 1
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock:ro
    read_only: true
    security_opt: [no-new-privileges:true]

  traefik:
    image: traefik:v3.1
    read_only: true
    security_opt:
      - no-new-privileges:true
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./traefik.yml:/etc/traefik/traefik.yml:ro
      - ./dynamic:/etc/traefik/dynamic:ro
      - letsencrypt:/letsencrypt

  whoami:
    image: traefik/whoami:v1.10
    labels:
      - traefik.enable=true
      - traefik.http.routers.whoami.rule=Host(`whoami.example.com`)
      - traefik.http.routers.whoami.entrypoints=websecure
      - traefik.http.routers.whoami.tls.certresolver=le
      - traefik.http.routers.whoami.middlewares=secure-headers@file,rl@file

volumes:
  letsencrypt: {}
"""),
    "caddy": ("Caddyfile.hardened", """# ── OTraefikX hardened baseline — Caddy v2 Caddyfile ──
{
	admin off
	email security@owlsec.org
	servers {
		trusted_proxies static 10.0.0.0/8
	}
}

(security_headers) {
	header {
		Strict-Transport-Security "max-age=63072000; includeSubDomains; preload"
		X-Frame-Options DENY
		X-Content-Type-Options nosniff
		Referrer-Policy strict-origin-when-cross-origin
		Content-Security-Policy "default-src 'self'; frame-ancestors 'none'"
		Permissions-Policy "geolocation=(), camera=(), microphone=()"
		-Server
	}
}

app.example.com {
	import security_headers
	log {
		output file /var/log/caddy/app.access.log
		format json
	}
	rate_limit {
		zone app { key {remote_host} events 100 window 1m }
	}
	basic_auth /admin/* {
		admin @BCRYPT@
	}
	reverse_proxy https://10.0.0.10:8443 {
		transport http {
			tls_trust_pool file /etc/caddy/internal-ca.pem
			tls_server_name app.internal
		}
	}
}

static.example.com {
	import security_headers
	log
	root * /srv/www/static
	file_server {
		hide .git .env *.bak *.swp
	}
}
""".replace("@BCRYPT@", "$2a$14$Zk3QbL0mVx7Rt2Yc9WnPeO8sJ4dHfG6uA1iK5oM3qN7rT0vB2xE6y")),
}

def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return "\n".join(HARDENED_TEMPLATES[k][1] for k in HARDENED_TEMPLATES)
