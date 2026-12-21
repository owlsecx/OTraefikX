

from __future__ import annotations
from .deps import Set, Tuple, re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

TRAEFIK_STATIC_KEYS: Set[str] = {
    "global", "serverstransport", "tcpserverstransport", "entrypoints", "providers", "api", "metrics", "ping",
    "log", "accesslog", "tracing", "hostresolver", "certificatesresolvers", "experimental", "pilot", "core",
    "spiffe", "ocsp", "otlp",
}
TRAEFIK_DYNAMIC_KEYS: Set[str] = {"http", "tcp", "udp", "tls"}

CADDY_GLOBAL_OPTIONS: Set[str] = set("""
debug http_port https_port default_bind order storage storage_clean_interval renew_interval ocsp_interval
admin persist_config log grace_period shutdown_delay metrics tracing auto_https email default_sni fallback_sni
local_certs skip_install_trust acme_ca acme_ca_root acme_eab acme_dns cert_issuer cert_lifetime ocsp_stapling
preferred_chains key_type on_demand_tls servers pki events filesystem renewal_window_ratio dns ech
""".split())

_AUTH_MW_TYPES: Set[str] = {"basicauth", "digestauth", "forwardauth"}
_ALLOW_MW_TYPES: Set[str] = {"ipallowlist", "ipwhitelist"}

_WEAK_CIPHER_RE = re.compile(
    r"(NULL|EXPORT|_anon_|ANON|RC4|_DES_|DES40|3DES|DES_EDE|_MD5|IDEA|SEED|"
    r"^TLS_RSA_WITH_|^SSL_RSA_|_CBC_SHA$|PSK)", re.I)

_LEGACY_TLS_RE = re.compile(r"^(versiontls1[01]|versionssl30|tls1\.?[01]|tls1|tls10|tls11|ssl.*|1\.[01])$", re.I)

_SECRET_ENV_RE = re.compile(
    r"(PASSWORD|PASSWD|_PASS$|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_KEY|_KEY$|CREDENTIAL)", re.I)

_SENSITIVE_ROOTS: Tuple[str, ...] = ("/", "/etc", "/root", "/home", "/var", "/var/lib", "/proc", "/sys",
                                     "/boot", "/usr", "/opt", "/var/run", "/run")

_PLACEHOLDER_EMAIL_RE = re.compile(r"(example\.(com|org|net)|test@|foo@|changeme|your-?email|user@domain)", re.I)
