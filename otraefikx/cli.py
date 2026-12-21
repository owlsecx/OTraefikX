

from __future__ import annotations
from .deps import Dict, List, Optional, Path, argparse, csv, io, json, sys
from .audit import audit_targets, filter_min, worst_severity
from .config import CONFIG
from .constants import __edition__, __website__
from .demo import explain_rule, run_demo
from .export import EXPORTERS, _md_esc
from .finding_model import SEVERITIES, sev_at_least
from .paths import Ctx
from .render import render_result
from .rules import RULES
from .templates import HARDENED_TEMPLATES, template_text
from .ui import _NO_COLOR

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OTraefikX --traefik /etc/traefik                       merge static + dynamic + compose in a dir
  OTraefikX --traefik traefik.yml --traefik dynamic/ --docker docker-compose.yml
  OTraefikX --docker inspect.json                        audit `docker inspect` output (labels, mounts)
  OTraefikX --caddy /etc/caddy/Caddyfile                 audit a Caddyfile (or caddy.json)
  OTraefikX --traefik /srv/edge --sarif -o otraefikx.sarif --min-severity medium --fail-on high
  OTraefikX --list-rules --format md
  OTraefikX --explain OTX-001
  OTraefikX --template caddy > Caddyfile.hardened
  OTraefikX --demo                                       self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0

def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    cols = ["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"]
    if fmt == "csv":
        buf = io.StringIO()
        csv.writer(buf).writerows([cols] + [[r[c] for c in cols] for r in rules])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(9) +
                 r["category"].ljust(10) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)

def cli_main(argv: Optional[List[str]] = None) -> int:
    global _NO_COLOR
    parser = argparse.ArgumentParser(
        prog="OTraefikX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OTraefikX — offline, read-only Traefik & Caddy reverse-proxy configuration auditor")
    parser.add_argument("--traefik", metavar="FILE/DIR", action="append",
                        help="Traefik static / dynamic config (YAML / TOML / JSON) or directory (repeatable;"
                             " all Traefik inputs are merged into one stack)")
    parser.add_argument("--docker", metavar="FILE", action="append",
                        help="docker-compose YAML or `docker inspect` JSON for the same Traefik stack (repeatable)")
    parser.add_argument("--caddy", metavar="FILE/DIR", action="append",
                        help="Caddyfile or Caddy JSON config, or a directory of them (repeatable)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    for x in ("json", "sarif", "md", "csv"):
        parser.add_argument("--" + x, action="store_true", help="shortcut for --format " + x)
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    parser.add_argument("--no-ratelimit", action="store_true", help="do not require rate limiting (OTX-120)")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OTX-001)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all"] + list(HARDENED_TEMPLATES),
                        help="print a hardened configuration template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OTraefikX {__edition__} ({__website__})")
    args = parser.parse_args(argv)
    _NO_COLOR = _NO_COLOR or args.no_color
    for flag, key, val in ((args.no_perms, "check_perms", False), (args.no_ratelimit, "require_ratelimit", False),
                           (args.show_secrets, "show_secrets", True)):
        if flag:
            CONFIG[key] = val
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))
    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)
    ctx = Ctx()
    targets: Dict[str, List[Path]] = {"traefik": [], "caddy": []}
    for key, vals in (("traefik", args.traefik), ("traefik", args.docker), ("caddy", args.caddy)):
        for c in vals or []:
            p = Path(c).expanduser()
            if not p.exists():
                print(f"[ERROR] not found: {c}", file=sys.stderr)
                return 1
            targets[key].append(p)
    if not any(targets.values()):
        parser.print_help()
        return 0
    result = audit_targets(targets, ctx)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)
    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc
