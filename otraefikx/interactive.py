

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path
from .audit import audit_targets, filter_min
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __edition__, __license__, __website__
from .demo import explain_rule, run_demo
from .finding_model import CATEGORIES, SEVERITIES, _SEV_PENALTY, sev_label
from .paths import Ctx
from .render import render_findings, render_result, top_actions
from .rules import RULES
from .save import _safe_name, offer_export, offer_save
from .templates import HARDENED_TEMPLATES
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, table, warn

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {}

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = False) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p

def _run_and_show(targets: Dict[str, List[Path]], ctx: Ctx, label: str = "") -> None:
    allp = [p for v in targets.values() for p in v]
    if not allp:
        warn("Nothing to audit.")
        return
    res = spinner_run(lambda: audit_targets(targets, ctx), "auditing")
    _show_result(res, label)

def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    _LAST["result"] = res
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)

def module_audit_traefik() -> None:
    print_header("Audit a Traefik deployment")
    hint("traefik.yml / traefik.toml (static), dynamic file-provider configs, docker-compose.yml or")
    hint("`docker inspect` JSON. Give a directory to merge everything in it into one stack, or several")
    hint("files separated by commas.")
    paths = [Path(x.strip().strip("'\"")).expanduser() for x in ask("Path(s) — file, directory or comma list").split(",") if x.strip()]
    bad = [p for p in paths if not p.exists()]
    if not paths or bad:
        err("Not found: " + (str(bad[0]) if bad else "no path entered")); return
    _run_and_show({"traefik": paths}, Ctx(), _safe_name(str(paths[0])))

def module_audit_caddy() -> None:
    print_header("Audit a Caddy configuration")
    hint("Caddyfile (snippets / imports expanded) or native caddy.json (e.g. `caddy adapt` output or autosave.json).")
    p = _ask_path("Path to Caddyfile / caddy.json or directory", allow_dir=True)
    if p:
        _run_and_show({"caddy": [p]}, Ctx(), _safe_name(str(p)))

def module_category_view() -> None:
    res = _LAST.get("result")
    if not res:
        warn("Run an audit first.")
        return
    print_header("Findings by category")
    keys = list(CATEGORIES)
    opts = {str(i): CATEGORIES[k] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Category")
    if not ch:
        return
    cat = keys[int(ch) - 1]
    for r in res["reports"]:
        print_header(r["target"])
        render_findings(r, verbose=True, categories=[cat])

def module_rules() -> None:
    print_header("Rule catalogue")
    rows = [[rid, sev_label(r["severity"]), r["product"], r["title"], r["cwe"], r["mitre"]] for rid, r in sorted(RULES.items())]
    table(["ID", "Severity", "Product", "Title", "CWE", "ATT&CK"], rows, max_col=56)
    print()
    info(str(len(RULES)) + " rules.")

def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OTX-001 or 1)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print(color(txt, C.WHITE))

def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=confirm("Show the full demo reports?", False))
    (ok if rc == 0 else err)("Demo exit code " + str(rc))

def module_hardening_template() -> None:
    print_header("Hardened configuration templates")
    opts = {"1": "Traefik static (traefik.yml)", "2": "Traefik dynamic (file provider)",
            "3": "docker-compose with socket proxy", "4": "Caddyfile"}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = {"1": "traefik", "2": "traefik-dynamic", "3": "compose", "4": "caddy"}[ch]
    fname, text = HARDENED_TEMPLATES[key]
    print(color(text, C.GREEN))
    offer_save(text, fname)

def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 1000000000:
                        raise ValueError("value must be 1–1000000000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")

def module_about() -> None:
    print_header("About OTraefikX")
    print()
    for k, v in (("Version", __edition__), ("Author", __author__), ("Website", __website__), ("License", __license__),
                 ("Config", _CONFIG_FILE), ("Rules", len(RULES))):
        info(k.ljust(8) + ": " + str(v))
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print()
    hint("Offline by design: files are only read — never modified, no network connections.")
    hint("Covers Traefik v2/v3 (static, dynamic, Docker labels / compose / inspect) and Caddy v2 (Caddyfile, JSON).")
    hint("Apache / Nginx → OHttpdX, HAProxy → OBalancer. OTraefikX focuses on Traefik and Caddy only.")
    hint("Secrets (passwords, hashes, tokens, keys) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")
