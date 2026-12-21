

from __future__ import annotations
from .deps import Any, Dict, List, Path, Set, Tuple, os, time
from .caddy_model import CaddyDoc, caddy_summary, check_caddy_json, check_caddyfile_global, check_caddyfile_sites
from .constants import __version__
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .inputs import expand_input
from .paths import Ctx
from .rules import finding
from .traefik_checks import TRAEFIK_CHECKS, check_perms_files, traefik_summary
from .traefik_model import TStack
from .ui import C, stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OTX-145", title="Internal check error", file=display, severity="info",
                          evidence=type(e).__name__ + ": " + str(e)))

def _report(target: str, path: str, kind: str, role: str, summary: Dict[str, Any],
            ff: List[Dict[str, Any]], t0: float) -> Dict[str, Any]:
    ff = sort_findings(dedupe(ff))
    return {
        "target": target, "path": path, "kind": kind, "role": role, "summary": summary, "findings": ff,
        "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
        "timestamp": stamp(utc=True) + "Z",
    }

def audit_stack(st: TStack) -> Dict[str, Any]:
    t0 = time.time()
    if not st.texts and not st.read_errors:
        st.load()
    ff: List[Dict[str, Any]] = []
    for disp, e in st.read_errors:
        ff.append(finding("OTX-146", file=disp, evidence=e))
    summary: Dict[str, Any] = {}
    if st.texts:
        for fn in TRAEFIK_CHECKS:
            _safe_run(ff, lambda fn=fn: fn(st), st.display)
        _safe_run(ff, lambda: check_perms_files(st.paths, st.texts), st.display)
        try:
            summary = traefik_summary(st)
        except Exception as e:
            ff.append(finding("OTX-145", file=st.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OTX-144", file=st.display,
                          evidence="Traefik stack, " + str(len(st.paths)) + " file(s): " +
                          ", ".join(sorted(set(st.kinds.values()))) + ("" if st.have_static else
                                                                       " — no static config supplied")))
    path = str(st.paths[0]) if len(st.paths) == 1 else str(st.paths[0].parent)
    return _report(st.display, path, "traefik", summary.get("role", "Traefik stack"), summary, ff, t0)

def audit_caddy(doc: CaddyDoc) -> Dict[str, Any]:
    t0 = time.time()
    if not doc.text and not doc.read_error:
        doc.load()
    ff: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {}
    if doc.read_error:
        ff.append(finding("OTX-146", file=doc.display, evidence=doc.read_error))
    elif doc.errors:
        for msg, ln in doc.errors:
            ff.append(finding("OTX-140", file=doc.display, line=ln, evidence=msg[:120]))
    else:
        if doc.kind == "json":
            _safe_run(ff, lambda: check_caddy_json(doc), doc.display)
        else:
            _safe_run(ff, lambda: check_caddyfile_global(doc), doc.display)
            _safe_run(ff, lambda: check_caddyfile_sites(doc), doc.display)
        _safe_run(ff, lambda: check_perms_files([doc.path], {doc.display: doc.text}), doc.display)
        try:
            summary = caddy_summary(doc)
        except Exception as e:
            ff.append(finding("OTX-145", file=doc.display, evidence=type(e).__name__ + ": " + str(e)))
        ff.append(finding("OTX-144", file=doc.display, evidence=summary.get("role", "Caddy") + ", " +
                          str(summary.get("sites", summary.get("servers", "?"))) + " site(s)/server(s)"))
    return _report(doc.display, str(doc.path), "caddy", summary.get("role", "Caddy"), summary, ff, t0)

def audit_targets(targets: Dict[str, List[Path]], ctx: Ctx) -> Dict[str, Any]:
    """targets: product → files / dirs. All Traefik inputs are merged into one stack; Caddy files stand alone."""
    reports: List[Dict[str, Any]] = []
    tr: List[Path] = []
    for p in targets.get("traefik", []):
        tr.extend(expand_input(p, "traefik"))
    if tr:
        disp = str(tr[0]) if len(tr) == 1 else os.path.commonpath([str(x) for x in tr]) + "/"
        reports.append(audit_stack(TStack(tr, ctx, disp).load()))
    for p in targets.get("caddy", []):
        for f in expand_input(p, "caddy"):
            reports.append(audit_caddy(CaddyDoc(f, ctx).load()))
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OTraefikX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    return dict(result, reports=[dict(r, findings=[f for f in r["findings"] if sev_at_least(f["severity"], min_sev)])
                                 for r in result["reports"]])

def worst_severity(result: Dict[str, Any]) -> str:
    return max((f["severity"] for r in result["reports"] for f in r["findings"]),
               key=lambda s: _SEV_RANK.get(s, 0), default="pass")
