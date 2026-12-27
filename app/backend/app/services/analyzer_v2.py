"""Analyzer v2 — checks driven by the new catalog (catalog_v2.json).

This runs ONLY the checks that have been migrated to the new catalog. The
legacy analyzer (analyzer.py) still handles everything else; as a check moves
over, it is removed from analyzer.ALL_CHECKS and registered here.

Results use the same control-shaped dict the UI already understands, so v2
output merges straight into the policy page.
"""
from __future__ import annotations

import json
from pathlib import Path

from app.services.analyzer import _normalize, _violation_enforced

# Lives with the code (bind-mounted), NOT under app/data/ — that path is a
# named volume holding the legacy, UI-editable catalog, which would shadow it.
_CATALOG_V2 = Path(__file__).resolve().parent.parent / "catalog_v2.json"

# finding severities map 1:1 to UI status values
_SEV_STATUS = {"error": "error", "warning": "warning", "info": "info"}


def load_catalog_v2() -> dict:
    try:
        return json.loads(_CATALOG_V2.read_text())
    except FileNotFoundError:
        return {}


def catalog_v2_list() -> list[dict]:
    """Flat list of the new catalog's check definitions (for the Catalog page
    and to tell the old catalog which entries have been migrated)."""
    return [{"id": cid, **meta} for cid, meta in load_catalog_v2().items()]


def _result(meta: dict, cid: str, state: str, message: str) -> dict:
    """Build a control-shaped result. `state` is 'fail' | 'pass' | 'na'."""
    sev = meta.get("severity", "info")
    if state == "fail":
        status, score = _SEV_STATUS.get(sev, "info"), meta.get("score", 0)
    elif state == "pass":
        status, score = "pass", 0
    else:
        status, score = "not_applicable", 0
    return {
        "status": status,
        "control": cid,
        "violation": cid,                     # legacy alias / match key
        "label": meta.get("label", cid),
        "category": meta.get("section", "Other"),
        "section": meta.get("section", "Other"),
        "severity": sev if state == "fail" else status,
        "message": message,
        "risk": meta.get("risk", ""),
        "remediation": meta.get("remediation", ""),
        "score": score,
        "weight": meta.get("score", 0),
        "viol": meta.get("violation"),
        "viol_name": meta.get("violation_name"),
        "source": "v2",
    }


# ── migrated checks: id -> fn(pol, meta) -> result dict ─────────────────────

def _check_csrf(pol: dict, meta: dict) -> dict:
    cid = "csrf_unconfigured"
    if not _violation_enforced(pol, "VIOL_CSRF"):
        return _result(meta, cid, "na", "Not evaluated — the CSRF (VIOL_CSRF) violation is not enforced.")
    if pol["csrf"].get("enabled") is not True:
        return _result(meta, cid, "fail", meta.get("txt", ""))
    return _result(meta, cid, "pass", "CSRF protection is enabled.")


CHECKS = {
    "csrf_unconfigured": _check_csrf,
}


def analyze_v2(raw: dict) -> list[dict]:
    """Run the migrated checks against a policy, returning control-shaped
    results. Each result's metadata (severity, score, text, risk, remediation)
    comes from catalog_v2.json — the single source of truth."""
    pol = _normalize(raw)
    cat = load_catalog_v2()
    out: list[dict] = []
    for cid, fn in CHECKS.items():
        meta = cat.get(cid)
        if not meta:
            continue
        try:
            out.append(fn(pol, meta))
        except Exception as e:  # pragma: no cover - defensive
            out.append(_result(meta, cid, "fail", f"check failed: {e}"))
    return out
