"""Analyzer v2 — ONLY the checks migrated to the new catalog.

Each function evaluates one migrated check and returns a result built with
`engine.result(...)`. Register it in CHECKS. All plumbing (catalog loading,
result shape, policy parsing, the runner) lives in catalog_engine.

To migrate a check: add its metadata to catalog_v2.json, add a function here,
register it in CHECKS, and remove it from analyzer.ALL_CHECKS.
"""
from app.services import catalog_engine as engine


def _check_csrf(pol, meta):
    cid = "csrf_unconfigured"
    if not engine.enforced(pol, "VIOL_CSRF"):
        return engine.result(meta, cid, "na", "Not evaluated — the CSRF (VIOL_CSRF) violation is not enforced.")
    if pol["csrf"].get("enabled") is not True:
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass", "CSRF protection is enabled.")


# Migrated checks: catalog id -> function(pol, meta) -> result
CHECKS = {
    "csrf_unconfigured": _check_csrf,
}
