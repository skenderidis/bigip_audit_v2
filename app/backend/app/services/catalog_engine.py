"""Engine for the new catalog — all the plumbing that is NOT a check.

Loads catalog_v2.json, builds control-shaped results, and runs a registry of
check functions against a policy. `analyzer_v2` holds only the checks and uses
`result()` / `enforced()` from here.
"""
from __future__ import annotations

import json
from pathlib import Path

# Policy-parsing primitives reused from the legacy analyzer (framework-level,
# not check logic). The only coupling to analyzer.py.
from app.services.analyzer import _normalize, _violation_enforced, _violation_blocking

_CATALOG_V2 = Path(__file__).resolve().parent.parent / "catalog_v2.json"

# finding severities map 1:1 to UI status values
_SEV_STATUS = {"error": "error", "warning": "warning", "info": "info"}


def load_catalog() -> dict:
    try:
        return json.loads(_CATALOG_V2.read_text())
    except FileNotFoundError:
        return {}


def save_catalog(cat: dict) -> None:
    _CATALOG_V2.write_text(json.dumps(cat, indent=2, ensure_ascii=False) + "\n")


def catalog_list() -> list[dict]:
    """Flat list of the new catalog's check definitions."""
    return [{"id": cid, **meta} for cid, meta in load_catalog().items()]


# Legacy catalog ids (violation_list.json) that have been consolidated or renamed
# into a v2 check, mapped to the v2 catalog id that now covers them. Legacy ids
# whose v2 id is unchanged (e.g. url_staging, brute_force, geo_count) are matched
# directly and need no entry here. Used to mark migrated rows on the old-catalog
# (Settings) page even when the id changed.
LEGACY_MIGRATION = {
    # per-entity attack-signature coverage
    "cookie_sig_disabled": "cookie_signatures",
    "cookie_sig_overrides": "cookie_signatures",
    "cookie_star_sig_disabled": "cookie_signatures",
    "header_sig_disabled": "header_signatures",
    "header_sig_overrides": "header_signatures",
    "param_sig_disabled": "param_signatures",
    "param_sig_overrides": "param_signatures",
    "param_star_sig_disabled": "param_signatures",
    "url_sig_disabled": "url_signatures",
    "url_sig_overrides": "url_signatures",
    "url_star_sig_disabled": "url_signatures",
    # per-entity staging
    "cookie_star_staging": "cookie_staging",
    "staged_cookies": "cookie_staging",
    "url_star_staging": "url_staging",
    # policy-wide signatures
    "sig_set_block": "signature_sets",
    "sig_set_alarm": "signature_sets",
    "sig_set_learn": "signature_sets",
    "signatureStaging": "signature_staging",
    "placeSignaturesInStaging": "signature_staging",
    "sig_disabled_low": "signatures_disabled",
    "sig_disabled_medium": "signatures_disabled",
    "sig_disabled_high": "signatures_disabled",
    "sig_disabled_all": "signatures_disabled",
    "sig_staging_low": "signatures_in_staging",
    "sig_staging_medium": "signatures_in_staging",
    "sig_staging_high": "signatures_in_staging",
    "sig_staging_all": "signatures_in_staging",
    # threat campaigns / brute force / host names
    "brute_force_login": "brute_force",
    "host_names_empty": "illegal_host_name",
    # methods / file types / learning
    "methods_count": "methods",
    "delete_method": "methods",
    "param_non_wildcard": "illegal_parameter",
    "file_type_star": "file_type_wildcard",
    "file_type_non_wildcard": "file_type_wildcard",
    "file_type_no_length": "file_type_length_limits",
    "learnExplicitUrls": "url_learning",
    "learnExplicitFiletypes": "file_type_learning",
    # consolidated feature checks
    "data_guard_unconfigured": "data_guard",
    "all_evasions_disabled": "evasions",
    "evasions_disabled": "evasions",
    "all_compliance_disabled": "http_compliance",
    "compliance_disabled": "http_compliance",
    "all_ipi_services_disabled": "ipi_enabled",
    "ipi_services_disabled": "ipi_enabled",
}


def migration_map() -> dict:
    """old-catalog id -> v2 catalog id, for every migrated legacy check.

    Includes both same-id migrations (id present in catalog_v2) and the
    consolidated/renamed ones in LEGACY_MIGRATION."""
    out = {cid: cid for cid in load_catalog()}
    out.update(LEGACY_MIGRATION)
    return out


# Fields a user may edit from the Catalog page.
EDITABLE = {"label", "violation", "violation_name", "section",
            "severity", "score", "txt", "risk", "remediation", "notes"}


def update_entry(cid: str, patch: dict) -> dict:
    """Merge an editable-field patch into one catalog entry and persist it.
    Returns the updated flat entry ({"id": cid, ...})."""
    cat = load_catalog()
    if cid not in cat:
        raise KeyError(cid)
    clean = {k: v for k, v in patch.items() if k in EDITABLE}
    cat[cid] = {**cat[cid], **clean}
    save_catalog(cat)
    return {"id": cid, **cat[cid]}


def normalize(raw: dict) -> dict:
    return _normalize(raw)


def enforced(pol: dict, *names: str) -> bool:
    return _violation_enforced(pol, *names)


def blocking(pol: dict, name: str) -> bool:
    """True only if the named violation is set to BLOCK (not merely alarming)."""
    return _violation_blocking(pol, name)


def result(meta: dict, cid: str, state: str, message: str,
           severity: str = None, score=None, evidence=None) -> dict:
    """Build a control-shaped result. `state` is 'fail' | 'pass' | 'na'.

    severity/score override the catalog defaults for a failing result — used by
    graduated checks (e.g. a single control whose severity depends on how bad
    the finding is). When omitted, the catalog entry's values are used.

    `evidence` is an optional list of the specific offending items (URL names,
    parameter names, disabled sub-checks, ...) that triggered the finding, so
    the report and UI can show exactly what to fix."""
    sev = severity or meta.get("severity", "info")
    if state == "fail":
        status = _SEV_STATUS.get(sev, "info")
        score = meta.get("score", 0) if score is None else score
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
        "evidence": list(evidence) if evidence else [],
        "source": "v2",
    }


def run(checks: dict, raw: dict) -> list[dict]:
    """Run a registry of check functions against a policy and collect results.
    Each result's metadata comes from catalog_v2.json (the single source)."""
    pol = normalize(raw)
    cat = load_catalog()
    out: list[dict] = []
    for cid, fn in checks.items():
        meta = cat.get(cid)
        if not meta:
            continue
        try:
            out.append(fn(pol, meta))
        except Exception as e:  # pragma: no cover - defensive
            out.append(result(meta, cid, "fail", f"check failed: {e}"))
    return out
