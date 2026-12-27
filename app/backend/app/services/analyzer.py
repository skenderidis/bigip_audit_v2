"""Policy analyzer — full check set ported from legacy f5_functions.py.

Handles both policy shapes:
  * WAF Manager / AS3 declarative:  {"policy": {"cookies": [...], "cookie-settings": {...}, ...}}
  * iControl REST BIG-IP export:    flat dict with the same fields but camelCase
    accessor variants
The `_normalize` function collapses both into a single dict the checks consume.

Every finding has:
    {"category", "severity", "message", "violation", "score"}
where "violation" is the catalog key when applicable (info/warning/error and
score are pulled from the violation catalog so users can tune them in Settings).
"""
from __future__ import annotations
import json
from pathlib import Path
from app.services import violations as vio


# ---------------------------------------------------------------------------
# Normalization: unwrap the top-level `policy` key and expose common accessors.
# ---------------------------------------------------------------------------

def _get(d: dict, *keys, default=None):
    """Return the first present key from d (supports hyphen/camel variants)."""
    for k in keys:
        if isinstance(d, dict) and k in d:
            return d[k]
    return default


def _normalize(raw: dict) -> dict:
    p = raw.get("policy", raw) if isinstance(raw, dict) else {}

    return {
        "raw": p,
        "name": p.get("name", ""),
        "enforcementMode": (p.get("enforcementMode") or "").lower(),
        "caseInsensitive": bool(p.get("caseInsensitive", False)),
        "virtualServers": p.get("virtualServers") or [],
        "urls": _get(p, "urls", default=[]) or [],
        "parameters": _get(p, "parameters", default=[]) or [],
        "filetypes": _get(p, "filetypes", "file-types", default=[]) or [],
        "headers": _get(p, "headers", default=[]) or [],
        "cookies": _get(p, "cookies", default=[]) or [],
        "methods": _get(p, "methods", default=[]) or [],
        "responseStatusCodes": _get(p, "response-status-codes", "responseStatusCodes", default=[]) or [],
        "signatureSets": _get(p, "signature-sets", "signatureSets", default=[]) or [],
        "signatures": _get(p, "signatures", default=[]) or [],
        "signatureSettings": _get(p, "signature-settings", "signatureSettings", default={}) or {},
        "cookieSettings": _get(p, "cookie-settings", "cookieSettings", default={}) or {},
        "headerSettings": _get(p, "header-settings", "headerSettings", default={}) or {},
        "policyBuilder": _get(p, "policy-builder", "policyBuilder", default={}) or {},
        # The per-entity learning settings live in their own sub-objects, NOT
        # under `policy-builder` (F5 v17.1 schema).
        "policyBuilderFiletype": _get(p, "policy-builder-filetype", "policyBuilderFiletype", default={}) or {},
        "policyBuilderUrl": _get(p, "policy-builder-url", "policyBuilderUrl", default={}) or {},
        "policyBuilderParameter": _get(p, "policy-builder-parameter", "policyBuilderParameter", default={}) or {},
        "policyBuilderCookie": _get(p, "policy-builder-cookie", "policyBuilderCookie", default={}) or {},
        "policyBuilderRedirection": _get(p, "policy-builder-redirection-protection", "policyBuilderRedirectionProtection", default={}) or {},
        "blockingSettings": (_get(p, "blocking-settings", "blockingSettings", default={}) or {}).get("violations", []),
        "evasions": (_get(p, "blocking-settings", "blockingSettings", default={}) or {}).get("evasions", []),
        "httpProtocols": (_get(p, "blocking-settings", "blockingSettings", default={}) or {}).get("http-protocols", []),
        "ipi": _get(p, "ip-intelligence", "ipIntelligence", default={}) or {},
        "trustedIps": _get(p, "whitelist-ips", "trustedIps", "trusted-ips", default=[]) or [],
        "sensitiveParameters": _get(p, "sensitive-parameters", "sensitiveParameters", default=[]) or [],
        "redirectionDomains": _get(p, "redirection-protection-domains", "domains", default=[]) or [],
        "brute": _get(p, "brute-force-attack-preventions", "bruteForce", default=[]) or [],
        "loginPages": _get(p, "login-pages", "loginPages", default=[]) or [],
        "antivirus": _get(p, "antivirus", default={}) or {},
        "dataGuard": _get(p, "data-guard", "dataGuard", default={}) or {},
        "general": _get(p, "general", default={}) or {},
        "hostNames": _get(p, "host-names", "hostNames", default=[]) or [],
        "serverTechnologies": _get(p, "server-technologies", "serverTechnologies", default=[]) or [],
        "threatCampaignSettings": _get(p, "threat-campaign-settings", "threatCampaignSettings", default={}) or {},
        "threatCampaigns": _get(p, "threat-campaigns", "threatCampaigns", default=[]) or [],
        "csrf": _get(p, "csrf-protection", "csrfProtection", default={}) or {},
        "csrfUrls": _get(p, "csrf-urls", "csrfUrls", default=[]) or [],
        "policyBuilderHeader": _get(p, "policy-builder-header", "policyBuilderHeader", default={}) or {},
    }


# ---------------------------------------------------------------------------
# Catalog helpers
# ---------------------------------------------------------------------------
#
# Every check produces one "control result" per thing it evaluates, carrying a
# status so the UI can show the FULL picture — not only what to fix:
#
#   pass            configured as recommended
#   error/warning/  a problem, at the severity from the violation catalog
#     info            (these three are the actionable "findings")
#   not_applicable  the control couldn't be judged because the governing
#                     violation isn't enforced (shown with the reason)
#
# A result dict:
#   {status, control, label, category, severity, message, risk,
#    remediation, score, na_reason, violation(=control, legacy alias)}
# For a problem, message/risk/remediation/score/severity come from the catalog
# entry (the same text users tune in Settings). For a pass, `message` is a
# positive statement authored at the check site and `risk` is what the control
# guards against. Only error/warning/info carry a non-zero score.

PASS, INFO, WARN, ERROR, NA = "pass", "info", "warning", "error", "not_applicable"
_ACTIONABLE = (ERROR, WARN, INFO)
_SEV_STATUS = {"error": ERROR, "warning": WARN, "info": INFO}

# Human-friendly control names (catalog key -> label). Missing keys fall back to
# a title-cased key via _label().
_LABELS = {
    "enforcementMode": "Enforcement mode", "caseInsensitive": "Case sensitivity",
    "brute_force": "Brute-force protection", "brute_force_login": "Brute-force login pages",
    "icap": "Antivirus / ICAP", "icap_server": "ICAP server",
    "learningMode": "Policy Builder learning mode",
    "learnExplicitFiletypes": "Learn new file types", "learnExplicitUrls": "Learn new URLs",
    "learnExplicitParameters": "Learn new parameters", "learnExplicitCookies": "Learn new cookies",
    "parameterLearningLevel": "Parameter learning level", "parametersIntegerValue": "Integer-only parameters",
    "learnExplicitRedirectionDomains": "Learn redirection domains",
    "trusted_loosen_source": "Trusted-traffic sources", "trusted_loosen_hours": "Trusted-traffic sampling time",
    "untrusted_loosen_hours": "Untrusted-traffic sampling time", "learn_host_names": "Learn new host names",
    "blocking_enforced": "Violation enforcement", "violation_alarm_block": "Violation alarm & block",
    "violation_alarm": "Violation alarm", "violation_block": "Violation blocking", "violation_learn": "Violation learn",
    "evasions_disabled": "Evasion techniques", "all_evasions_disabled": "Evasion techniques",
    "compliance_disabled": "HTTP compliance checks", "all_compliance_disabled": "HTTP compliance checks",
    "sig_set_block": "Signature-set blocking", "sig_set_alarm": "Signature-set alarm", "sig_set_learn": "Signature-set learn",
    "signatureStaging": "Signature staging", "placeSignaturesInStaging": "Updated-signature staging",
    "sig_disabled_low": "Disabled signatures", "sig_disabled_medium": "Disabled signatures",
    "sig_disabled_high": "Disabled signatures", "sig_disabled_all": "Disabled signatures",
    "sig_staging_low": "Signatures in staging", "sig_staging_medium": "Signatures in staging",
    "sig_staging_high": "Signatures in staging", "sig_staging_all": "Signatures in staging",
    "url_star_staging": "Wildcard URL staging", "url_star_sig_disabled": "Wildcard URL signatures",
    "url_staging": "URLs in staging", "url_sig_disabled": "URL signature checks", "url_sig_overrides": "URL signature overrides",
    "param_star_staging": "Wildcard parameter staging", "param_star_sig_disabled": "Wildcard parameter signatures",
    "param_staging": "Parameters in staging", "param_sig_disabled": "Parameter signature checks",
    "param_sig_overrides": "Parameter signature overrides", "param_file_uploads": "File-upload parameters",
    "param_non_wildcard": "Explicit parameters",
    "maximumHttpHeaderLength": "Max HTTP header length", "mandatory_header_missing": "Mandatory headers",
    "header_sig_disabled": "Header signature checks", "header_sig_overrides": "Header signature overrides",
    "maximumCookieHeaderLength": "Max cookie header length", "enforced_cookies": "Enforced cookies",
    "cookie_star_staging": "Wildcard cookie staging", "cookie_star_sig_disabled": "Wildcard cookie signatures",
    "staged_cookies": "Cookies in staging", "cookie_sig_disabled": "Cookie signature checks",
    "cookie_sig_overrides": "Cookie signature overrides", "insertSameSiteAttribute": "Cookie SameSite attribute",
    "securedOverHttpsConnection": "Cookie Secure attribute", "accessibleOnlyThroughTheHttpProtocol": "Cookie HttpOnly attribute",
    "delete_method": "DELETE method", "methods_count": "Allowed methods",
    "sensitive_param": "Sensitive parameters", "trusted_ips": "Trusted IPs",
    "ipi_enabled": "IP Intelligence", "ipi_services_disabled": "IP Intelligence categories",
    "all_ipi_services_disabled": "IP Intelligence categories",
    "file_type_star": "Wildcard file type", "both_file_types": "Allowed & disallowed file types",
    "file_type_staging": "File types in staging", "file_type_non_wildcard": "Explicit file types",
    "file_type_no_length": "File-type length limits",
    "redirectionProtectionEnabled": "Redirection protection", "wildcard_domain": "Wildcard redirection domain",
    "geo_count": "Geolocation enforcement", "host_names_empty": "Host names",
    "server_technologies": "Server technologies", "threat_campaign": "Threat Campaigns",
    "data_guard_unconfigured": "Data Guard", "csrf_unconfigured": "CSRF protection",
}


def _label(name: str) -> str:
    return _LABELS.get(name) or name.replace("_", " ").replace("-", " ").strip().capitalize()


# BIG-IP violation display names (as shown in the ASM/Advanced WAF GUI) for the
# VIOL_* codes the analyzer reasons about. Used to tell the operator exactly
# which violation a control maps to.
_VIOL_NAMES = {
    "VIOL_VIRUS": "Virus detected",
    "VIOL_FILETYPE": "Illegal file type",
    "VIOL_REDIRECT": "Illegal redirection attempt",
    "VIOL_PARAMETER": "Illegal parameter",
    "VIOL_FILE_UPLOAD": "Disallowed file upload content detected",
    "VIOL_FILE_UPLOAD_IN_BODY": "Disallowed file upload content detected in body",
    "VIOL_HEADER_LENGTH": "Illegal header length",
    "VIOL_MANDATORY_HEADER": "Mandatory HTTP header is missing",
    "VIOL_COOKIE_LENGTH": "Illegal cookie length",
    "VIOL_ASM_COOKIE_MODIFIED": "Modified ASM cookie",
    "VIOL_METHOD": "Illegal method",
    "VIOL_MALICIOUS_IP": "Access from malicious IP address",
    "VIOL_HTTP_PROTOCOL": "HTTP protocol compliance failed",
    "VIOL_EVASION": "Evasion technique detected",
    "VIOL_GEOLOCATION": "Access from disallowed Geolocation",
    "VIOL_HOSTNAME": "Illegal host name",
    "VIOL_DATA_GUARD": "Data Guard: Information leakage detected",
    "VIOL_CSRF": "CSRF attack detected",
    "VIOL_ATTACK_SIGNATURE": "Attack signature detected",
    "VIOL_THREAT_CAMPAIGN": "Threat Campaign detected",
    "VIOL_BRUTE_FORCE": "Brute Force: Maximum login attempts are exceeded",
}

# Which BIG-IP violation each control concerns. Controls NOT in this map are
# policy-wide or tuning settings with no single governing violation — they go in
# the "General" section (enforcement mode, learning, Trusted IPs, signatures…).
_CONTROL_VIOL = {
    "icap": "VIOL_VIRUS", "icap_server": "VIOL_VIRUS",
    "evasions_disabled": "VIOL_EVASION", "all_evasions_disabled": "VIOL_EVASION",
    "compliance_disabled": "VIOL_HTTP_PROTOCOL", "all_compliance_disabled": "VIOL_HTTP_PROTOCOL",
    "maximumHttpHeaderLength": "VIOL_HEADER_LENGTH",
    "mandatory_header_missing": "VIOL_MANDATORY_HEADER",
    "maximumCookieHeaderLength": "VIOL_COOKIE_LENGTH",
    "enforced_cookies": "VIOL_ASM_COOKIE_MODIFIED",
    "delete_method": "VIOL_METHOD", "methods_count": "VIOL_METHOD",
    "param_file_uploads": "VIOL_FILE_UPLOAD", "param_non_wildcard": "VIOL_PARAMETER",
    "ipi_enabled": "VIOL_MALICIOUS_IP", "ipi_services_disabled": "VIOL_MALICIOUS_IP",
    "all_ipi_services_disabled": "VIOL_MALICIOUS_IP",
    "file_type_star": "VIOL_FILETYPE", "both_file_types": "VIOL_FILETYPE",
    "file_type_staging": "VIOL_FILETYPE", "file_type_non_wildcard": "VIOL_FILETYPE",
    "file_type_no_length": "VIOL_FILETYPE", "learnExplicitFiletypes": "VIOL_FILETYPE",
    "wildcard_domain": "VIOL_REDIRECT", "redirectionProtectionEnabled": "VIOL_REDIRECT",
    "learnExplicitRedirectionDomains": "VIOL_REDIRECT",
    "geo_count": "VIOL_GEOLOCATION", "host_names_empty": "VIOL_HOSTNAME",
    "data_guard_unconfigured": "VIOL_DATA_GUARD", "csrf_unconfigured": "VIOL_CSRF",
    "brute_force": "VIOL_BRUTE_FORCE", "brute_force_login": "VIOL_BRUTE_FORCE",
    "threat_campaign": "VIOL_THREAT_CAMPAIGN",
    # Attack signatures — policy-level signature settings + per-entity checks.
    "sig_set_block": "VIOL_ATTACK_SIGNATURE", "sig_set_alarm": "VIOL_ATTACK_SIGNATURE",
    "sig_set_learn": "VIOL_ATTACK_SIGNATURE", "signatureStaging": "VIOL_ATTACK_SIGNATURE",
    "placeSignaturesInStaging": "VIOL_ATTACK_SIGNATURE",
    "sig_disabled_low": "VIOL_ATTACK_SIGNATURE", "sig_disabled_medium": "VIOL_ATTACK_SIGNATURE",
    "sig_disabled_high": "VIOL_ATTACK_SIGNATURE", "sig_disabled_all": "VIOL_ATTACK_SIGNATURE",
    "sig_staging_low": "VIOL_ATTACK_SIGNATURE", "sig_staging_medium": "VIOL_ATTACK_SIGNATURE",
    "sig_staging_high": "VIOL_ATTACK_SIGNATURE", "sig_staging_all": "VIOL_ATTACK_SIGNATURE",
    "url_sig_disabled": "VIOL_ATTACK_SIGNATURE", "url_sig_overrides": "VIOL_ATTACK_SIGNATURE",
    "url_star_sig_disabled": "VIOL_ATTACK_SIGNATURE",
    "param_sig_disabled": "VIOL_ATTACK_SIGNATURE", "param_sig_overrides": "VIOL_ATTACK_SIGNATURE",
    "param_star_sig_disabled": "VIOL_ATTACK_SIGNATURE",
    "header_sig_disabled": "VIOL_ATTACK_SIGNATURE", "header_sig_overrides": "VIOL_ATTACK_SIGNATURE",
    "cookie_sig_disabled": "VIOL_ATTACK_SIGNATURE", "cookie_sig_overrides": "VIOL_ATTACK_SIGNATURE",
    "cookie_star_sig_disabled": "VIOL_ATTACK_SIGNATURE",
}


def _mk(status: str, *, control: str, category: str, severity: str, message: str,
        risk: str = "", remediation: str = "", score: float = 0.0,
        weight: float = 0.0, na_reason: str = "") -> dict:
    code = _CONTROL_VIOL.get(control)
    return {
        "status": status,
        "control": control,
        "label": _label(control),
        "category": category or "Other",
        "severity": severity,
        "message": message,
        "risk": risk,
        "remediation": remediation,
        "score": score,
        # The control's catalog risk weight, carried on EVERY result (pass / na
        # included, where `score` is 0) so the UI can rate importance by risk.
        "weight": weight,
        "na_reason": na_reason,
        # BIG-IP violation this control maps to (None → a General/policy-wide
        # setting). viol_enforced is filled in analyze_controls, which has the
        # policy context. viol_name is the GUI display name.
        "viol": code,
        "viol_name": _VIOL_NAMES.get(code) if code else None,
        "viol_enforced": None,
        "violation": control,   # legacy alias (report_docx / older UI read this)
    }


def _emit(catalog: dict, name: str, extra_text: str = "") -> dict | None:
    """A PROBLEM result at the catalog severity (actionable finding)."""
    v = catalog.get(name)
    if not v:
        return None
    msg = v.get("txt", "")
    if extra_text:
        msg = f"{msg} {extra_text}".strip()
    sev = v.get("severity", "info")
    return _mk(_SEV_STATUS.get(sev, INFO), control=name, category=v.get("section", "Other"),
               severity=sev, message=msg, risk=v.get("risk", ""),
               remediation=v.get("remediation", ""), score=v.get("score", 0),
               weight=v.get("score", 0))


def _ok(catalog: dict, name: str, why: str, extra_text: str = "",
        category: str | None = None) -> dict:
    """A PASS result — the control is configured as recommended. `why` is the
    positive statement; `risk` (what the control guards against) is carried from
    the catalog so the UI can show what this protection buys you."""
    v = catalog.get(name) or {}
    msg = f"{why} {extra_text}".strip() if extra_text else why
    return _mk(PASS, control=name, category=category or v.get("section", "Other"),
               severity=PASS, message=msg, risk=v.get("risk", ""), score=0,
               weight=v.get("score", 0))


def _na(catalog: dict, name: str, reason: str, category: str | None = None) -> dict:
    """A NOT-APPLICABLE result — the control wasn't judged (the governing
    violation isn't enforced). The reason is shown so the gap is explained."""
    v = catalog.get(name) or {}
    return _mk(NA, control=name, category=category or v.get("section", "Other"),
               severity=NA, message=f"Not evaluated — {reason}.",
               risk=v.get("risk", ""), remediation=v.get("remediation", ""),
               score=0, weight=v.get("score", 0), na_reason=reason)


def _push(out: list, item: dict | None):
    if item:
        out.append(item)


def _violation_enforced(pol: dict, *names: str) -> bool:
    """True if any named violation is enforced on the policy — block or alarm
    on, or listed with no explicit flags (at policy default). Absent or
    explicitly-off violations count as not enforced. Used to skip checks whose
    findings are meaningless when the governing violation is not enforced."""
    bs = {v.get("name"): v for v in pol["blockingSettings"]
          if isinstance(v, dict) and v.get("name")}
    for n in names:
        v = bs.get(n)
        if v is None:
            continue
        if v.get("block") is True or v.get("alarm") is True:
            return True
        if "block" not in v and "alarm" not in v:
            return True   # listed at policy default -> enforced
    return False


def _violation_blocking(pol: dict, name: str) -> bool:
    """True only if the named violation is set to BLOCK (not merely alarming)."""
    for v in pol["blockingSettings"]:
        if isinstance(v, dict) and v.get("name") == name:
            return v.get("block") is True
    return False


def _cur(val) -> str:
    """Render a policy value for the `(currently: …)` note on a suggestion."""
    if val is None or val == "":
        return "not set"
    if val is True:
        return "yes"
    if val is False:
        return "no"
    return str(val)


# ---------------------------------------------------------------------------
# Per-section checks
# ---------------------------------------------------------------------------

def check_overview(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if pol["enforcementMode"] == "transparent":
        _push(out, _emit(cat, "enforcementMode"))
    elif pol["enforcementMode"] == "blocking":
        _push(out, _ok(cat, "enforcementMode",
                       "Policy is in Blocking mode, so enforced violations are actively blocked."))

    if pol["caseInsensitive"]:
        _push(out, _emit(cat, "caseInsensitive"))
    else:
        _push(out, _ok(cat, "caseInsensitive",
                       "Policy is case-sensitive, so URLs and parameters are matched exactly."))

    brute = pol["brute"]
    if not brute:
        _push(out, _emit(cat, "brute_force"))
    elif not pol["loginPages"]:
        _push(out, _emit(cat, "brute_force_login"))
    else:
        _push(out, _ok(cat, "brute_force",
                       f"Brute-force protection is configured against {len(pol['loginPages'])} login page(s)."))

    # Antivirus/ICAP only matters if the Virus violation is enforced.
    if _violation_enforced(pol, "VIOL_VIRUS"):
        av = pol["antivirus"]
        if not av or not av.get("hostname"):
            _push(out, _emit(cat, "icap"))
            if av and not av.get("hostname"):
                _push(out, _emit(cat, "icap_server"))
        else:
            _push(out, _ok(cat, "icap",
                           "Antivirus/ICAP integration is configured to inspect uploaded files."))
    else:
        _push(out, _na(cat, "icap", "the Virus Detected (VIOL_VIRUS) violation is not enforced"))
    return out


def check_policy_builder(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    # Per-entity learning settings live in their own sub-objects (see _normalize),
    # not under `policy-builder`. The global learning mode does live there.
    pb = pol["policyBuilder"]
    ft = pol["policyBuilderFiletype"]
    url = pol["policyBuilderUrl"]
    par = pol["policyBuilderParameter"]
    ck = pol["policyBuilderCookie"]
    redir = pol["policyBuilderRedirection"]

    lm = (pb.get("learningMode") or "")
    if lm.lower() != "manual":
        _push(out, _emit(cat, "learningMode", f"(currently: {_cur(lm)})"))
    else:
        _push(out, _ok(cat, "learningMode",
                       "Policy Builder learning mode is Manual, so suggestions are not applied automatically."))

    # Learn New File Types is only meaningful when Illegal File Type is blocking —
    # only recommend it then.
    if _violation_blocking(pol, "VIOL_FILETYPE"):
        v = ft.get("learnExplicitFiletypes") or ft.get("filetypesLearningMode") or ""
        if v.lower() != "always":
            _push(out, _emit(cat, "learnExplicitFiletypes", f"(currently: {_cur(v)})"))
        else:
            _push(out, _ok(cat, "learnExplicitFiletypes",
                           "New file types are learned (Always), matching the enforced Illegal File Type violation."))
    else:
        _push(out, _na(cat, "learnExplicitFiletypes",
                       "the Illegal File Type (VIOL_FILETYPE) violation is not blocking"))

    v = url.get("learnExplicitUrls") or url.get("urlLearningMode") or ""
    if v.lower() != "selective":
        _push(out, _emit(cat, "learnExplicitUrls", f"(currently: {_cur(v)})"))
    else:
        _push(out, _ok(cat, "learnExplicitUrls", "URL learning is Selective, so only trusted URLs are added."))
    v = par.get("learnExplicitParameters") or par.get("parameterLearningMode") or ""
    if v.lower() != "selective":
        _push(out, _emit(cat, "learnExplicitParameters", f"(currently: {_cur(v)})"))
    else:
        _push(out, _ok(cat, "learnExplicitParameters", "Parameter learning is Selective, so only trusted parameters are added."))
    v = ck.get("learnExplicitCookies") or ck.get("cookieLearningMode") or ""
    if v.lower() != "selective":
        _push(out, _emit(cat, "learnExplicitCookies", f"(currently: {_cur(v)})"))
    else:
        _push(out, _ok(cat, "learnExplicitCookies", "Cookie learning is Selective, so only trusted cookies are added."))
    v = par.get("parameterLearningLevel") or ""
    if v.lower() != "global":
        _push(out, _emit(cat, "parameterLearningLevel", f"(currently: {_cur(v)})"))
    else:
        _push(out, _ok(cat, "parameterLearningLevel", "Parameter learning level is Global."))
    if par.get("parametersIntegerValue"):
        _push(out, _emit(cat, "parametersIntegerValue"))
    else:
        _push(out, _ok(cat, "parametersIntegerValue", "Parameters are not restricted to integer-only values."))
    # Learn New Redirection Domains only matters when Illegal Redirect
    # (VIOL_REDIRECT) is blocking — only recommend it then.
    if _violation_blocking(pol, "VIOL_REDIRECT"):
        if (redir.get("learnExplicitRedirectionDomains") or "").lower() == "always":
            _push(out, _emit(cat, "learnExplicitRedirectionDomains"))
        else:
            _push(out, _ok(cat, "learnExplicitRedirectionDomains",
                           "Redirection domains are not auto-learned (not Always), so only trusted domains are allowed."))
    else:
        _push(out, _na(cat, "learnExplicitRedirectionDomains",
                       "the Illegal Redirect (VIOL_REDIRECT) violation is not blocking"))

    tt = pb.get("trustedTrafficLoosen") or {}
    ut = pb.get("untrustedTrafficLoosen") or {}
    # "Untrusted sources" recommendation reads the untrusted-traffic loosen config;
    # show only when it differs from the recommended 100.
    if isinstance(ut.get("differentSources"), int) and ut["differentSources"] != 100:
        _push(out, _emit(cat, "trusted_loosen_source", f"(currently: {ut['differentSources']})"))
    elif isinstance(ut.get("differentSources"), int):
        _push(out, _ok(cat, "trusted_loosen_source",
                       "Untrusted-traffic loosening requires 100 different sources before a change is applied."))
    if isinstance(tt.get("minHoursBetweenSamples"), int) and tt["minHoursBetweenSamples"] != 0:
        _push(out, _emit(cat, "trusted_loosen_hours", f"(currently: {tt['minHoursBetweenSamples']} hour(s))"))
    elif isinstance(tt.get("minHoursBetweenSamples"), int):
        _push(out, _ok(cat, "trusted_loosen_hours", "Trusted-traffic minimum time between samples is 0 hours."))
    # Only recommend when the untrusted time isn't already 1 hour or 30 minutes.
    uh = ut.get("minHoursBetweenSamples")
    if isinstance(uh, (int, float)) and not isinstance(uh, bool) and uh not in (1, 0.5):
        cur = f"{int(round(uh * 60))} min" if uh < 1 else f"{uh:g} hour(s)"
        _push(out, _emit(cat, "untrusted_loosen_hours", f"(currently: {cur})"))
    elif isinstance(uh, (int, float)) and not isinstance(uh, bool):
        _push(out, _ok(cat, "untrusted_loosen_hours",
                       "Untrusted-traffic minimum time between samples is within the recommended range."))

    # Learn New Host Names should always be enabled (per-entity header learning).
    pbh = pol["policyBuilderHeader"]
    if pbh.get("validHostNames") is not True:
        _push(out, _emit(cat, "learn_host_names"))
    else:
        _push(out, _ok(cat, "learn_host_names", "Learn New Host Names is enabled."))
    return out


def check_blocking_settings(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    transparent = pol["enforcementMode"] == "transparent"

    # Aggregate pass: how many violations actually alarm AND block (or sit at the
    # policy default, which counts as enforced). Gives execs a headline number;
    # the per-violation problems below are the drill-down.
    bs = [v for v in pol["blockingSettings"] if isinstance(v, dict)]
    enforced = 0
    for v in bs:
        has_block = v.get("block") is True or ("block" not in v and v.get("name"))
        has_alarm = v.get("alarm") is True or ("alarm" not in v and v.get("name"))
        if has_block and has_alarm:
            enforced += 1
    if bs and enforced:
        _push(out, _mk(PASS, control="blocking_enforced", category="Blocking Settings",
                       severity=PASS,
                       message=f"{enforced} of {len(bs)} violations alarm and block when triggered.",
                       risk="Violations that neither alarm nor block let the matching attack through without a trace."))

    for v in pol["blockingSettings"]:
        name = v.get("name") or v.get("description") or "violation"
        # There is no `enabled` flag on a violation — only block / alarm / learn,
        # and some violations don't carry all three. Look at the flags actually
        # present on this entry.
        present = {k: v[k] for k in ("block", "alarm", "learn") if k in v}
        if not present:
            continue

        # (1) Every present flag is off → the violation is intentionally turned
        #     off entirely. That's the operator's choice, not a misconfiguration,
        #     so don't emit any suggestion for it.
        if all(val is False for val in present.values()):
            continue

        alarm_off = present.get("alarm") is False
        block_off = present.get("block") is False

        # (2) It's at least partly active (something else is on, e.g. learn) but
        #     both alarm AND block are off → the violation neither logs nor
        #     blocks. One finding naming both covers it.
        if alarm_off and block_off:
            _push(out, _emit(cat, "violation_alarm_block", f"({name})"))
            continue

        # (3) Alarm off (but block on) → acts silently without logging.
        if alarm_off:
            _push(out, _emit(cat, "violation_alarm", f"({name})"))
            continue

        # (4) Alarm on. Flag alarming-but-not-blocking WHILE the policy enforces.
        #     In transparent mode nothing blocks anyway — already surfaced once
        #     by the Overview check — so don't repeat it per violation.
        if block_off and not transparent:
            _push(out, _emit(cat, "violation_block", f"({name})"))
        if present.get("learn") is False:
            _push(out, _emit(cat, "violation_learn", f"({name})"))
    return out


def check_evasions(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if not _violation_enforced(pol, "VIOL_EVASION"):
        return [_na(cat, "evasions_disabled", "the Evasion Technique (VIOL_EVASION) violation is not enforced")]
    evasions = pol["evasions"]
    if not evasions:
        return out
    total = len(evasions)
    disabled = sum(1 for e in evasions if e.get("enabled") is False)
    if 0 < disabled < total and disabled >= total / 2:
        _push(out, _emit(cat, "evasions_disabled", f"({disabled}/{total} disabled)"))
    elif disabled == total:
        _push(out, _emit(cat, "all_evasions_disabled"))
    else:
        _push(out, _ok(cat, "evasions_disabled",
                       f"All {total} evasion-technique checks are enabled."))
    return out


def check_compliance(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if not _violation_enforced(pol, "VIOL_HTTP_PROTOCOL"):
        return [_na(cat, "compliance_disabled", "the HTTP Compliance (VIOL_HTTP_PROTOCOL) violation is not enforced")]
    protos = pol["httpProtocols"]
    if not protos:
        return out
    total = len(protos)
    disabled = sum(1 for e in protos if e.get("enabled") is False)
    if 0 < disabled < total and disabled >= total / 2:
        _push(out, _emit(cat, "compliance_disabled", f"({disabled}/{total} disabled)"))
    elif disabled == total:
        _push(out, _emit(cat, "all_compliance_disabled"))
    else:
        _push(out, _ok(cat, "compliance_disabled",
                       f"All {total} HTTP-compliance checks are enabled."))
    return out


def check_signature_sets(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    sets = pol["signatureSets"]
    any_block = any_alarm = False
    for s in sets:
        name = s.get("name") or ""
        if s.get("block") is False:
            _push(out, _emit(cat, "sig_set_block", f"({name})"))
        else:
            any_block = True
        if s.get("alarm") is False:
            _push(out, _emit(cat, "sig_set_alarm", f"({name})"))
        else:
            any_alarm = True
        if s.get("learn") is False:
            _push(out, _emit(cat, "sig_set_learn", f"({name})"))
    if sets and any_block and any_alarm:
        _push(out, _mk(PASS, control="sig_set_block", category="Signatures", severity=PASS,
                       message=f"{len(sets)} attack-signature set(s) configured, alarming and blocking on matches.",
                       risk="Attack-signature sets that only learn or alarm let known-exploit traffic through."))
    return out


def check_signature_overview(pol: dict, cat: dict) -> list[dict]:
    """Emits sig_disabled_* / sig_staging_* / signatureStaging findings.

    The legacy tool computes disabled/staging counts by querying `signatures`
    endpoints; here we count entries in the policy's `signatures` block when
    present and fall back to the `enabled` flag on `signature-settings`.
    """
    out: list[dict] = []
    settings_ss = pol["signatureSettings"]
    if settings_ss.get("signatureStaging") is False:
        _push(out, _emit(cat, "signatureStaging"))
    # "Retain previous rule enforcement and place updated rule in staging"
    # (placeSignaturesInStaging) is only meaningful while signature staging is
    # enabled; recommend it then.
    elif settings_ss.get("signatureStaging") is True and settings_ss.get("placeSignaturesInStaging") is not True:
        _push(out, _emit(cat, "placeSignaturesInStaging"))
    elif settings_ss.get("signatureStaging") is True:
        _push(out, _ok(cat, "signatureStaging",
                       "Signature staging is enabled and updated rules are retained in staging."))

    sigs = pol["signatures"]
    if not sigs:
        return out
    total = len(sigs)
    disabled = sum(1 for s in sigs if s.get("enabled") is False)
    staging = sum(1 for s in sigs if s.get("performStaging") is True)

    if disabled and disabled == total:
        _push(out, _emit(cat, "sig_disabled_all"))
    elif 0 < disabled < 10:
        _push(out, _emit(cat, "sig_disabled_low", f"({disabled} disabled)"))
    elif 10 <= disabled < 30:
        _push(out, _emit(cat, "sig_disabled_medium", f"({disabled} disabled)"))
    elif 30 <= disabled < total:
        _push(out, _emit(cat, "sig_disabled_high", f"({disabled} disabled)"))
    else:
        _push(out, _ok(cat, "sig_disabled_low", f"All {total} attack signatures are enabled."))

    if staging and staging == total:
        _push(out, _emit(cat, "sig_staging_all"))
    elif 0 < staging < 10:
        _push(out, _emit(cat, "sig_staging_low", f"({staging} in staging)"))
    elif 10 <= staging < 30:
        _push(out, _emit(cat, "sig_staging_medium", f"({staging} in staging)"))
    elif 30 <= staging < total:
        _push(out, _emit(cat, "sig_staging_high", f"({staging} in staging)"))
    else:
        _push(out, _ok(cat, "sig_staging_low", "No attack signatures are left in staging (all are enforced)."))
    return out


def check_urls(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    star_staging = star_sig_disabled = 0
    staging = sig_disabled = overrides = 0
    for u in pol["urls"]:
        is_star = u.get("name") == "*"
        if u.get("performStaging"):
            if is_star: star_staging += 1
            else:       staging += 1
        if u.get("attackSignaturesCheck") is False:
            if is_star: star_sig_disabled += 1
            else:       sig_disabled += 1
        if u.get("signatureOverrides"):
            overrides += 1
    if star_staging:
        _push(out, _emit(cat, "url_star_staging"))
    if star_sig_disabled:
        _push(out, _emit(cat, "url_star_sig_disabled"))
    if staging:
        _push(out, _emit(cat, "url_staging", f"({staging} URL(s))"))
    if sig_disabled:
        _push(out, _emit(cat, "url_sig_disabled", f"({sig_disabled} URL(s))"))
    if overrides:
        _push(out, _emit(cat, "url_sig_overrides", f"({overrides} URL(s))"))
    urls = pol["urls"]
    if urls and not (star_staging or star_sig_disabled or staging or sig_disabled):
        _push(out, _ok(cat, "url_sig_disabled",
                       f"All {len(urls)} configured URL(s) enforce attack-signature checks and none are left in staging."))
    return out


def check_parameters(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    star_staging = star_sig_disabled = 0
    staging = sig_disabled = overrides = file_uploads = 0
    for p in pol["parameters"]:
        is_star = p.get("name") == "*"
        vt = (p.get("valueType") or "").lower()
        if p.get("performStaging"):
            if is_star: star_staging += 1
            else:       staging += 1
        if p.get("attackSignaturesCheck") is False and vt not in ("ignore", "xml", "json", "dynamic-content", "static-content"):
            if is_star: star_sig_disabled += 1
            else:       sig_disabled += 1
        if p.get("signatureOverrides"):
            overrides += 1
        if vt == "user-input" and p.get("dataType") == "file":
            file_uploads += 1
    if star_staging:
        _push(out, _emit(cat, "param_star_staging"))
    if star_sig_disabled:
        _push(out, _emit(cat, "param_star_sig_disabled"))
    if staging:
        _push(out, _emit(cat, "param_staging", f"({staging} parameter(s))"))
    if sig_disabled:
        _push(out, _emit(cat, "param_sig_disabled", f"({sig_disabled} parameter(s))"))
    if overrides:
        _push(out, _emit(cat, "param_sig_overrides", f"({overrides} parameter(s))"))
    params = pol["parameters"]
    if params and not (star_staging or star_sig_disabled or staging or sig_disabled):
        _push(out, _ok(cat, "param_sig_disabled",
                       f"All {len(params)} configured parameter(s) enforce attack-signature checks and none are left in staging."))

    # Only meaningful when the file-upload violation is actually enforced: a
    # policy that enforces "Disallowed file upload content" but has no File
    # Upload parameters has nothing for ASM to inspect.
    if _violation_enforced(pol, "VIOL_FILE_UPLOAD", "VIOL_FILE_UPLOAD_IN_BODY"):
        if not file_uploads:
            _push(out, _emit(cat, "param_file_uploads"))
        else:
            _push(out, _ok(cat, "param_file_uploads",
                           f"{file_uploads} file-upload parameter(s) are declared for the enforced file-upload violation to inspect."))
    else:
        _push(out, _na(cat, "param_file_uploads",
                       "the Disallowed File Upload (VIOL_FILE_UPLOAD) violation is not enforced"))

    # Parameter protection enforced but only the wildcard (*) parameter exists —
    # the customer intends to protect parameters but hasn't declared any explicit
    # ones. Only meaningful when the Illegal Parameter violation is enforced.
    if _violation_enforced(pol, "VIOL_PARAMETER"):
        has_star = any((p.get("name") or "") == "*" for p in params)
        non_wild = [p for p in params if (p.get("name") or "") != "*"]
        if has_star and not non_wild:
            _push(out, _emit(cat, "param_non_wildcard"))
        elif non_wild:
            _push(out, _ok(cat, "param_non_wildcard",
                           f"{len(non_wild)} explicit parameter(s) are declared beyond the wildcard."))
    else:
        _push(out, _na(cat, "param_non_wildcard",
                       "the Illegal Parameter (VIOL_PARAMETER) violation is not enforced"))
    return out


def check_headers(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    hs = pol["headerSettings"]
    max_hlen = hs.get("maximumHttpHeaderLength")
    if _violation_enforced(pol, "VIOL_HEADER_LENGTH"):
        if max_hlen in (None, 0, "any"):
            _push(out, _emit(cat, "maximumHttpHeaderLength"))
        else:
            _push(out, _ok(cat, "maximumHttpHeaderLength",
                           f"A maximum HTTP header length is set ({max_hlen})."))
    else:
        _push(out, _na(cat, "maximumHttpHeaderLength",
                       "the HTTP Header Length (VIOL_HEADER_LENGTH) violation is not enforced"))

    # Mandatory-header violation enforced but no header is marked mandatory —
    # there is nothing for ASM to require.
    if _violation_enforced(pol, "VIOL_MANDATORY_HEADER"):
        mand = [h for h in pol["headers"] if h.get("mandatory") is True]
        if not mand:
            _push(out, _emit(cat, "mandatory_header_missing"))
        else:
            _push(out, _ok(cat, "mandatory_header_missing",
                           f"{len(mand)} header(s) are marked mandatory for the enforced mandatory-header violation."))
    else:
        _push(out, _na(cat, "mandatory_header_missing",
                       "the Mandatory Header (VIOL_MANDATORY_HEADER) violation is not enforced"))

    sig_disabled = overrides = 0
    checked = 0
    for h in pol["headers"]:
        if h.get("name") == "cookie":
            continue
        if h.get("checkSignatures") is False:
            sig_disabled += 1
        else:
            checked += 1
        if h.get("signatureOverrides"):
            overrides += 1
    if sig_disabled:
        _push(out, _emit(cat, "header_sig_disabled", f"({sig_disabled} header(s))"))
    elif checked:
        _push(out, _ok(cat, "header_sig_disabled",
                       f"All {checked} configured header(s) enforce attack-signature checks."))
    if overrides:
        _push(out, _emit(cat, "header_sig_overrides", f"({overrides} header(s))"))
    return out


def check_cookies(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    cookies = pol["cookies"]
    cs = pol["cookieSettings"]
    cklen = cs.get("maximumCookieHeaderLength")
    if _violation_enforced(pol, "VIOL_COOKIE_LENGTH"):
        if cklen in (None, 0, "any"):
            _push(out, _emit(cat, "maximumCookieHeaderLength"))
        else:
            _push(out, _ok(cat, "maximumCookieHeaderLength", f"A maximum cookie header length is set ({cklen})."))
    else:
        _push(out, _na(cat, "maximumCookieHeaderLength",
                       "the Cookie Length (VIOL_COOKIE_LENGTH) violation is not enforced"))

    enforced = [c for c in cookies if (c.get("type") or "").lower() == "enforced" or (c.get("enforcementType") or "").lower() == "enforced"]
    if _violation_enforced(pol, "VIOL_ASM_COOKIE_MODIFIED"):
        if not enforced:
            _push(out, _emit(cat, "enforced_cookies"))
        else:
            _push(out, _ok(cat, "enforced_cookies",
                           f"{len(enforced)} enforced cookie(s) are protected against tampering."))
    else:
        _push(out, _na(cat, "enforced_cookies",
                       "the Modified ASM Cookie (VIOL_ASM_COOKIE_MODIFIED) violation is not enforced"))

    staging = sig_disabled = overrides = 0
    star_staging = star_sig_disabled = 0
    same_site = secure = http_only = 0
    for c in cookies:
        is_star = c.get("name") == "*"
        if c.get("performStaging"):
            if is_star: star_staging += 1
            else:       staging += 1
        if c.get("attackSignaturesCheck") is False:
            if is_star: star_sig_disabled += 1
            else:       sig_disabled += 1
        if c.get("signatureOverrides"):
            overrides += 1
        if (c.get("insertSameSiteAttribute") or "none").lower() == "none":
            same_site += 1
        if c.get("securedOverHttpsConnection") is False:
            secure += 1
        if c.get("accessibleOnlyThroughTheHttpProtocol") is False:
            http_only += 1
    if star_staging:
        _push(out, _emit(cat, "cookie_star_staging"))
    if star_sig_disabled:
        _push(out, _emit(cat, "cookie_star_sig_disabled"))
    if staging:
        _push(out, _emit(cat, "staged_cookies", f"({staging} cookie(s))"))
    if sig_disabled:
        _push(out, _emit(cat, "cookie_sig_disabled", f"({sig_disabled} cookie(s))"))
    if overrides:
        _push(out, _emit(cat, "cookie_sig_overrides", f"({overrides} cookie(s))"))
    if same_site:
        _push(out, _emit(cat, "insertSameSiteAttribute", f"({same_site} cookie(s))"))
    elif cookies:
        _push(out, _ok(cat, "insertSameSiteAttribute", f"All {len(cookies)} cookie(s) set a SameSite attribute."))
    if secure:
        _push(out, _emit(cat, "securedOverHttpsConnection", f"({secure} cookie(s))"))
    elif cookies:
        _push(out, _ok(cat, "securedOverHttpsConnection", f"All {len(cookies)} cookie(s) are marked Secure (HTTPS only)."))
    if http_only:
        _push(out, _emit(cat, "accessibleOnlyThroughTheHttpProtocol", f"({http_only} cookie(s))"))
    elif cookies:
        _push(out, _ok(cat, "accessibleOnlyThroughTheHttpProtocol", f"All {len(cookies)} cookie(s) are marked HttpOnly."))
    if cookies and not (star_staging or star_sig_disabled or staging or sig_disabled):
        _push(out, _ok(cat, "cookie_sig_disabled",
                       f"All {len(cookies)} cookie(s) enforce attack-signature checks and none are left in staging."))
    return out


def check_methods(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if not _violation_enforced(pol, "VIOL_METHOD"):
        return [_na(cat, "methods_count", "the Illegal Method (VIOL_METHOD) violation is not enforced")]
    names = [m.get("name") for m in pol["methods"] if m.get("name")]
    if "DELETE" in names:
        _push(out, _emit(cat, "delete_method"))
    else:
        _push(out, _ok(cat, "delete_method", "The DELETE method is not in the allowed-methods list."))
    if len(names) > 6:
        _push(out, _emit(cat, "methods_count", f"({len(names)} configured)"))
    else:
        _push(out, _ok(cat, "methods_count", f"Only {len(names)} HTTP method(s) are allowed."))
    return out


def check_response_codes(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if len(pol["responseStatusCodes"]) > 10:
        _push(out, _emit(cat, "methods_count", f"({len(pol['responseStatusCodes'])} response codes)"))
    return out


def check_sensitive_parameters(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    sp = pol["sensitiveParameters"]
    if len(sp) <= 1 and (not sp or (sp[0].get("name", "").lower() == "password")):
        _push(out, _emit(cat, "sensitive_param"))
    else:
        _push(out, _ok(cat, "sensitive_param",
                       f"{len(sp)} sensitive parameter(s) are masked in logs."))
    return out


def check_trusted_ips(pol: dict, cat: dict) -> list[dict]:
    if not pol["trustedIps"]:
        return [v for v in [_emit(cat, "trusted_ips")] if v]
    return [_ok(cat, "trusted_ips", f"{len(pol['trustedIps'])} trusted IP(s) are configured for faster policy building.")]


def check_ipi(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    # IP Intelligence only does anything when the governing violation
    # "Access from malicious IP address" (VIOL_MALICIOUS_IP) is enforced. If it
    # isn't, none of the IPI suggestions (enable or per-service) are actionable.
    if not _violation_enforced(pol, "VIOL_MALICIOUS_IP"):
        return [_na(cat, "ipi_enabled", "the Malicious IP (VIOL_MALICIOUS_IP) violation is not enforced")]
    ipi = pol["ipi"]
    if not ipi or ipi.get("enabled") is False:
        _push(out, _emit(cat, "ipi_enabled"))
        return out
    cats = ipi.get("ipIntelligenceCategories") or ipi.get("categories") or []
    if not cats:
        _push(out, _ok(cat, "ipi_enabled", "IP Intelligence is enabled."))
        return out
    total = len(cats)
    disabled = sum(1 for c in cats if c.get("block") is False)
    if 0 < disabled < total:
        _push(out, _emit(cat, "ipi_services_disabled", f"({disabled}/{total} disabled)"))
    elif disabled == total:
        _push(out, _emit(cat, "all_ipi_services_disabled"))
    else:
        _push(out, _ok(cat, "ipi_services_disabled",
                       f"IP Intelligence is enabled with all {total} threat categories blocking."))
    return out


def check_file_types(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    if not _violation_enforced(pol, "VIOL_FILETYPE"):
        return [_na(cat, "file_type_non_wildcard", "the Illegal File Type (VIOL_FILETYPE) violation is not enforced")]
    ft = pol["filetypes"]
    types = {(f.get("type") or "").lower() for f in ft}
    star = [f for f in ft if f.get("name") == "*"]
    if star:
        _push(out, _emit(cat, "file_type_star"))
    else:
        _push(out, _ok(cat, "file_type_star", "No wildcard (*) file type is present, so extensions are explicitly controlled."))
    if "allowed" in types and "disallowed" in types:
        _push(out, _emit(cat, "both_file_types"))
    staged = [f for f in ft if f.get("performStaging")]
    if staged:
        _push(out, _emit(cat, "file_type_staging", f"({len(staged)} in staging)"))

    # At least one explicit (non-wildcard) file type must exist.
    non_wild = [f for f in ft if (f.get("name") or "") != "*"]
    if not non_wild:
        _push(out, _emit(cat, "file_type_non_wildcard"))
    else:
        _push(out, _ok(cat, "file_type_non_wildcard", f"{len(non_wild)} explicit file type(s) are defined."))

    # Allowed, non-wildcard file types should carry length limits. Flag those
    # whose URL / Query String / POST Data / Request lengths are ALL unset.
    def _len_unset(f: dict) -> bool:
        vals = (
            f.get("urlLength", f.get("url-length")),
            f.get("queryStringLength", f.get("query-string-length")),
            f.get("postDataLength", f.get("post-data-length")),
            f.get("requestLength", f.get("request-length")),
        )
        return all(v in (None, 0, "0", "", "any") for v in vals)

    allowed_nw = [f for f in non_wild if (f.get("type") or "").lower() == "allowed"]
    no_len = [f for f in allowed_nw if _len_unset(f)]
    if no_len:
        _push(out, _emit(cat, "file_type_no_length", f"({len(no_len)} affected)"))
    elif allowed_nw:
        _push(out, _ok(cat, "file_type_no_length", f"All {len(allowed_nw)} allowed file type(s) carry length limits."))
    return out


def check_redirection_domains(pol: dict, cat: dict) -> list[dict]:
    out: list[dict] = []
    domains = pol["redirectionDomains"]
    if not pol["general"].get("redirectionProtectionEnabled", True) and pol["general"]:
        _push(out, _emit(cat, "redirectionProtectionEnabled"))
    if _violation_enforced(pol, "VIOL_REDIRECT"):
        wildcard = any(d.get("domainName") == "*" or d.get("name") == "*" for d in domains)
        if wildcard:
            _push(out, _emit(cat, "wildcard_domain"))
        elif domains:
            _push(out, _ok(cat, "wildcard_domain",
                           f"{len(domains)} redirection domain(s) are listed with no wildcard."))
    else:
        _push(out, _na(cat, "wildcard_domain", "the Illegal Redirect (VIOL_REDIRECT) violation is not enforced"))
    return out


def check_geolocation(pol: dict, cat: dict) -> list[dict]:
    if not _violation_enforced(pol, "VIOL_GEOLOCATION"):
        return [_na(cat, "geo_count", "the Access from Disallowed Geolocation (VIOL_GEOLOCATION) violation is not enforced")]
    raw = pol["raw"]
    geos = raw.get("disallowed-geolocations") or raw.get("disallowedGeolocations") or []
    if not geos:
        return [v for v in [_emit(cat, "geo_count")] if v]
    return [_ok(cat, "geo_count", f"{len(geos)} country/countries are on the geolocation block list.")]


def check_host_names(pol: dict, cat: dict) -> list[dict]:
    """Illegal Host Name enforced but no Host Names configured."""
    if not _violation_enforced(pol, "VIOL_HOSTNAME"):
        return [_na(cat, "host_names_empty", "the Illegal Host Name (VIOL_HOSTNAME) violation is not enforced")]
    if not pol["hostNames"]:
        return [v for v in [_emit(cat, "host_names_empty")] if v]
    return [_ok(cat, "host_names_empty", f"{len(pol['hostNames'])} host name(s) are configured.")]


def check_server_technologies(pol: dict, cat: dict) -> list[dict]:
    """Server Technologies not configured — always recommended."""
    if not pol["serverTechnologies"]:
        return [v for v in [_emit(cat, "server_technologies")] if v]
    return [_ok(cat, "server_technologies",
                f"{len(pol['serverTechnologies'])} server technology/technologies are configured to focus signatures.")]


def check_threat_campaign(pol: dict, cat: dict) -> list[dict]:
    """Threat Campaigns not enabled — always recommended."""
    if pol["threatCampaignSettings"].get("isEnabled") is not True:
        return [v for v in [_emit(cat, "threat_campaign")] if v]
    return [_ok(cat, "threat_campaign", "Threat Campaigns are enabled for low-false-positive, high-confidence blocking.")]


def check_data_guard(pol: dict, cat: dict) -> list[dict]:
    """Data Guard (Information Leakage) violation enforced but Data Guard not
    actually configured (disabled, or on with nothing selected to mask)."""
    if not _violation_enforced(pol, "VIOL_DATA_GUARD"):
        return [_na(cat, "data_guard_unconfigured", "the Data Guard (VIOL_DATA_GUARD) violation is not enforced")]
    dg = pol["dataGuard"]
    configured = dg.get("enabled") is True and (
        dg.get("creditCardNumbers")
        or dg.get("usSocialSecurityNumbers")
        or (dg.get("customPatterns") and dg.get("customPatternsList")))
    if not configured:
        return [v for v in [_emit(cat, "data_guard_unconfigured")] if v]
    return [_ok(cat, "data_guard_unconfigured", "Data Guard is enabled and masking sensitive data in responses.")]


def check_csrf(pol: dict, cat: dict) -> list[dict]:
    """CSRF violation enforced but CSRF Protection not configured."""
    if not _violation_enforced(pol, "VIOL_CSRF"):
        return [_na(cat, "csrf_unconfigured", "the CSRF (VIOL_CSRF) violation is not enforced")]
    if pol["csrf"].get("enabled") is not True:
        return [v for v in [_emit(cat, "csrf_unconfigured")] if v]
    return [_ok(cat, "csrf_unconfigured", "CSRF protection is enabled.")]


ALL_CHECKS = [
    check_overview,
    check_policy_builder,
    check_blocking_settings,
    check_evasions,
    check_compliance,
    check_signature_sets,
    check_signature_overview,
    check_urls,
    check_parameters,
    check_headers,
    check_cookies,
    check_methods,
    check_response_codes,
    check_sensitive_parameters,
    check_trusted_ips,
    check_ipi,
    check_file_types,
    check_redirection_domains,
    # check_geolocation — migrated to analyzer_v2 (new catalog). Kept defined above.
    check_host_names,
    check_server_technologies,
    check_threat_campaign,
    check_data_guard,
    # check_csrf — migrated to analyzer_v2 (new catalog). Kept defined above.
]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def analyze_controls(raw: dict) -> list[dict]:
    """Run the full check set and return EVERY control result — pass, problem
    (error/warning/info) and not_applicable alike. This is the complete picture
    the policy-detail page renders. Content-based (no disk I/O)."""
    pol = _normalize(raw)
    cat = vio.load_catalog()
    results: list[dict] = []
    for fn in ALL_CHECKS:
        try:
            results.extend(fn(pol, cat))
        except Exception as e:
            results.append(_mk(INFO, control=fn.__name__, category="Analyzer",
                               severity="info", message=f"{fn.__name__} failed: {e}"))
    # Fill the enforced state for each mapped violation (needs policy context).
    for r in results:
        if r.get("viol"):
            r["viol_enforced"] = _violation_enforced(pol, r["viol"])
    return results


def split_controls(results: list[dict]) -> dict:
    """Bucket control results by status for storage / the API response."""
    findings = [r for r in results if r.get("status") in _ACTIONABLE]
    passed = [r for r in results if r.get("status") == PASS]
    na = [r for r in results if r.get("status") == NA]
    return {"controls": results, "findings": findings, "passed": passed, "not_applicable": na}


def analyze_policy(raw: dict) -> list[dict]:
    """The actionable findings only (error/warning/info) — the scored subset used
    by the configuration-quality score, the summary and the report generators.
    Backward-compatible with callers that predate the full controls model."""
    return [r for r in analyze_controls(raw) if r.get("status") in _ACTIONABLE]


def _gap_weight(state: str) -> float:
    """Weight a template-wanted violation contributes to Risk by its coverage
    state. v1 weights every violation equally; replace this with a per-violation
    severity lookup to make high-impact gaps dominate the Risk number."""
    return {"missing": 1.0, "partial": 0.5, "covered": 0.0}.get(state, 0.0)


def compare_to_template(raw: dict, template_checks: dict) -> dict:
    """Coverage gap between a policy and the violations its template intends to
    block. Risk is the percentage of that intended protection that is absent.

      - covered (0.0): the violation blocks — either block:true, or it is listed
                       with no explicit block/alarm flags (at policy default).
      - partial (0.5): the policy enables it but only alarms (block off).
      - missing (1.0): the template wants it, but the policy has it explicitly
                       turned off, or it is absent entirely.

    Risk reads each violation's own block/alarm flags only. Policy-wide
    transparent mode is a configuration-quality issue (the WAF Score), not a
    coverage gap, so it is deliberately ignored here.

    risk = 100 * sum(weights) / count(template-wanted violations).
    """
    pol = _normalize(raw)
    bs = {v.get("name"): v for v in pol["blockingSettings"]
          if isinstance(v, dict) and v.get("name")}

    wanted = [name for name, val in (template_checks or {}).items()
              if isinstance(name, str) and name.startswith("VIOL_")
              and str(val).lower() == "yes"]

    buckets = {"missing": [], "partial": [], "covered": []}
    weight = 0.0
    for name in wanted:
        v = bs.get(name)
        if v is None:
            state = "missing"                       # not in the policy at all
        elif v.get("block") is True:
            state = "covered"
        elif v.get("alarm") is True:
            state = "partial"                        # enabled but only alarms
        elif "block" not in v and "alarm" not in v:
            state = "covered"                        # listed at policy default
        else:
            state = "missing"                        # explicitly turned off
        buckets[state].append(name)
        weight += _gap_weight(state)

    total = len(wanted)
    risk = round(100.0 * weight / total, 1) if total else 0.0
    return {
        "risk": risk, "total": total,
        "missing": sorted(buckets["missing"]),
        "partial": sorted(buckets["partial"]),
        "covered": sorted(buckets["covered"]),
    }


def summarize(findings: list[dict], controls: list[dict] | None = None) -> dict:
    """Severity counts + total weighted score + distinct flagged areas. When the
    full `controls` list is passed, also report pass / not-applicable counts and
    a coverage percentage (passed of applicable) for the posture headline."""
    sev = {"error": 0, "warning": 0, "info": 0}
    score = 0.0
    areas = set()
    for f in findings:
        s = f.get("severity", "info")
        if s in sev:
            sev[s] += 1
        score += float(f.get("score") or 0)
        if s in ("error", "warning") and f.get("category"):
            areas.add(f["category"])
    out = {
        "error": sev["error"], "warning": sev["warning"], "info": sev["info"],
        "score": round(score, 2), "areas": len(areas), "total": len(findings),
    }
    if controls is not None:
        passed = sum(1 for c in controls if c.get("status") == PASS)
        na = sum(1 for c in controls if c.get("status") == NA)
        problems = sum(1 for c in controls if c.get("status") in _ACTIONABLE)
        applicable = passed + problems           # everything we could actually judge
        out["controls"] = {
            "passed": passed, "problems": problems, "not_applicable": na,
            "applicable": applicable, "total": len(controls),
            "coverage": round(100.0 * passed / applicable, 1) if applicable else 0.0,
        }
    return out
