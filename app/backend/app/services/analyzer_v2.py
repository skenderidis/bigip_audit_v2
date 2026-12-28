"""Analyzer v2 — ONLY the checks migrated to the new catalog.

Each function evaluates one migrated check and returns a result built with
`engine.result(...)`. Register it in CHECKS. All plumbing (catalog loading,
result shape, policy parsing, the runner) lives in catalog_engine.

To migrate a check: add its metadata to catalog_v2.json, add a function here,
register it in CHECKS, and remove it from analyzer.ALL_CHECKS.
"""
from app.services import catalog_engine as engine


def _ev(names, cap=25):
    """Normalise a list of offending item names into evidence strings, capping
    long lists with a '... and N more' trailer so the report stays readable."""
    out = [str(n) for n in names if n is not None and str(n) != ""]
    if len(out) > cap:
        extra = len(out) - cap
        out = out[:cap] + [f"... and {extra} more"]
    return out


def _check_csrf(pol, meta):
    cid = "csrf_unconfigured"
    if not engine.enforced(pol, "VIOL_CSRF"):
        return engine.result(meta, cid, "na", "Not evaluated — the CSRF (VIOL_CSRF) violation is not enforced.")
    if pol["csrf"].get("enabled") is not True:
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass", "CSRF protection is enabled.")


# The single wildcard rule BIG-IP creates by default when CSRF is enabled.
_DEFAULT_CSRF_URL = {
    "url": "*",
    "method": "POST",
    "enforcementAction": "verify-csrf-token",
    "requiredParameters": "ignore",
}


def _is_default_csrf_url(u):
    return isinstance(u, dict) and all(u.get(k) == v for k, v in _DEFAULT_CSRF_URL.items())


def _check_csrf_default_config(pol, meta):
    cid = "csrf_default_config"
    # Only meaningful when CSRF is enabled AND enforced (block or alarm).
    if pol["csrf"].get("enabled") is not True or not engine.enforced(pol, "VIOL_CSRF"):
        return engine.result(meta, cid, "na",
                             "Not evaluated — CSRF protection is not both enabled and enforced (block/alarm).")
    urls = pol.get("csrfUrls") or []
    if len(urls) == 1 and _is_default_csrf_url(urls[0]):
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    n = len(urls)
    return engine.result(meta, cid, "pass",
                         f"CSRF protection is configured for {n} URL{'' if n == 1 else 's'} "
                         f"(beyond the default '*' wildcard entry).")


def _viol_entry(pol, name):
    for v in pol.get("blockingSettings") or []:
        if isinstance(v, dict) and v.get("name") == name:
            return v
    return None


def _blocking_gate(pol, meta, cid, viol, label):
    """Shared pattern: pass if the violation is set to Block; skip (N/A) if it
    is fully disabled (learn, alarm and block all off); otherwise fail — the
    violation is active (alarm/learn) but not blocking."""
    v = _viol_entry(pol, viol)
    if v is None or not (v.get("learn") or v.get("alarm") or v.get("block")):
        return engine.result(meta, cid, "na",
                             f"Skipped — the {label} ({viol}) violation is disabled "
                             f"(learn, alarm and block all off).")
    if v.get("block") is True:
        return engine.result(meta, cid, "pass", f"The {label} ({viol}) violation is set to Block.")
    return engine.result(meta, cid, "fail", meta.get("txt", ""))


def _check_cookie_rfc_compliant(pol, meta):
    return _blocking_gate(pol, meta, "cookie_rfc_compliant",
                          "VIOL_COOKIE_MALFORMED", "Cookie not RFC-compliant")


def _check_asm_cookie_modified(pol, meta):
    return _blocking_gate(pol, meta, "asm_cookie_modified",
                          "VIOL_ASM_COOKIE_MODIFIED", "Modified ASM cookie")


def _check_failed_to_convert_character(pol, meta):
    return _blocking_gate(pol, meta, "failed_to_convert_character",
                          "VIOL_ENCODING", "Failed to convert character")


def _check_malformed_xml(pol, meta):
    return _blocking_gate(pol, meta, "malformed_xml", "VIOL_XML_MALFORMED", "Malformed XML data")


def _check_malformed_json(pol, meta):
    return _blocking_gate(pol, meta, "malformed_json", "VIOL_JSON_MALFORMED", "Malformed JSON data")


def _check_malformed_gwt(pol, meta):
    return _blocking_gate(pol, meta, "malformed_gwt", "VIOL_GWT_MALFORMED", "Malformed GWT data")


def _check_malformed_graphql(pol, meta):
    return _blocking_gate(pol, meta, "malformed_graphql", "VIOL_GRAPHQL_MALFORMED", "Malformed GraphQL data")


def _check_json_schema(pol, meta):
    return _blocking_gate(pol, meta, "json_schema", "VIOL_JSON_SCHEMA",
                          "JSON data does not comply with JSON schema")


def _check_json_format(pol, meta):
    return _blocking_gate(pol, meta, "json_format", "VIOL_JSON_FORMAT",
                          "JSON data does not comply with format settings")


def _check_xml_format(pol, meta):
    return _blocking_gate(pol, meta, "xml_format", "VIOL_XML_FORMAT",
                          "XML data does not comply with format settings")


def _check_xml_schema(pol, meta):
    return _blocking_gate(pol, meta, "xml_schema", "VIOL_XML_SCHEMA",
                          "XML data does not comply with schema or WSDL document")


def _check_plaintext_format(pol, meta):
    return _blocking_gate(pol, meta, "plaintext_format", "VIOL_PLAINTEXT_FORMAT",
                          "Plain text data does not comply with format settings")


def _check_gwt_format(pol, meta):
    return _blocking_gate(pol, meta, "gwt_format", "VIOL_GWT_FORMAT",
                          "GWT data does not comply with format settings")


def _check_graphql_format(pol, meta):
    return _blocking_gate(pol, meta, "graphql_format", "VIOL_GRAPHQL_FORMAT",
                          "GraphQL data does not comply with format settings")


def _check_modified_domain_cookie(pol, meta):
    """The Modified domain cookie(s) violation only protects cookies whose
    enforcement type is 'enforce' and that are not in staging. With no such
    cookie the control is not applicable, regardless of the blocking setting."""
    cid = "modified_domain_cookie"
    cookies = pol.get("cookies") or []
    enforced = [c for c in cookies if (c.get("enforcementType") or "").lower() == "enforce"]
    active = [c for c in enforced if not c.get("performStaging")]
    if not active:
        if enforced:
            return engine.result(meta, cid, "na",
                                 f"Skipped — the {len(enforced)} enforced cookie(s) are still in staging, "
                                 "so the Modified domain cookie(s) violation is not yet active.")
        return engine.result(meta, cid, "na",
                             "Skipped — no enforced (unmodified) cookies are defined, so the Modified "
                             "domain cookie(s) violation has nothing to protect.")
    return _blocking_gate(pol, meta, cid, "VIOL_MODIFIED_DOMAIN_COOKIE", "Modified domain cookie(s)")


def _check_signature_sets(pol, meta):
    """Consolidated sig_set_block/alarm/learn: assigned signature sets should
    alarm and block on matches."""
    cid = "signature_sets"
    sets = pol.get("signatureSets") or []
    if not sets:
        return engine.result(meta, cid, "na",
                             "Skipped — no attack-signature sets are assigned to the policy.")
    no_block = [s for s in sets if s.get("block") is False]
    no_alarm = [s for s in sets if s.get("alarm") is False]
    if no_block or no_alarm:
        parts = []
        if no_block:
            parts.append(f"{len(no_block)} not set to block")
        if no_alarm:
            parts.append(f"{len(no_alarm)} not set to alarm")
        return engine.result(meta, cid, "fail",
                             f"Of {len(sets)} assigned signature set(s), {' and '.join(parts)}, so "
                             "matched known-exploit signatures in those sets are not fully enforced.",
                             severity="warning", score=5)
    return engine.result(meta, cid, "pass",
                         f"{len(sets)} attack-signature set(s) are assigned and set to alarm and block on "
                         "matches.")


def _check_signature_staging(pol, meta):
    """Consolidated signatureStaging + placeSignaturesInStaging."""
    cid = "signature_staging"
    ss = pol.get("signatureSettings") or {}
    staging = ss.get("signatureStaging")
    if staging is False:
        return engine.result(meta, cid, "fail",
                             "Signature staging is disabled, so new and updated attack signatures take "
                             "effect immediately. A bad signature update can then block legitimate traffic "
                             "with no grace period. Enable signature staging.",
                             severity="warning", score=2)
    if staging is True and ss.get("placeSignaturesInStaging") is not True:
        return engine.result(meta, cid, "fail",
                             "Signature staging is enabled, but updated signatures are not retained in "
                             "staging ('place updated rules in staging' is off), so signature updates "
                             "enforce immediately. Enable it to stage updated rules too.",
                             severity="info", score=0.5)
    if staging is True:
        return engine.result(meta, cid, "pass",
                             "Signature staging is enabled and updated rules are retained in staging, so "
                             "signature changes are observed before they enforce.")
    return engine.result(meta, cid, "na",
                         "Skipped — the signature staging setting is not present on the policy.")


def _sig_bucket(n, total):
    """Return (severity, score) for a disabled/staging signature count."""
    if n == total:
        return ("error", 100)
    if n >= 30:
        return ("error", 15)
    if n >= 10:
        return ("warning", 5)
    return ("info", 0)


def _check_signatures_disabled(pol, meta):
    cid = "signatures_disabled"
    sigs = pol.get("signatures") or []
    if not sigs:
        return engine.result(meta, cid, "na",
                             "Skipped — per-signature data is not available on this policy.")
    total = len(sigs)
    disabled = sum(1 for s in sigs if s.get("enabled") is False)
    if disabled == 0:
        return engine.result(meta, cid, "pass", f"All {total} attack signatures are enabled.")
    sev, score = _sig_bucket(disabled, total)
    msg = (f"Every attack signature ({total}) is disabled on the policy."
           if disabled == total else
           f"{disabled} of {total} attack signatures are disabled on the policy.")
    return engine.result(meta, cid, "fail", msg, severity=sev, score=score)


def _check_signatures_in_staging(pol, meta):
    cid = "signatures_in_staging"
    sigs = pol.get("signatures") or []
    if not sigs:
        return engine.result(meta, cid, "na",
                             "Skipped — per-signature data is not available on this policy.")
    total = len(sigs)
    staging = sum(1 for s in sigs if s.get("performStaging") is True)
    if staging == 0:
        return engine.result(meta, cid, "pass",
                             f"No attack signatures are in staging; all {total} are enforced.")
    sev, score = _sig_bucket(staging, total)
    # staging buckets score a little higher than the disabled ones
    score = {0: 0, 5: 9, 15: 19, 100: 100}.get(score, score)
    msg = (f"Every attack signature ({total}) is in staging, so none are enforced."
           if staging == total else
           f"{staging} of {total} attack signatures are in staging, so they are not yet enforced.")
    return engine.result(meta, cid, "fail", msg, severity=sev, score=score)


def _check_threat_campaign(pol, meta):
    """Threat Campaigns — F5's curated, low-false-positive campaign signatures."""
    cid = "threat_campaign"
    tc = pol.get("threatCampaignSettings") or {}
    enabled = tc.get("enabledCount")
    if enabled is None:
        # Declarative JSON without per-campaign detail: fall back to isEnabled.
        if tc.get("isEnabled") is True:
            return engine.result(meta, cid, "pass",
                                 "Threat Campaigns are enabled for low-false-positive, high-confidence blocking.")
        return engine.result(meta, cid, "fail",
                             "Threat Campaigns are not enabled on the policy, so F5's curated, "
                             "high-confidence campaign signatures are not applied.",
                             severity="warning", score=2)
    total = tc.get("total")
    active = tc.get("activeCount") or 0
    if not enabled:
        return engine.result(meta, cid, "fail",
                             "Threat Campaigns are not enabled on the policy, so F5's curated, "
                             "high-confidence campaign signatures are not applied.",
                             severity="warning", score=2)
    if not active:
        return engine.result(meta, cid, "fail",
                             f"All {enabled} enabled Threat Campaign(s) are in staging, so they only log "
                             "and do not block yet.",
                             severity="warning", score=1)
    return engine.result(meta, cid, "pass",
                         f"Threat Campaigns are enabled — {active} of {total} campaign(s) are actively "
                         "enforced for low-false-positive, high-confidence blocking.")


def _check_violation_rating_threat(pol, meta):
    return _blocking_gate(pol, meta, "violation_rating_threat",
                          "VIOL_RATING_THREAT_DETECTED", "Violation Rating Threat detected")


def _check_violation_rating_need_examination(pol, meta):
    return _blocking_gate(pol, meta, "violation_rating_need_examination",
                          "VIOL_RATING_NEED_EXAMINATION_DETECTED",
                          "Violation Rating Need Examination detected")


def _check_csrf_authentication_expired(pol, meta):
    cid = "csrf_authentication_expired"
    csrf = pol["csrf"]
    if csrf.get("enabled") is not True:
        return engine.result(meta, cid, "na",
                             "Skipped — the CSRF authentication expired check does not apply: CSRF Protection "
                             "is not enabled, so no tokens are issued to expire.")
    exp = csrf.get("expirationTimeInSeconds")
    disabled = str(exp).strip().lower() == "disabled" or exp in (0, "0")
    if disabled:
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass",
                         f"CSRF tokens expire after {exp} seconds, so the expiry violation can trigger.")


def _check_cookie_header_length(pol, meta):
    cid = "maximumCookieHeaderLength"
    if not engine.enforced(pol, "VIOL_COOKIE_LENGTH"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal Cookie Length (VIOL_COOKIE_LENGTH) violation is not enforced.")
    cklen = (pol.get("cookieSettings") or {}).get("maximumCookieHeaderLength")
    if cklen in (None, 0, "0", "any"):
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass", f"A maximum cookie header length is set ({cklen}).")


def _check_http_header_length(pol, meta):
    cid = "maximumHttpHeaderLength"
    if not engine.enforced(pol, "VIOL_HEADER_LENGTH"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal Header Length (VIOL_HEADER_LENGTH) violation is not enforced.")
    hlen = (pol.get("headerSettings") or {}).get("maximumHttpHeaderLength")
    if hlen in (None, 0, "0", "any"):
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass", f"A maximum HTTP header length is set ({hlen}).")


def _check_ipi(pol, meta):
    """Consolidated, alarm-aware IP Intelligence posture check."""
    cid = "ipi_enabled"
    if not engine.enforced(pol, "VIOL_MALICIOUS_IP"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Malicious IP (VIOL_MALICIOUS_IP) violation is not enforced.")
    ipi = pol.get("ipi") or {}
    if ipi.get("enabled") is not True:
        return engine.result(meta, cid, "fail",
                             "IP Intelligence is disabled, so no requests are checked against IP reputation.")
    cats = ipi.get("ipIntelligenceCategories") or ipi.get("categories") or []
    if not cats:
        return engine.result(meta, cid, "fail",
                             "IP Intelligence is enabled but no reputation categories are configured, so nothing is enforced.")
    total = len(cats)
    blocking = [c for c in cats if c.get("block") is True]
    alarm_only = [c for c in cats if c.get("block") is not True and c.get("alarm") is True]
    off = [c for c in cats if c.get("block") is not True and c.get("alarm") is not True]
    if not blocking:
        return engine.result(meta, cid, "fail",
                             f"IP Intelligence is enabled but no category is blocking "
                             f"({len(alarm_only)} alarm-only, {len(off)} off of {total}).")
    if alarm_only or off:
        # Partial coverage — milder than fully off/not-blocking.
        return engine.result(meta, cid, "fail",
                             f"{len(blocking)}/{total} reputation categories blocking "
                             f"({len(alarm_only)} alarm-only, {len(off)} off).",
                             severity="warning", score=2)
    return engine.result(meta, cid, "pass",
                         f"IP Intelligence is enabled with all {total} reputation categories blocking.")


def _check_data_guard(pol, meta):
    """Data Guard: enabled + (credit card and/or custom patterns) + an Enforce URL list."""
    cid = "data_guard"
    if not engine.enforced(pol, "VIOL_DATA_GUARD"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Data Guard (VIOL_DATA_GUARD) violation is not enforced.")
    dg = pol.get("dataGuard") or {}
    if dg.get("enabled") is not True:
        return engine.result(meta, cid, "fail",
                             "Data Guard is disabled, so sensitive data (credit cards, SSNs, custom "
                             "patterns) is not masked in responses.")
    mode = (dg.get("enforcementMode") or "").lower()
    urls = dg.get("enforcementUrls") or dg.get("urls") or []
    scoped = mode in ("enforce-urls-in-list", "enforce_only_url_list", "enforce_url_list_only")
    has_cc = dg.get("creditCardNumbers") is True
    has_custom = bool(dg.get("customPatterns")) and bool(dg.get("customPatternsList"))
    issues = []
    if not scoped:
        issues.append("it is not scoped to an Enforce URL list (it scans every response), "
                      "which wastes resources and causes false positives")
    elif not urls:
        issues.append("it is set to enforce a URL list but that list is empty")
    if not (has_cc or has_custom):
        issues.append("neither credit card detection nor custom patterns are enabled")
    if issues:
        return engine.result(meta, cid, "fail",
                             "Data Guard is enabled, but " + "; and ".join(issues) + ".",
                             severity="warning", score=3)
    return engine.result(meta, cid, "pass",
                         f"Data Guard is enabled, scoped to an Enforce URL list ({len(urls)} URL(s)), "
                         "and detecting sensitive data.")


def _check_evasions(pol, meta):
    """Consolidated evasion-technique check — one row covering all sub-checks."""
    cid = "evasions"
    if not engine.enforced(pol, "VIOL_EVASION"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Evasion Technique (VIOL_EVASION) violation is not enforced.")
    evs = pol.get("evasions") or []
    if not evs:
        return engine.result(meta, cid, "na",
                             "Skipped — no evasion-technique settings are defined on the policy.")
    total = len(evs)
    disabled = [e for e in evs if e.get("enabled") is False]
    nd = len(disabled)
    if nd == 0:
        return engine.result(meta, cid, "pass",
                             f"All {total} evasion-technique checks are enabled.")
    ev = _ev(e.get("description") or e.get("name") for e in disabled)
    if nd == total:
        return engine.result(meta, cid, "fail",
                             f"All {total} evasion-technique checks are disabled, so obfuscated "
                             "attacks are not detected.", evidence=ev)
    return engine.result(meta, cid, "fail",
                         f"{nd} of {total} evasion-technique checks are disabled.",
                         severity="warning", score=2, evidence=ev)


def _check_http_compliance(pol, meta):
    """Consolidated HTTP protocol compliance check — one row covering all sub-checks."""
    cid = "http_compliance"
    if not engine.enforced(pol, "VIOL_HTTP_PROTOCOL"):
        return engine.result(meta, cid, "na",
                             "Skipped — the HTTP protocol compliance (VIOL_HTTP_PROTOCOL) violation is not enforced.")
    protos = pol.get("httpProtocols") or []
    if not protos:
        return engine.result(meta, cid, "na",
                             "Skipped — no HTTP protocol compliance settings are defined on the policy.")
    total = len(protos)
    disabled = [e for e in protos if e.get("enabled") is False]
    nd = len(disabled)
    if nd == 0:
        return engine.result(meta, cid, "pass",
                             f"All {total} HTTP protocol compliance checks are enabled.")
    ev = _ev(e.get("description") or e.get("name") for e in disabled)
    if nd == total:
        return engine.result(meta, cid, "fail",
                             f"All {total} HTTP protocol compliance checks are disabled, so malformed "
                             "requests are not rejected.", evidence=ev)
    return engine.result(meta, cid, "fail",
                         f"{nd} of {total} HTTP protocol compliance checks are disabled.",
                         severity="warning", score=2, evidence=ev)


def _cookie_attr_check(pol, meta, cid, missing_pred, label):
    """Shared helper for per-cookie attribute checks (HttpOnly/Secure/SameSite)."""
    cookies = pol.get("cookies") or []
    if not cookies:
        return engine.result(meta, cid, "na",
                             f"Skipped — no cookies are defined on the policy, so the {label} "
                             "attribute cannot be assessed.")
    total = len(cookies)
    missing = sum(1 for c in cookies if missing_pred(c))
    if missing:
        return engine.result(meta, cid, "fail",
                             f"{missing} of {total} cookie(s) do not set the {label} attribute.")
    return engine.result(meta, cid, "pass", f"All {total} cookie(s) set the {label} attribute.")


def _check_cookie_httponly(pol, meta):
    return _cookie_attr_check(pol, meta, "accessibleOnlyThroughTheHttpProtocol",
                              lambda c: c.get("accessibleOnlyThroughTheHttpProtocol") is False, "HttpOnly")


def _check_cookie_secure(pol, meta):
    return _cookie_attr_check(pol, meta, "securedOverHttpsConnection",
                              lambda c: c.get("securedOverHttpsConnection") is False, "Secure")


def _check_cookie_samesite(pol, meta):
    return _cookie_attr_check(pol, meta, "insertSameSiteAttribute",
                              lambda c: (c.get("insertSameSiteAttribute") or "none").lower() == "none", "SameSite")


_PARAM_SIG_SKIP_VTYPES = ("ignore", "xml", "json", "dynamic-content", "static-content")


def _check_illegal_empty_param(pol, meta):
    """Illegal empty parameter value (VIOL_PARAMETER_EMPTY_VALUE): report how many
    parameters have been explicitly configured to allow an empty value. Info."""
    cid = "illegal_empty_param"
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — the policy defines no parameters.")
    allowed = [p.get("name") for p in params if p.get("allowEmptyValue") is True]
    if not allowed:
        return engine.result(meta, cid, "fail",
                             f"None of the {len(params)} parameter(s) are explicitly configured to allow "
                             "an empty value.",
                             severity="info", score=0)
    names = ", ".join(str(n) for n in allowed[:10]) + (" …" if len(allowed) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(allowed)} of {len(params)} parameter(s) are explicitly configured to allow "
                         f"an empty value ({names}).")


def _check_session_awareness(pol, meta):
    """Access from disallowed User/Session/IP/Device ID (VIOL_SESSION_AWARENESS).
    The violation only fires when Session Tracking (session awareness) is enabled."""
    cid = "session_awareness"
    if not engine.enforced(pol, "VIOL_SESSION_AWARENESS"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Access from disallowed User/Session/IP/Device ID "
                             "(VIOL_SESSION_AWARENESS) violation is not enforced.")
    if (pol.get("sessionAwareness") or {}).get("enabled") is True:
        return engine.result(meta, cid, "pass",
                             "Session Tracking (session awareness) is enabled, so access from blocked users, "
                             "sessions, IPs or device IDs is detected.")
    return engine.result(meta, cid, "fail",
                         "The violation is enforced, but Session Tracking (session awareness) is not enabled, "
                         "so it can never trigger. Enable session tracking to act on blocked users, sessions, "
                         "IPs or device IDs.",
                         severity="warning", score=3)


def _check_server_side_host(pol, meta):
    """Server-side access to disallowed host (VIOL_SERVER_SIDE_HOST) — SSRF
    protection. Meaningful only when the violation is enforced; the protection is
    delivered by the disallow entries in the SSRF host list."""
    cid = "server_side_host"
    if not engine.enforced(pol, "VIOL_SERVER_SIDE_HOST"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Server-side access to disallowed host (VIOL_SERVER_SIDE_HOST) "
                             "violation is not enforced.")
    hosts = pol.get("ssrfHosts") or []
    disallow = [h.get("host") for h in hosts if (h.get("action") or "").lower() == "disallow"]
    if not disallow:
        return engine.result(meta, cid, "fail",
                             "SSRF protection is enforced but no hosts are set to disallow, so the server "
                             "can still be coerced into reaching internal or cloud-metadata hosts.",
                             severity="warning", score=5)
    return engine.result(meta, cid, "pass",
                         f"{len(disallow)} host(s)/range(s) are blocked for server-side access (SSRF "
                         "protection), covering internal and cloud-metadata targets.")


def _check_illegal_parameter(pol, meta):
    """Illegal parameter (VIOL_PARAMETER). The violation only blocks unknown
    parameters when the wildcard (*) is not a permissive catch-all. Replaces the
    legacy param_non_wildcard with wildcard-coexistence and staging awareness."""
    cid = "illegal_parameter"
    if not engine.enforced(pol, "VIOL_PARAMETER"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal parameter (VIOL_PARAMETER) violation is not enforced.")
    params = pol.get("parameters") or []
    star = next((p for p in params if (p.get("name") or "") == "*"), None)
    explicit = [p for p in params if (p.get("name") or "") != "*"]
    if not explicit and star is not None:
        return engine.result(meta, cid, "fail",
                             "Parameter protection is enforced but only the wildcard (*) parameter is "
                             "defined, so every parameter name is accepted and the Illegal parameter "
                             "violation can never block an unknown parameter.",
                             severity="warning", score=5)
    if star is not None:
        staged = " and is still in staging (logged, not enforced)" if star.get("performStaging") else ""
        return engine.result(meta, cid, "fail",
                             f"{len(explicit)} explicit parameter(s) are defined, but the catch-all wildcard "
                             f"(*) parameter accepts any other name{staged}, so the Illegal parameter "
                             "violation will not block unknown parameters. Remove the wildcard (or put it in "
                             "blocking) for strict allow-listing.",
                             severity="info", score=0)
    if not explicit:
        return engine.result(meta, cid, "na",
                             "Skipped — the policy defines no parameters.")
    return engine.result(meta, cid, "pass",
                         f"{len(explicit)} explicit parameter(s) are defined with no catch-all wildcard (*), "
                         "so unknown parameters raise the Illegal parameter violation (strict allow-list).")


def _check_param_location(pol, meta):
    """Illegal parameter location (VIOL_PARAMETER_LOCATION). If every parameter is
    Location: Any the enforcement adds nothing (info); if some restrict their
    location it is actively used (pass)."""
    cid = "param_location"
    if not engine.enforced(pol, "VIOL_PARAMETER_LOCATION"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal parameter location (VIOL_PARAMETER_LOCATION) violation "
                             "is not enforced.")
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — the policy defines no parameters.")
    non_any = [p.get("name") for p in params if (p.get("level") or "").lower() != "any"]
    if not non_any:
        return engine.result(meta, cid, "fail",
                             f"All {len(params)} parameter(s) use Location: Any, so the Illegal parameter "
                             "location violation can never trigger — consider pinning parameters to the "
                             "location they actually occur in (query string, POST data, etc.).",
                             severity="info", score=0)
    names = ", ".join(str(n) for n in non_any[:10]) + (" …" if len(non_any) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(non_any)} of {len(params)} parameter(s) restrict their location ({names}), "
                         "so the Illegal parameter location violation enforces where they may appear.")


def _check_param_value_metachars(pol, meta):
    """Illegal meta character in value (VIOL_PARAMETER_VALUE_METACHAR). User-defined
    (user-input) parameters should have value meta-character checking enabled, and
    per-character exceptions (allowed metachars) are surfaced for review."""
    cid = "param_value_metachars"
    if not engine.enforced(pol, "VIOL_PARAMETER_VALUE_METACHAR"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal meta character in value (VIOL_PARAMETER_VALUE_METACHAR) "
                             "violation is not enforced.")
    params = [p for p in (pol.get("parameters") or []) if (p.get("valueType") or "") == "user-input"]
    if not params:
        return engine.result(meta, cid, "na",
                             "Skipped — the policy defines no user-input parameters.")
    disabled = [p.get("name") for p in params if p.get("checkMetachars") is False]
    exc = [(p.get("name"), [o.get("character") for o in (p.get("metacharOverrides") or [])
                            if (o.get("action") or "").lower() == "allow"])
           for p in params]
    exc = [(n, chars) for n, chars in exc if chars]
    if disabled:
        dn = ", ".join(str(n) for n in disabled[:10]) + (" …" if len(disabled) > 10 else "")
        msg = (f"{len(disabled)} of {len(params)} user-input parameter(s) have meta-character checking "
               f"disabled on their value ({dn}), so illegal meta characters are not inspected for them.")
        if exc:
            en = ", ".join(f"{n} ({len(c)})" for n, c in exc[:10])
            msg += f" Additionally {len(exc)} parameter(s) allow specific meta-character exceptions: {en}."
        ev = _ev([f"{n}: checking disabled" for n in disabled]
                 + [f"{n}: allows {', '.join(str(x) for x in c)}" for n, c in exc])
        return engine.result(meta, cid, "fail", msg, severity="warning", score=5, evidence=ev)
    if exc:
        en = ", ".join(f"{n} allows {len(c)}" for n, c in exc[:10])
        return engine.result(meta, cid, "fail",
                             f"All {len(params)} user-input parameter(s) have value meta-character checking "
                             f"enabled, but {len(exc)} define per-character exceptions that allow specific "
                             f"meta characters ({en}) — confirm each is intentional.",
                             severity="info", score=0,
                             evidence=_ev(f"{n}: allows {', '.join(str(x) for x in c)}" for n, c in exc))
    return engine.result(meta, cid, "pass",
                         f"All {len(params)} user-input parameter(s) have value meta-character checking "
                         "enabled with no allowed exceptions.")


def _check_metachar_in_url(pol, meta):
    """Illegal meta character in URL (VIOL_URL_METACHAR): verify enabled (alarm/block)."""
    cid = "metachar_in_url"
    if engine.enforced(pol, "VIOL_URL_METACHAR"):
        return engine.result(meta, cid, "pass",
                             "The Illegal meta character in URL violation is enabled (alarm and/or block).")
    return engine.result(meta, cid, "fail",
                         "The Illegal meta character in URL violation is not enabled (neither alarm nor "
                         "block), so illegal meta characters in URLs are not detected. Enable it with alarm "
                         "and block.",
                         severity="warning", score=2)


def _check_metachar_in_header(pol, meta):
    """Illegal meta character in header (VIOL_HEADER_METACHAR): verify enabled."""
    cid = "metachar_in_header"
    if engine.enforced(pol, "VIOL_HEADER_METACHAR"):
        return engine.result(meta, cid, "pass",
                             "The Illegal meta character in header violation is enabled (alarm and/or block).")
    return engine.result(meta, cid, "fail",
                         "The Illegal meta character in header violation is not enabled (neither alarm nor "
                         "block), so illegal meta characters in headers are not detected. Enable it with "
                         "alarm and block.",
                         severity="warning", score=2)


def _check_metachar_in_param_name(pol, meta):
    """Illegal meta character in parameter name (VIOL_PARAMETER_NAME_METACHAR):
    verify enabled."""
    cid = "metachar_in_param_name"
    if engine.enforced(pol, "VIOL_PARAMETER_NAME_METACHAR"):
        return engine.result(meta, cid, "pass",
                             "The Illegal meta character in parameter name violation is enabled (alarm "
                             "and/or block).")
    return engine.result(meta, cid, "fail",
                         "The Illegal meta character in parameter name violation is not enabled (neither "
                         "alarm nor block), so illegal meta characters in parameter names are not detected. "
                         "Enable it with alarm and block.",
                         severity="warning", score=2)


def _check_mandatory_param(pol, meta):
    """Mandatory parameter is missing (VIOL_MANDATORY_PARAMETER): mandatory
    parameters are a positive enforcement feature, so the presence of any passes;
    having none is an informational suggestion."""
    cid = "mandatory_param"
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — the policy defines no parameters.")
    mandatory = [p.get("name") for p in params if p.get("mandatory") is True]
    if not mandatory:
        return engine.result(meta, cid, "fail",
                             f"None of the {len(params)} parameter(s) are marked mandatory. Marking a "
                             "parameter mandatory lets the policy reject requests that omit a required field "
                             "— consider marking the ones that must always be present.",
                             severity="info", score=0)
    names = ", ".join(str(n) for n in mandatory[:10]) + (" …" if len(mandatory) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(mandatory)} of {len(params)} parameter(s) are marked mandatory "
                         f"({names}), so requests that omit them raise the Mandatory parameter is missing "
                         "violation.")


def _check_mandatory_header_missing(pol, meta):
    """Mandatory HTTP header (VIOL_MANDATORY_HEADER). Only meaningful when the
    violation is enforced: if no header is marked mandatory it can never trigger."""
    cid = "mandatory_header_missing"
    if not engine.enforced(pol, "VIOL_MANDATORY_HEADER"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Mandatory HTTP header (VIOL_MANDATORY_HEADER) violation is not "
                             "enforced.")
    mand = [h.get("name") for h in (pol.get("headers") or []) if h.get("mandatory") is True]
    if not mand:
        return engine.result(meta, cid, "fail",
                             "The Mandatory HTTP header violation is enforced, but no header is marked "
                             "mandatory, so the violation can never trigger.",
                             severity="warning", score=1)
    names = ", ".join(str(n) for n in mand[:10]) + (" …" if len(mand) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(mand)} header(s) ({names}) are marked mandatory for the enforced "
                         "mandatory-header violation.")


def _check_param_file_uploads(pol, meta):
    """File-upload parameters (VIOL_FILE_UPLOAD). Only meaningful when the
    file-upload violation is enforced: a policy that enforces it but declares no
    File Upload parameters has nothing for ASM to inspect."""
    cid = "param_file_uploads"
    if not engine.enforced(pol, "VIOL_FILE_UPLOAD", "VIOL_FILE_UPLOAD_IN_BODY"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Disallowed file upload content (VIOL_FILE_UPLOAD) violation is "
                             "not enforced.")
    uploads = [p.get("name") for p in (pol.get("parameters") or [])
               if (p.get("valueType") or "").lower() == "user-input" and p.get("dataType") == "file"]
    if not uploads:
        return engine.result(meta, cid, "fail",
                             "The file-upload violation is enforced, but no parameters are configured as File "
                             "Upload, so ASM cannot inspect uploaded file content.",
                             severity="warning", score=2)
    names = ", ".join(str(n) for n in uploads[:10]) + (" …" if len(uploads) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(uploads)} file-upload parameter(s) ({names}) are declared for the enforced "
                         "file-upload violation to inspect.")


def _check_sensitive_param(pol, meta):
    """Sensitive parameters list. Warns when only the default (password) is
    present; passes once application-specific secrets have been added."""
    cid = "sensitive_param"
    sp = pol.get("sensitiveParameters") or []
    only_default = len(sp) <= 1 and (not sp or (sp[0].get("name", "").lower() == "password"))
    if only_default:
        return engine.result(meta, cid, "fail",
                             "Only the default sensitive parameter (password) is configured; application-"
                             "specific password/secret parameters have not been added, so their values can "
                             "appear in clear text in request logs and the event database.",
                             severity="warning", score=2)
    names = ", ".join(str(p.get("name")) for p in sp[:10]) + (" …" if len(sp) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(sp)} sensitive parameter(s) ({names}) are masked in logs.")


def _check_icap(pol, meta):
    """Antivirus (ICAP) upload inspection. Only meaningful when the Virus Detected
    (VIOL_VIRUS) violation is enforced."""
    cid = "icap"
    if not engine.enforced(pol, "VIOL_VIRUS"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Virus detected (VIOL_VIRUS) violation is not enforced.")
    if (pol.get("antivirus") or {}).get("inspectHttpUploads") is True:
        return engine.result(meta, cid, "pass",
                             "Antivirus (ICAP) inspection of HTTP uploads is enabled on the policy.")
    return engine.result(meta, cid, "fail",
                         "Antivirus (ICAP) inspection is disabled on the policy, so uploaded files are not "
                         "scanned for malware.",
                         severity="warning", score=2)


def _check_icap_server(pol, meta):
    """ICAP antivirus server. The ICAP server is a device-level (system) setting
    and is not included in the policy export, so it cannot be assessed here."""
    cid = "icap_server"
    if not engine.enforced(pol, "VIOL_VIRUS"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Virus detected (VIOL_VIRUS) violation is not enforced.")
    if (pol.get("antivirus") or {}).get("inspectHttpUploads") is True:
        return engine.result(meta, cid, "na",
                             "Antivirus inspection is enabled, which requires a linked ICAP server. The ICAP "
                             "server is a device-level setting not present in the policy export — verify a "
                             "server is configured under Integrated Services > Anti-Virus Protection.")
    return engine.result(meta, cid, "na",
                         "Antivirus inspection is disabled on the policy (see the icap check); the ICAP "
                         "server is a device-level setting not present in the policy export.")


def _check_server_technologies(pol, meta):
    """Server Technologies configured — always recommended so ASM applies the
    matching signature sets."""
    cid = "server_technologies"
    st = pol.get("serverTechnologies") or []
    if not st:
        return engine.result(meta, cid, "fail",
                             "No Server Technologies are configured on the policy, so ASM cannot auto-apply "
                             "the signature sets most relevant to the application's stack.",
                             severity="warning", score=0.5)
    return engine.result(meta, cid, "pass",
                         f"{len(st)} server technology/technologies are configured to focus signatures.")


def _check_trusted_ips(pol, meta):
    """Trusted IPs (IP Address Exceptions marked trusted for Policy Builder)
    accelerate trusted learning. Informational."""
    cid = "trusted_ips"
    tips = pol.get("trustedIps") or []
    # An exception only speeds trusted learning when it is marked PB-trusted;
    # fall back to counting all entries if the flag isn't present.
    trusted = [t for t in tips if (t.get("policyBuilderTrusted") is True)] or \
        ([t for t in tips if "policyBuilderTrusted" not in t] if tips else [])
    if not trusted:
        return engine.result(meta, cid, "fail",
                             "No trusted IPs are configured on the policy. Internal/QA traffic is treated "
                             "like any other, which can slow trusted learning.",
                             severity="info", score=0)
    return engine.result(meta, cid, "pass",
                         f"{len(trusted)} trusted IP(s) are configured for faster policy building.")


def _check_learning_mode(pol, meta):
    """Policy Builder learning mode — Manual keeps suggestions out of enforcement
    until reviewed. Informational."""
    cid = "learningMode"
    lm = (pol.get("policyBuilder") or {}).get("learningMode") or ""
    if lm.lower() == "manual":
        return engine.result(meta, cid, "pass",
                             "Policy Builder learning mode is Manual, so suggestions are not applied "
                             "automatically.")
    return engine.result(meta, cid, "fail",
                         f"The Policy Builder learning mode is set to {lm or 'Automatic'}. In Automatic mode "
                         "learned entities are enforced without review, so noisy or attacker-influenced "
                         "traffic may be baked into the policy.",
                         severity="info", score=0)


def _check_learn_host_names(pol, meta):
    """Learn New Host Names should be enabled so the host list stays current."""
    cid = "learn_host_names"
    val = (pol.get("policyBuilderHeader") or {}).get("valid-host-names")
    enabled = str(val).lower() in ("true", "1", "enabled")
    if enabled:
        return engine.result(meta, cid, "pass", "Learn New Host Names is enabled.")
    return engine.result(meta, cid, "fail",
                         "Learn New Host Names is not enabled under the Headers learning settings, so the "
                         "policy's host list can drift out of date.",
                         severity="warning", score=0.5)


def _check_learn_parameters(pol, meta):
    """Learn New Parameters should be Always when whitelisting parameters."""
    cid = "learnExplicitParameters"
    par = pol.get("policyBuilderParameter") or {}
    v = (par.get("learnExplicitParameters") or par.get("parameterLearningMode") or "").lower()
    if "always" in v:
        return engine.result(meta, cid, "pass",
                             "Parameter learning is set to Always, so all legitimate parameters are learned "
                             "into the allow-list.")
    return engine.result(meta, cid, "fail",
                         f"Parameter learning is set to '{v or 'never'}'. When whitelisting parameters it "
                         "should be Always so the policy adds every legitimate parameter to the allow-list.",
                         severity="warning", score=0.5)


def _check_learn_redirection_domains(pol, meta):
    """Learn redirection domains should NOT be Always (that trusts every observed
    domain). Only meaningful when the redirect violation is enforced."""
    cid = "learnExplicitRedirectionDomains"
    if not engine.enforced(pol, "VIOL_REDIRECT"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal redirect (VIOL_REDIRECT) violation is not enforced.")
    v = ((pol.get("policyBuilderRedirection") or {}).get("learnExplicitRedirectionDomains") or "").lower()
    if v == "always":
        return engine.result(meta, cid, "fail",
                             "Redirection-domain learning is set to Always, so every observed redirect "
                             "target is trusted and added — defeating open-redirect protection.",
                             severity="warning", score=1)
    return engine.result(meta, cid, "pass",
                         f"Redirection-domain learning is set to '{v or 'selective'}', so redirect targets "
                         "are not blindly trusted.")


def _check_redirection_protection(pol, meta):
    """Illegal redirection (open-redirect) protection should be enabled."""
    cid = "redirectionProtectionEnabled"
    enabled = (pol.get("redirectionProtection") or {}).get("redirectionProtectionEnabled")
    if enabled:
        return engine.result(meta, cid, "pass",
                             "Illegal redirection (open-redirect) protection is enabled on the policy.")
    return engine.result(meta, cid, "fail",
                         "Illegal redirection (open-redirect) protection is not enabled on the policy, "
                         "exposing it to open-redirect abuse.",
                         severity="warning", score=1)


def _check_wildcard_domain(pol, meta):
    """Wildcard (*) redirection domain. Only meaningful when the redirect
    violation is enforced: a wildcard trusts every redirect target."""
    cid = "wildcard_domain"
    if not engine.enforced(pol, "VIOL_REDIRECT"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal redirect (VIOL_REDIRECT) violation is not enforced.")
    domains = pol.get("redirectionDomains") or []
    wildcard = any((d.get("domainName") == "*" or d.get("name") == "*") for d in domains)
    if wildcard:
        return engine.result(meta, cid, "fail",
                             "A wildcard (*) redirection domain is configured, which trusts every redirect "
                             "target and prevents redirection protection from enforcing.",
                             severity="warning", score=1)
    if domains:
        return engine.result(meta, cid, "pass",
                             f"{len(domains)} redirection domain(s) are listed with no wildcard.")
    return engine.result(meta, cid, "pass",
                         "No wildcard (*) redirection domain is configured.")


def _check_illegal_static_param(pol, meta):
    """Illegal static parameter value (VIOL_PARAMETER_STATIC_VALUE): static-value
    parameters are a positive hardening feature, so the presence of any passes;
    having none is an informational suggestion."""
    cid = "illegal_static_param"
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — the policy defines no parameters.")
    static = [p.get("name") for p in params if p.get("valueType") == "static-content"]
    if not static:
        return engine.result(meta, cid, "fail",
                             f"None of the {len(params)} parameter(s) are defined with static values. "
                             "Static-value parameters give the tightest enforcement for fields that only "
                             "ever carry a known set of values — consider defining them where applicable.",
                             severity="info", score=0)
    names = ", ".join(str(n) for n in static[:10]) + (" …" if len(static) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(static)} of {len(params)} parameter(s) are defined as static values "
                         f"({names}), so only a fixed set of values is accepted and any other value raises "
                         "the Illegal static parameter value violation.")


def _check_illegal_repeated_param(pol, meta):
    """Illegal repeated parameter name (VIOL_PARAMETER_REPEATED): report how many
    parameters are explicitly configured to allow a repeated name. Info."""
    cid = "illegal_repeated_param"
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — the policy defines no parameters.")
    allowed = [p.get("name") for p in params if p.get("allowRepeatedName") is True]
    if not allowed:
        return engine.result(meta, cid, "fail",
                             f"None of the {len(params)} parameter(s) are explicitly configured to allow "
                             "a repeated name.",
                             severity="info", score=0)
    names = ", ".join(str(n) for n in allowed[:10]) + (" …" if len(allowed) > 10 else "")
    return engine.result(meta, cid, "pass",
                         f"{len(allowed)} of {len(params)} parameter(s) are explicitly configured to allow "
                         f"a repeated name ({names}).")


def _check_null_multipart_param(pol, meta):
    """Null in multi-part parameter value (VIOL_PARAMETER_MULTIPART_NULL_VALUE):
    simply verify the violation is enabled (alarm and/or block)."""
    cid = "null_multipart_param"
    if engine.enforced(pol, "VIOL_PARAMETER_MULTIPART_NULL_VALUE"):
        return engine.result(meta, cid, "pass",
                             "The Null in multi-part parameter value violation is enabled (alarm and/or "
                             "block), so null bytes in multipart parameter values are detected.")
    return engine.result(meta, cid, "fail",
                         "The Null in multi-part parameter value violation is not enabled (neither alarm "
                         "nor block), so null bytes in multipart parameter values are not detected. Enable "
                         "it with alarm and block.",
                         severity="warning", score=2)


def _check_illegal_repeated_header(pol, meta):
    """Illegal repeated header (VIOL_HEADER_REPEATED): simply verify the violation
    is enabled (alarm and/or block)."""
    cid = "illegal_repeated_header"
    if engine.enforced(pol, "VIOL_HEADER_REPEATED"):
        return engine.result(meta, cid, "pass",
                             "The Illegal repeated header violation is enabled (alarm and/or block), so "
                             "requests that repeat a header are detected.")
    return engine.result(meta, cid, "fail",
                         "The Illegal repeated header violation is not enabled (neither alarm nor block), "
                         "so repeated headers are not detected. Enable it with alarm and block.",
                         severity="warning", score=2)


def _check_illegal_base64(pol, meta):
    """Illegal Base64 value (VIOL_PARAMETER_VALUE_BASE64): only does something if
    some parameter has Base64 value checking enabled for it to validate."""
    cid = "illegal_base64"
    if not engine.enforced(pol, "VIOL_PARAMETER_VALUE_BASE64"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal Base64 value (VIOL_PARAMETER_VALUE_BASE64) violation "
                             "is not enforced.")
    params = pol.get("parameters") or []
    b64 = [p for p in params if p.get("isBase64") is True]
    if not b64:
        return engine.result(meta, cid, "fail",
                             "The Illegal Base64 value violation is enforced, but no parameters have "
                             "Base64 value checking enabled, so there is nothing to validate and the "
                             "violation can never trigger. Enable Base64 decoding on the parameters that "
                             "carry Base64-encoded values.",
                             severity="warning", score=2)
    return engine.result(meta, cid, "pass",
                         f"The Illegal Base64 value violation is enforced and {len(b64)} parameter(s) "
                         "have Base64 value checking enabled, so their decoded values are validated.")


def _check_param_signatures(pol, meta):
    """Consolidated param_sig_disabled + param_star_sig_disabled +
    param_sig_overrides. Value types whose content is not signature-scanned the
    same way (ignore/xml/json/dynamic-content/static-content) are not counted as
    'disabled'. The wildcard (*) parameter escalates to error (whole attack
    surface)."""
    cid = "param_signatures"
    params = pol.get("parameters") or []
    if not params:
        return engine.result(meta, cid, "na", "Skipped — no parameters are defined on the policy.")

    def sig_off(p):
        if p.get("attackSignaturesCheck") is not False:
            return False
        return (p.get("valueType") or "").lower() not in _PARAM_SIG_SKIP_VTYPES

    star_off = [p for p in params if p.get("name") == "*" and sig_off(p)]
    off = [p for p in params if p.get("name") != "*" and sig_off(p)]
    overrides = [p for p in params if p.get("signatureOverrides")]
    ov = f" {len(overrides)} parameter(s) also carry per-entity signature overrides." if overrides else ""
    if star_off:
        return engine.result(meta, cid, "fail",
                             "The wildcard (*) parameter has attack-signature checks disabled, so "
                             "signatures are not evaluated for any parameter it matches — effectively the "
                             f"entire parameter attack surface.{ov}",
                             severity="error", score=20)
    if off:
        return engine.result(meta, cid, "fail",
                             f"{len(off)} parameter(s) have attack-signature checks disabled, so signatures "
                             f"are not evaluated on their values.{ov}",
                             severity="warning", score=3)
    if overrides:
        return engine.result(meta, cid, "fail",
                             f"{len(overrides)} parameter(s) have per-entity attack-signature overrides. "
                             "Confirm the overridden (disabled) signatures are intended.",
                             severity="info", score=0)
    return engine.result(meta, cid, "pass",
                         f"All {len(params)} parameter(s) have attack-signature checks enabled with no "
                         "per-entity overrides.")


def _check_param_star_staging(pol, meta):
    """The wildcard (*) parameter in staging. It covers the whole parameter attack
    surface, so it escalates to error. Specific parameters are handled by
    param_staging."""
    cid = "param_star_staging"
    star = [p for p in (pol.get("parameters") or []) if p.get("name") == "*"]
    if not star:
        return engine.result(meta, cid, "na", "Skipped — the policy has no wildcard (*) parameter.")
    if any(p.get("performStaging") for p in star):
        return engine.result(meta, cid, "fail",
                             "The wildcard (*) parameter is in staging, so signatures and checks are not "
                             "enforced for any parameter it matches — effectively the entire parameter "
                             "attack surface.",
                             severity="error", score=20)
    return engine.result(meta, cid, "pass",
                         "The wildcard (*) parameter is actively enforced (not in staging).")


def _check_param_staging(pol, meta):
    """Specific (non-wildcard) parameters in staging. The wildcard (*) parameter
    is handled separately by param_star_staging."""
    cid = "param_staging"
    params = [p for p in (pol.get("parameters") or []) if p.get("name") != "*"]
    if not params:
        return engine.result(meta, cid, "na",
                             "Skipped — the policy defines no specific (non-wildcard) parameters.")
    staged = [p for p in params if p.get("performStaging")]
    if not staged:
        return engine.result(meta, cid, "pass",
                             f"No specific parameters are in staging; all {len(params)} are actively enforced.")
    return engine.result(meta, cid, "fail",
                         f"{len(staged)} of {len(params)} specific parameter(s) are in staging, so their "
                         "signatures and checks are not yet enforced.",
                         severity="warning", score=5,
                         evidence=_ev(p.get("name") for p in staged))


def _check_url_signatures(pol, meta):
    """Consolidated url_sig_disabled + url_star_sig_disabled + url_sig_overrides.
    The wildcard (*) URL escalates to error (covers every URL)."""
    cid = "url_signatures"
    urls = pol.get("urls") or []
    if not urls:
        return engine.result(meta, cid, "na", "Skipped — no URLs are defined on the policy.")
    star_off = [u for u in urls if u.get("name") == "*" and u.get("attackSignaturesCheck") is False]
    off = [u for u in urls if u.get("name") != "*" and u.get("attackSignaturesCheck") is False]
    overrides = [u for u in urls if u.get("signatureOverrides")]
    ov = f" {len(overrides)} URL(s) also carry per-entity signature overrides." if overrides else ""
    if star_off:
        return engine.result(meta, cid, "fail",
                             "The wildcard (*) URL has attack-signature checks disabled, so signatures are "
                             f"not evaluated for any URL it matches.{ov}",
                             severity="error", score=8,
                             evidence=_ev([u.get("name") for u in star_off + overrides]))
    if off:
        return engine.result(meta, cid, "fail",
                             f"{len(off)} URL(s) have attack-signature checks disabled, so signatures are "
                             f"not evaluated on requests to them.{ov}",
                             severity="warning", score=3,
                             evidence=_ev(u.get("name") for u in off))
    if overrides:
        return engine.result(meta, cid, "fail",
                             f"{len(overrides)} URL(s) have per-entity attack-signature overrides. "
                             "Confirm the overridden (disabled) signatures are intended.",
                             severity="info", score=0,
                             evidence=_ev(u.get("name") for u in overrides))
    return engine.result(meta, cid, "pass",
                         f"All {len(urls)} URL(s) have attack-signature checks enabled with no per-entity "
                         "overrides.")


def _check_header_signatures(pol, meta):
    """Consolidated header_sig_disabled + header_sig_overrides. The 'cookie'
    header is skipped (cookies are evaluated by the cookie checks)."""
    cid = "header_signatures"
    headers = [h for h in (pol.get("headers") or [])
               if (h.get("name") or "").lower() != "cookie"]
    if not headers:
        return engine.result(meta, cid, "na", "Skipped — no HTTP headers are defined on the policy.")
    star_off = [h for h in headers if h.get("name") == "*" and h.get("checkSignatures") is False]
    off = [h for h in headers if h.get("name") != "*" and h.get("checkSignatures") is False]
    overrides = [h for h in headers if h.get("signatureOverrides")]
    ov = f" {len(overrides)} header(s) also carry per-entity signature overrides." if overrides else ""
    if star_off:
        return engine.result(meta, cid, "fail",
                             "The wildcard (*) header has attack-signature checks disabled, so signatures "
                             f"are not evaluated for any header it matches.{ov}",
                             severity="warning", score=3,
                             evidence=_ev([h.get("name") for h in star_off + overrides]))
    if off:
        return engine.result(meta, cid, "fail",
                             f"{len(off)} header(s) have attack-signature checks disabled, so signatures "
                             f"are not evaluated on them.{ov}",
                             severity="warning", score=2,
                             evidence=_ev(h.get("name") for h in off))
    if overrides:
        return engine.result(meta, cid, "fail",
                             f"{len(overrides)} header(s) have per-entity attack-signature overrides. "
                             "Confirm the overridden (disabled) signatures are intended.",
                             severity="info", score=0,
                             evidence=_ev(h.get("name") for h in overrides))
    return engine.result(meta, cid, "pass",
                         f"All {len(headers)} header(s) have attack-signature checks enabled with no "
                         "per-entity overrides.")


def _check_cookie_signatures(pol, meta):
    """Consolidated cookie_sig_disabled + cookie_star_sig_disabled +
    cookie_sig_overrides: attack-signature coverage on cookie entities."""
    cid = "cookie_signatures"
    cookies = pol.get("cookies") or []
    if not cookies:
        return engine.result(meta, cid, "na", "Skipped — no cookies are defined on the policy.")
    star_off = [c for c in cookies if c.get("name") == "*" and c.get("attackSignaturesCheck") is False]
    off = [c for c in cookies if c.get("name") != "*" and c.get("attackSignaturesCheck") is False]
    overrides = [c for c in cookies if c.get("signatureOverrides")]
    ov = f" {len(overrides)} cookie(s) also carry per-entity signature overrides." if overrides else ""
    if star_off:
        return engine.result(meta, cid, "fail",
                             "The wildcard (*) cookie has attack-signature checks disabled, so signatures "
                             f"are not evaluated for any cookie it matches.{ov}",
                             severity="warning", score=3,
                             evidence=_ev([c.get("name") for c in star_off + overrides]))
    if off:
        return engine.result(meta, cid, "fail",
                             f"{len(off)} cookie(s) have attack-signature checks disabled, so signatures "
                             f"are not evaluated on them.{ov}",
                             severity="warning", score=2,
                             evidence=_ev(c.get("name") for c in off))
    if overrides:
        return engine.result(meta, cid, "fail",
                             f"{len(overrides)} cookie(s) have per-entity attack-signature overrides. "
                             "Confirm the overridden (disabled) signatures are intended.",
                             severity="info", score=0,
                             evidence=_ev(c.get("name") for c in overrides))
    return engine.result(meta, cid, "pass",
                         f"All {len(cookies)} cookie(s) have attack-signature checks enabled with no "
                         "per-entity overrides.")


def _check_cookie_staging(pol, meta):
    """Consolidated cookie_star_staging + staged_cookies: a staged wildcard (*)
    cookie escalates (covers every cookie it matches)."""
    cid = "cookie_staging"
    cookies = pol.get("cookies") or []
    if not cookies:
        return engine.result(meta, cid, "na", "Skipped — no cookies are defined on the policy.")
    staged = [c for c in cookies if c.get("performStaging")]
    if not staged:
        return engine.result(meta, cid, "pass",
                             f"No cookies are in staging; all {len(cookies)} are actively enforced.")
    ev = _ev(c.get("name") for c in staged)
    if any(c.get("name") == "*" for c in staged):
        return engine.result(meta, cid, "fail",
                             f"The wildcard (*) cookie is in staging, so cookie checks are not enforced "
                             f"for any cookie it matches ({len(staged)} cookie(s) staged in total).",
                             severity="warning", score=4, evidence=ev)
    return engine.result(meta, cid, "fail",
                         f"{len(staged)} of {len(cookies)} cookie(s) are in staging, so their checks are "
                         "not yet enforced.",
                         severity="warning", score=2, evidence=ev)


def _learning_mode_check(pol, meta, cid, mode, setting, noun):
    """Standalone Policy-Builder learning-mode suggestion: report the mode and,
    when it is not 'Always', recommend 'Always' for a comprehensive whitelist."""
    if not mode:
        return engine.result(meta, cid, "na",
                             f"Skipped — the '{setting}' setting is not configured on the policy.")
    pretty = str(mode).capitalize()
    if str(mode).strip().lower() == "always":
        return engine.result(meta, cid, "pass",
                             f"'{setting}' is set to 'Always', so every new {noun} is learned into the "
                             "allow-list.")
    return engine.result(meta, cid, "fail",
                         f"'{setting}' is set to '{pretty}'. For a whitelist of {noun}s, set it to "
                         f"'Always' so every legitimate {noun} is learned into the allow-list.")


def _check_url_learning(pol, meta):
    return _learning_mode_check(pol, meta, "url_learning",
                                (pol.get("policyBuilderUrl") or {}).get("learnExplicitUrls"),
                                "Learn New HTTP URLs", "URL")


def _check_file_type_learning(pol, meta):
    return _learning_mode_check(pol, meta, "file_type_learning",
                                (pol.get("policyBuilderFiletype") or {}).get("learnExplicitFiletypes"),
                                "Learn New File Types", "file type")


def _check_file_type_wildcard(pol, meta):
    """Merged: file_type_star (wildcard present) + file_type_non_wildcard (no allow-list).

    Three postures:
      * allow-list (no wildcard, explicit allowed types)  -> pass
      * block-list only (wildcard + disallowed types)       -> warning
      * wide open (wildcard, nothing blocked / nothing set) -> error
    """
    cid = "file_type_wildcard"
    if not engine.enforced(pol, "VIOL_FILETYPE"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal File Type (VIOL_FILETYPE) violation is not enforced.")
    ft = pol.get("filetypes") or []
    wildcard = any(f.get("name") == "*" for f in ft)
    disallowed = [f for f in ft if (f.get("type") or "").lower() == "disallowed" or f.get("allowed") is False]
    allowed = [f for f in ft if f.get("name") != "*" and f not in disallowed]
    nd = len(disallowed)

    def R(state, msg, **kw):
        return engine.result(meta, cid, state, msg, **kw)

    if wildcard:
        if nd:
            return R("fail",
                     f"No file-type allow-list is in place: a wildcard (*) accepts every extension, so "
                     f"the policy blocks only the {nd} explicitly disallowed file type(s). Any other "
                     "extension is still accepted.",
                     severity="warning", score=2)
        if allowed:
            return R("fail",
                     f"A wildcard (*) file type accepts every extension, so the {len(allowed)} explicit "
                     "file type(s) defined are not enforced as an allow-list — any extension is still "
                     "accepted. Remove the wildcard to enforce the explicit list.")
        return R("fail",
                 "A wildcard (*) file type accepts every extension and no file types are restricted, so "
                 "file-type enforcement is effectively off.")
    if allowed:
        extra = f" ({nd} extension(s) explicitly disallowed)" if nd else ""
        return R("pass",
                 f"{len(allowed)} file type(s) are explicitly allowed with no wildcard, so only known "
                 f"extensions are accepted{extra}.")
    if nd:
        return R("fail",
                 f"No file-type allow-list and no wildcard are defined — only {nd} disallowed file "
                 "type(s) are listed, an unusual configuration that leaves extension handling ambiguous.",
                 severity="warning", score=2)
    return R("fail",
             "The Illegal File Type violation is enforced, but no file types are defined.",
             severity="warning", score=1)


_FT_LENGTH_DIMS = [
    ("URL", "urlLength", "checkUrlLength", "VIOL_URL_LENGTH"),
    ("query string", "queryStringLength", "checkQueryStringLength", "VIOL_QUERY_STRING_LENGTH"),
    ("POST data", "postDataLength", "checkPostDataLength", "VIOL_POST_DATA_LENGTH"),
    ("request", "requestLength", "checkRequestLength", "VIOL_REQUEST_LENGTH"),
]


def _ft_positive(v):
    try:
        return int(v) > 0
    except (TypeError, ValueError):
        return False


def _check_file_type_length_limits(pol, meta):
    """Consolidated: are the 4 file-type length limits (URL/query/POST/request)
    actually backed by a configured limit on some file type, for each enforced
    length violation?"""
    cid = "file_type_length_limits"
    ft = pol.get("filetypes") or []
    enforced = [(label, valk, chk) for (label, valk, chk, viol) in _FT_LENGTH_DIMS
                if engine.enforced(pol, viol)]
    if not enforced:
        return engine.result(meta, cid, "na",
                             "Skipped — none of the file-type length violations (URL, query string, "
                             "POST data, request) are enforced.")

    def limited(f, valk, chk):
        return f.get(chk) is not False and _ft_positive(f.get(valk))

    gaps = [label for (label, valk, chk) in enforced
            if not any(limited(f, valk, chk) for f in ft)]
    if gaps:
        return engine.result(meta, cid, "fail",
                             f"{len(gaps)} of {len(enforced)} enforced length limit(s) are not configured "
                             f"on any file type ({', '.join(gaps)}), so those violations can never trigger.")
    names = ", ".join(label for (label, _, _) in enforced)
    return engine.result(meta, cid, "pass",
                         f"All {len(enforced)} enforced file-type length limit(s) are configured ({names}).")


def _check_url_wildcard(pol, meta):
    """URL allow-list posture (mirrors file_type_wildcard)."""
    cid = "url_wildcard"
    if not engine.enforced(pol, "VIOL_URL"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal URL (VIOL_URL) violation is not enforced.")
    urls = pol.get("urls") or []
    wildcard = any(u.get("name") == "*" for u in urls)
    disallowed = [u for u in urls if (u.get("type") or "").lower() == "disallowed"
                  or u.get("isAllowed") is False or u.get("allowed") is False]
    allowed = [u for u in urls if u.get("name") != "*" and u not in disallowed]
    nd = len(disallowed)

    def R(state, msg, **kw):
        return engine.result(meta, cid, state, msg, **kw)

    if wildcard:
        if nd:
            return R("fail",
                     f"No URL allow-list is in place: a wildcard (*) accepts every URL, so the policy "
                     f"blocks only the {nd} explicitly disallowed URL(s). Any other URL is still accepted.",
                     severity="warning", score=2)
        if allowed:
            return R("fail",
                     f"A wildcard (*) URL accepts every path, so the {len(allowed)} explicit URL(s) "
                     "defined are not enforced as an allow-list — any URL is still accepted. Requests to "
                     "undefined URLs are only checked against the wildcard's attack-signature settings, not "
                     "the per-URL signature configuration intended for the explicit URLs. Remove the "
                     "wildcard to enforce the explicit URL list and their signature checks.",
                     evidence=_ev(u.get("name") for u in allowed))
        return R("fail",
                 "A wildcard (*) URL accepts every path and no URLs are restricted, so URL-level "
                 "enforcement is effectively off and requests are only checked against the wildcard's "
                 "attack-signature settings.")
    if allowed:
        extra = f" ({nd} URL(s) explicitly disallowed)" if nd else ""
        return R("pass",
                 f"{len(allowed)} URL(s) are explicitly allowed with no wildcard, so only known URLs "
                 f"are accepted{extra}.")
    if nd:
        return R("fail",
                 f"No URL allow-list and no wildcard are defined — only {nd} disallowed URL(s) are "
                 "listed, an unusual configuration that leaves URL handling ambiguous.",
                 severity="warning", score=2)
    return R("fail",
             "The Illegal URL violation is enforced, but no URLs are defined.",
             severity="warning", score=1)


def _check_brute_force(pol, meta):
    """Consolidated brute_force + brute_force_login. Uses the enabled flag (from
    <flg_enabled> on XML; presence on declarative JSON) and the login pages it
    needs to function."""
    cid = "brute_force"
    brute = pol.get("brute") or []
    login = pol.get("loginPages") or []
    # An entry is enabled if it says so, or (declarative JSON) just by being present.
    enabled_entries = [e for e in brute if isinstance(e, dict) and e.get("enabled", True)]
    enabled = bool(enabled_entries)
    entry = enabled_entries[0] if enabled_entries else (brute[0] if brute else {})
    if not enabled:
        return engine.result(meta, cid, "fail",
                             "Brute Force protection is disabled, so repeated login attempts are not "
                             "limited — credential-stuffing and password-guessing attacks are neither "
                             "detected nor slowed.",
                             severity="warning", score=3)
    if not login:
        return engine.result(meta, cid, "fail",
                             "Brute Force protection is enabled, but no login pages are defined for it to "
                             "protect, so it has no login URL/credentials to watch and will not trigger.",
                             severity="warning", score=2)
    dets = []
    if entry.get("detectCredentialStuffing"): dets.append("credential stuffing")
    if entry.get("detectDistributedBruteForce"): dets.append("distributed brute force")
    if entry.get("detectSameUser"): dets.append("per-user")
    if entry.get("detectSameIp"): dets.append("per-source-IP")
    extra = f" Active detection: {', '.join(dets)}." if dets else ""
    return engine.result(meta, cid, "pass",
                         f"Brute Force protection is enabled and configured against {len(login)} login "
                         f"page(s).{extra}")


def _check_illegal_host_name(pol, meta):
    """Illegal host name (VIOL_HOSTNAME): enforcing it only does something if the
    policy defines a valid-host-names allow-list to validate the Host header against.
    Migrated from legacy host_names_empty."""
    cid = "illegal_host_name"
    if not engine.enforced(pol, "VIOL_HOSTNAME"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal Host Name (VIOL_HOSTNAME) violation is not enforced.")
    hn = pol.get("hostNames") or []
    if not hn:
        return engine.result(meta, cid, "fail",
                             "The Illegal Host Name violation is enforced, but no valid host names are "
                             "defined, so there is no allow-list to validate the Host header against and "
                             "the violation cannot trigger. Define the host name(s) the application serves.",
                             severity="warning", score=2)
    return engine.result(meta, cid, "pass",
                         f"The Illegal Host Name violation is enforced and {len(hn)} valid host name(s) "
                         "are defined, so requests with an unexpected Host header are rejected.")


def _check_host_name_mismatch(pol, meta):
    """Host name mismatch (VIOL_HOSTNAME_MISMATCH): a request self-consistency
    check (Host header vs request-line host). Low false-positive hardening — it
    should simply be enforced; no supporting config is required."""
    cid = "host_name_mismatch"
    if engine.enforced(pol, "VIOL_HOSTNAME_MISMATCH"):
        return engine.result(meta, cid, "pass",
                             "The Host name mismatch violation is enforced, so requests whose Host header "
                             "disagrees with the host in the request line are rejected — a defense against "
                             "HTTP request smuggling and cache poisoning.")
    return engine.result(meta, cid, "fail",
                         "The Host name mismatch violation is not enforced. It is a low-false-positive "
                         "hardening control that blocks requests where the Host header and the request-line "
                         "host disagree (a request-smuggling / cache-poisoning signal). Enable it with "
                         "alarm and block.",
                         severity="warning", score=2)


def _check_login_url_bypassed(pol, meta):
    """Login URL bypassed (VIOL_LOGIN_URL_BYPASSED): enforcing it only does
    something if Authenticated URLs are defined for login to gate."""
    cid = "login_url_bypassed"
    if not engine.enforced(pol, "VIOL_LOGIN_URL_BYPASSED"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Login URL bypassed (VIOL_LOGIN_URL_BYPASSED) violation is not enforced.")
    auth = (pol.get("loginEnforcement") or {}).get("authenticatedUrls") or []
    if not auth:
        return engine.result(meta, cid, "fail",
                             "The Login URL bypassed violation is enforced, but no Authenticated URLs are "
                             "defined, so there is nothing to gate — the violation can never trigger. Define "
                             "the URLs that require a valid login session.",
                             severity="warning", score=2)
    return engine.result(meta, cid, "pass",
                         f"The Login URL bypassed violation is enforced and {len(auth)} Authenticated "
                         "URL(s) require a valid login session, so direct access that bypasses the login "
                         "page is blocked.")


def _check_login_url_expired(pol, meta):
    """Login URL expired (VIOL_LOGIN_URL_EXPIRED): enforcing it only does
    something if a session expiration time is configured."""
    cid = "login_url_expired"
    if not engine.enforced(pol, "VIOL_LOGIN_URL_EXPIRED"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Login URL expired (VIOL_LOGIN_URL_EXPIRED) violation is not enforced.")
    exp = (pol.get("loginEnforcement") or {}).get("sessionExpirationSeconds")
    if not exp or int(exp) <= 0:
        return engine.result(meta, cid, "fail",
                             "The Login URL expired violation is enforced, but no Session Expiration Time "
                             "is configured, so login sessions never expire and the violation can never "
                             "trigger. Set a session expiration time.",
                             severity="warning", score=2)
    return engine.result(meta, cid, "pass",
                         f"The Login URL expired violation is enforced and login sessions expire after "
                         f"{int(exp)} second(s), so stale sessions are rejected.")


def _check_url_staging(pol, meta):
    """Consolidated url_staging + url_star_staging: staged URLs suppress their
    checks; a staged wildcard (*) escalates to error (whole-site)."""
    cid = "url_staging"
    urls = pol.get("urls") or []
    if not urls:
        return engine.result(meta, cid, "na", "Skipped — no URLs are defined on the policy.")
    staged = [u for u in urls if u.get("performStaging")]
    if not staged:
        return engine.result(meta, cid, "pass",
                             f"No URLs are in staging; all {len(urls)} are actively enforced.")
    ev = _ev(u.get("name") for u in staged)
    if any(u.get("name") == "*" for u in staged):
        return engine.result(meta, cid, "fail",
                             f"The wildcard (*) URL is in staging, so checks — including attack signatures — "
                             f"for every URL it matches are not enforced ({len(staged)} URL(s) staged in total).",
                             severity="error", score=8, evidence=ev)
    return engine.result(meta, cid, "fail",
                         f"{len(staged)} of {len(urls)} URL(s) are in staging, so their checks — including "
                         "attack signatures — are not yet enforced.", evidence=ev)


def _check_file_type_staging(pol, meta):
    cid = "file_type_staging"
    if not engine.enforced(pol, "VIOL_FILETYPE"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal File Type (VIOL_FILETYPE) violation is not enforced.")
    ft = pol.get("filetypes") or []
    if not ft:
        return engine.result(meta, cid, "na", "Skipped — no file types are defined on the policy.")
    staged = [f for f in ft if f.get("performStaging")]
    if staged:
        return engine.result(meta, cid, "fail",
                             f"{len(staged)} of {len(ft)} file type(s) are in staging, so their "
                             "enforcement is not yet active.",
                             evidence=_ev(f.get("name") for f in staged))
    return engine.result(meta, cid, "pass",
                         f"No file types are in staging; all {len(ft)} are actively enforced.")


_RISKY_METHODS = ("TRACE", "TRACK", "CONNECT", "PUT", "DELETE", "PATCH")


def _check_methods(pol, meta):
    """Flag risky HTTP methods in the allowed-methods list (replaces the old
    count-based methods_count + delete_method)."""
    cid = "methods"
    if not engine.enforced(pol, "VIOL_METHOD"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Illegal Method (VIOL_METHOD) violation is not enforced.")
    names = [(m.get("name") or "").upper() for m in (pol.get("methods") or []) if m.get("name")]
    risky = []
    for n in names:
        if n in _RISKY_METHODS and n not in risky:
            risky.append(n)
    if risky:
        return engine.result(meta, cid, "fail",
                             f"Risky HTTP method(s) are allowed: {', '.join(risky)}. "
                             "Remove methods the application does not use.")
    if not names:
        return engine.result(meta, cid, "pass", "No HTTP methods are configured as allowed.")
    return engine.result(meta, cid, "pass",
                         f"Only safe HTTP methods are allowed ({', '.join(names)}).")


def _check_blacklisted_ip(pol, meta):
    cid = "blacklisted_ip"
    if not engine.enforced(pol, "VIOL_BLACKLISTED_IP"):
        return engine.result(meta, cid, "na",
                             "Skipped — the IP is blacklisted (VIOL_BLACKLISTED_IP) violation is not enforced.")
    ips = pol.get("trustedIps") or []
    blacklisted = [i for i in ips if (i.get("blockRequests") or "").strip().lower() == "always"]
    if not blacklisted:
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    return engine.result(meta, cid, "pass",
                         f"{len(blacklisted)} IP address(es) are blacklisted (always blocked).")


def _check_geo_count(pol, meta):
    cid = "geo_count"
    if not engine.enforced(pol, "VIOL_GEOLOCATION"):
        return engine.result(meta, cid, "na",
                             "Skipped — the Access from Disallowed Geolocation (VIOL_GEOLOCATION) "
                             "violation is not enforced.")
    raw = pol.get("raw") or {}
    geos = raw.get("disallowed-geolocations") or raw.get("disallowedGeolocations") or []
    if not geos:
        return engine.result(meta, cid, "fail", meta.get("txt", ""))
    n = len(geos)
    return engine.result(meta, cid, "pass",
                         f"{n} country/countries are on the geolocation block list.")


# Migrated checks: catalog id -> function(pol, meta) -> result
CHECKS = {
    "csrf_unconfigured": _check_csrf,
    "csrf_default_config": _check_csrf_default_config,
    "cookie_rfc_compliant": _check_cookie_rfc_compliant,
    "violation_rating_threat": _check_violation_rating_threat,
    "violation_rating_need_examination": _check_violation_rating_need_examination,
    "asm_cookie_modified": _check_asm_cookie_modified,
    "modified_domain_cookie": _check_modified_domain_cookie,
    "malformed_xml": _check_malformed_xml,
    "malformed_json": _check_malformed_json,
    "malformed_gwt": _check_malformed_gwt,
    "malformed_graphql": _check_malformed_graphql,
    "json_schema": _check_json_schema,
    "json_format": _check_json_format,
    "xml_format": _check_xml_format,
    "xml_schema": _check_xml_schema,
    "plaintext_format": _check_plaintext_format,
    "gwt_format": _check_gwt_format,
    "graphql_format": _check_graphql_format,
    "failed_to_convert_character": _check_failed_to_convert_character,
    "csrf_authentication_expired": _check_csrf_authentication_expired,
    "maximumCookieHeaderLength": _check_cookie_header_length,
    "maximumHttpHeaderLength": _check_http_header_length,
    "ipi_enabled": _check_ipi,
    "data_guard": _check_data_guard,
    "evasions": _check_evasions,
    "http_compliance": _check_http_compliance,
    "accessibleOnlyThroughTheHttpProtocol": _check_cookie_httponly,
    "securedOverHttpsConnection": _check_cookie_secure,
    "insertSameSiteAttribute": _check_cookie_samesite,
    "cookie_signatures": _check_cookie_signatures,
    "cookie_staging": _check_cookie_staging,
    "header_signatures": _check_header_signatures,
    "param_signatures": _check_param_signatures,
    "param_star_staging": _check_param_star_staging,
    "param_staging": _check_param_staging,
    "illegal_base64": _check_illegal_base64,
    "illegal_empty_param": _check_illegal_empty_param,
    "mandatory_param": _check_mandatory_param,
    "illegal_parameter": _check_illegal_parameter,
    "server_side_host": _check_server_side_host,
    "session_awareness": _check_session_awareness,
    "param_location": _check_param_location,
    "param_value_metachars": _check_param_value_metachars,
    "metachar_in_url": _check_metachar_in_url,
    "metachar_in_header": _check_metachar_in_header,
    "metachar_in_param_name": _check_metachar_in_param_name,
    "param_file_uploads": _check_param_file_uploads,
    "sensitive_param": _check_sensitive_param,
    "mandatory_header_missing": _check_mandatory_header_missing,
    "icap": _check_icap,
    "icap_server": _check_icap_server,
    "server_technologies": _check_server_technologies,
    "trusted_ips": _check_trusted_ips,
    "learningMode": _check_learning_mode,
    "learn_host_names": _check_learn_host_names,
    "learnExplicitParameters": _check_learn_parameters,
    "learnExplicitRedirectionDomains": _check_learn_redirection_domains,
    "redirectionProtectionEnabled": _check_redirection_protection,
    "wildcard_domain": _check_wildcard_domain,
    "illegal_static_param": _check_illegal_static_param,
    "illegal_repeated_param": _check_illegal_repeated_param,
    "null_multipart_param": _check_null_multipart_param,
    "illegal_repeated_header": _check_illegal_repeated_header,
    "url_signatures": _check_url_signatures,
    "signature_sets": _check_signature_sets,
    "signature_staging": _check_signature_staging,
    "signatures_disabled": _check_signatures_disabled,
    "signatures_in_staging": _check_signatures_in_staging,
    "threat_campaign": _check_threat_campaign,
    "brute_force": _check_brute_force,
    "illegal_host_name": _check_illegal_host_name,
    "host_name_mismatch": _check_host_name_mismatch,
    "login_url_bypassed": _check_login_url_bypassed,
    "login_url_expired": _check_login_url_expired,
    "url_wildcard": _check_url_wildcard,
    "url_staging": _check_url_staging,
    "url_learning": _check_url_learning,
    "file_type_wildcard": _check_file_type_wildcard,
    "file_type_learning": _check_file_type_learning,
    "file_type_staging": _check_file_type_staging,
    "file_type_length_limits": _check_file_type_length_limits,
    "methods": _check_methods,
    "blacklisted_ip": _check_blacklisted_ip,
    "geo_count": _check_geo_count,
}
