"""Convert an F5 BIG-IP ASM policy XML export into the declarative-policy dict
that the analyzers (legacy + v2) consume.

The XML export (Security > Options > Policy Export) is a verbose, snake_case
representation of the same policy that F5 can also emit as declarative JSON.
This module maps the XML into that declarative shape, so a policy uploaded as
XML is analyzed identically to one uploaded as JSON.

Violations are keyed in the declarative JSON by VIOL_* code; in the XML they
carry a human `name` and an internal `id`. We map name -> VIOL_* using the
legacy analyzer's own _VIOL_NAMES (inverted) plus the few codes only the v2
catalog references. Unmapped violations are still emitted (keyed by id) so the
blocking list is complete; only mapped ones are read by checks.
"""
from __future__ import annotations

import xml.etree.ElementTree as ET

from app.services.analyzer import _VIOL_NAMES

# human violation name -> VIOL_* code (inverted legacy map + v2-only codes)
_NAME_TO_VIOL = {v: k for k, v in _VIOL_NAMES.items()}
_NAME_TO_VIOL.update({
    "Failed to convert character": "VIOL_ENCODING",
    "Cookie not RFC-compliant": "VIOL_COOKIE_MALFORMED",
    "ASM Cookie Hijacking": "VIOL_ASM_COOKIE_HIJACKING",
    "Modified domain cookie(s)": "VIOL_MODIFIED_DOMAIN_COOKIE",
})


# ---- small helpers ---------------------------------------------------------

def _b(s):
    """XML text -> bool ('true'/'enabled'/'enforcing' are truthy)."""
    return str(s).strip().lower() in ("true", "enabled", "enforcing", "yes", "1")


def _i(s, default=None):
    try:
        return int(str(s).strip())
    except (TypeError, ValueError):
        return default


def _txt(el, tag, default=None):
    """Text of a direct child <tag>, else default."""
    if el is None:
        return default
    c = el.find(tag)
    return c.text if (c is not None and c.text is not None) else default


def _dash(s):
    """'as parameters' -> 'as-parameters' (declarative uses hyphens)."""
    return s.replace(" ", "-").lower() if isinstance(s, str) else s


# ---- section mappers -------------------------------------------------------

def _general(root):
    g = root.find("general")
    out = {
        "trustXff": _b(_txt(root, "trust_xff", "false")),
        "allowedResponseCodes": [c for c in (_i(e.text) for e in root.findall("allowed_response_code")) if c is not None],
    }
    if g is not None:
        out.update({
            "triggerAsmIruleEvent": (_txt(g, "trigger_asm_irule_event") or "").lower() or None,
            "pathParameterHandling": _dash(_txt(g, "path_parameter_handling")),
            "enableEventCorrelation": _b(_txt(g, "enable_correlation", "false")),
            "enforcementReadinessPeriod": _i(_txt(g, "staging_period_in_days")),
            "maskCreditCardNumbersInRequest": _b(_txt(g, "mask_sensitive", "false")),
        })
    return {k: v for k, v in out.items() if v is not None}


def _violations(blocking):
    out = []
    for v in blocking.findall("violation"):
        name = v.get("name", "")
        code = _NAME_TO_VIOL.get(name) or v.get("id") or name
        out.append({
            "name": code,
            "alarm": _b(_txt(v, "alarm", "false")),
            "block": _b(_txt(v, "block", "false")),
            "learn": _b(_txt(v, "learn", "false")),
        })
    return out


def _setting_state(e):
    """Evasion / HTTP-compliance settings encode state as the element's TEXT
    ('enabled'/'disabled'), the name as a @name attribute, and Policy-Builder
    tracking as @policy_builder_tracking — not as child elements."""
    return {
        "description": e.get("name") or _txt(e, "description") or "",
        "enabled": (e.text or "").strip().lower() == "enabled",
        "learn": (e.get("policy_builder_tracking") or "").strip().lower() == "enabled",
    }


def _evasions(blocking):
    return [_setting_state(e) for e in blocking.findall("evasion_setting")]


def _http_protocols(blocking):
    return [_setting_state(e) for e in blocking.findall("http_protocol_compliance_setting")]


def _csrf(root):
    c = root.find("csrf")
    if c is None:
        return {}, []
    exp = _txt(c, "expiration_time_in_seconds")
    if exp is not None:
        exp_val = "disabled" if str(exp).strip().lower() == "disabled" else (_i(exp, exp))
    else:
        exp_val = None
    prot = {"enabled": _b(_txt(c, "enabled", "false"))}
    if exp_val is not None:
        prot["expirationTimeInSeconds"] = exp_val
    prot["sslOnly"] = _b(_txt(c, "ssl_only", "false"))
    urls = []
    for u in c.findall("csrf_url"):
        urls.append({
            "url": _txt(u, "target_pattern"),
            "method": _txt(u, "csrf_url_method"),
            "wildcardOrder": _i(_txt(u, "wildcard_order")),
            "enforcementAction": _txt(u, "csrf_url_enforcement_action"),
            "requiredParameters": _dash(_txt(u, "required_parameters")),
        })
    return prot, urls


def _geolocations(root):
    geo = root.find("geolocation")
    if geo is None:
        return []
    em = geo.find("enforcement_mode")
    if em is None:
        return []
    out = []
    for loc in em.findall("location"):
        cc = _txt(loc, "country_code")
        if cc:
            out.append({"countryCode": cc})
    return out


def _signature_settings(root):
    s = root.find("attack_signatures")
    if s is None:
        return {}
    fp = _txt(s, "attack_signature_false_positive_mode")
    acc = _txt(s, "min_accuracy_for_auto_added_signatures")
    out = {
        "signatureStaging": _b(_txt(s, "enable_staging", "false")),
        "placeSignaturesInStaging": _b(_txt(s, "place_signatures_in_staging", "false")),
        "attackSignatureFalsePositiveMode": _dash(fp) if fp else None,
        "minimumAccuracyForAutoAddedSignatures": acc.lower() if acc else None,
    }
    return {k: v for k, v in out.items() if v is not None}


def _signature_sets(root):
    s = root.find("attack_signatures")
    if s is None:
        return []
    out = []
    for ss in s.findall("signature_set"):
        setel = ss.find("set")
        out.append({
            "name": setel.get("name") if setel is not None else None,
            "alarm": _b(_txt(ss, "alarm", "false")),
            "block": _b(_txt(ss, "block", "false")),
            "learn": _b(_txt(ss, "learn", "false")),
        })
    return out


_DG_MODE = {
    "enforce_all_except_url_list": "ignore-urls-in-list",
    "enforce_only_url_list": "enforce-urls-in-list",
    "enforce_url_list_only": "enforce-urls-in-list",
}


def _data_guard(root):
    d = root.find("data_guard")
    if d is None:
        return {}
    raw_mode = _txt(d, "enforcement_mode")
    out = {
        "enabled": _b(_txt(d, "enabled", "false")),
        "maskData": _b(_txt(d, "mask_data", "false")),
        "creditCardNumbers": _b(_txt(d, "credit_card_numbers", "false")),
        "usSocialSecurityNumbers": _b(_txt(d, "social_security_numbers", "false")),
        "customPatterns": _b(_txt(d, "check_custom_patterns", "false")),
        "enforcementMode": _DG_MODE.get(raw_mode, raw_mode),
    }
    # Enforcement URLs are repeated <enforced_url> children of <data_guard>.
    urls = [(u.text or "").strip() for u in d.findall("enforced_url")]
    urls = [u for u in urls if u]
    if not urls:
        # Fallback: some exports nest the list under a container element.
        for tag in ("url_list", "urls", "enforced_urls"):
            e = d.find(tag)
            if e is not None:
                urls = [(u.get("name") or (u.text or "").strip()) for u in e]
                urls = [u for u in urls if u]
                if urls:
                    break
    if urls:
        out["enforcementUrls"] = urls
    cp = d.find("custom_patterns")
    if cp is not None:
        pats = [(p.get("name") or (p.text or "").strip()) for p in cp]
        pats = [p for p in pats if p]
        if pats:
            out["customPatternsList"] = pats
    return out


def _antivirus(root):
    a = root.find("antivirus")
    if a is None:
        return {}
    return {"inspectHttpUploads": _b(_txt(a, "inspect_http_uploads", "false"))}


def _ip_intelligence(root):
    ip = root.find("ip_reputation")
    if ip is None:
        return {}
    out = {"enabled": _b(_txt(ip, "enabled", "false"))}
    cats = []
    for c in ip.findall("category"):
        cats.append({
            "name": c.get("name") or _txt(c, "name"),
            "alarm": _b(_txt(c, "alarm", "false")),
            "block": _b(_txt(c, "block", "false")),
        })
    if cats:
        out["ipIntelligenceCategories"] = cats
    return out


def _redirection(root):
    r = root.find("redirection_protection")
    if r is None:
        return {}
    return {"redirectionProtectionEnabled": _b(_txt(r, "enabled", "false"))}


def _session_awareness(root):
    """Session Tracking (<session_awareness>). The 'Access from disallowed
    User/Session/IP/Device ID' violation only fires when this is enabled."""
    s = root.find("session_awareness")
    if s is None:
        return {}
    return {"enabled": _b(_txt(s, "enabled", "false"))}


def _ssrf_hosts(root):
    """SSRF protection host list (<ssrf_hosts>/<ssrf_host>): each entry has a host
    pattern and an action (resolve / disallow)."""
    s = root.find("ssrf_hosts")
    if s is None:
        return []
    out = []
    for h in s.findall("ssrf_host"):
        host = _txt(h, "host")
        if not host:
            continue
        out.append({"host": host, "action": (_txt(h, "action") or "").lower()})
    return out


def _whitelist_ips(root):
    """IP Address Exceptions (<whitelist>). Each entry can be marked trusted for
    Policy Builder; that flag is what makes it a 'trusted IP' for learning."""
    out = []
    for w in root.findall("whitelist"):
        ip = _txt(w, "ip_address")
        if not ip:
            continue
        out.append({
            "ipAddress": ip,
            "subnetMask": _txt(w, "subnet_mask"),
            "policyBuilderTrusted": _b(_txt(w, "policy_builder_trusted", "false")),
            "neverLog": _b(_txt(w, "never_log", "false")),
            "neverLearn": _b(_txt(w, "never_learn", "false")),
            "ignoreAnomalies": _b(_txt(w, "ignore_anomalies", "false")),
        })
    return out


def _bf_entry(bf, enabled, url=None):
    return {
        "enabled": enabled,
        "url": url,
        "maximumLoginAttempts": _i(_txt(bf, "maximum_login_attempts")),
        "measurementPeriod": _i(_txt(bf, "measurement_period")),
        "detectCredentialStuffing": _b(_txt(bf, "detect_credentials_stuffing_attack", "false")),
        "detectDistributedBruteForce": _b(_txt(bf, "detect_distributed_brute_force_attack", "false")),
        "detectSameUser": _b(_txt(bf, "detect_login_attempts_from_the_same_user", "false")),
        "detectSameIp": _b(_txt(bf, "detect_login_attempts_from_the_same_ip", "false")),
        "detectSameDevice": _b(_txt(bf, "identify_device", "false")),
        "leakedCredentialsDetection": _b(_txt(bf, "leaked_credentials_detection", "false")),
    }


def _brute_force(root):
    """Map brute-force config. BIG-IP 17.x stores it per login page: a
    <brute_force> block nested under <urls>/<url> means protection is enabled for
    that URL. The legacy global <policy>/<brute_force> block carries <flg_enabled>
    (and is always false in recent exports). Returns one entry per block."""
    entries = []
    urls_el = root.find("urls")
    if urls_el is not None:
        for u in urls_el.findall("url"):
            bf = u.find("brute_force")
            if bf is not None:
                entries.append(_bf_entry(bf, enabled=True, url=u.get("name")))
    g = root.find("brute_force")  # direct child of policy = legacy global block
    if g is not None:
        entries.append(_bf_entry(g, enabled=_b(_txt(g, "flg_enabled", "false"))))
    return entries


def _cookies(root):
    """Cookies are <allowed_modified_cookie> elements (under <headers> in the
    export). Each carries its enforcement mode (enforce/allow), staging state and
    the HttpOnly/Secure/SameSite attributes."""
    out = []
    for h in root.iter("headers"):
        for c in h.findall("allowed_modified_cookie"):
            overrides = [{"signatureId": a.get("sig_id"),
                          "enabled": (a.text or "").strip().lower() != "disabled"}
                         for a in c.findall("attack_signature")]
            out.append({
                "name": c.get("name"),
                "type": c.get("type"),  # explicit / wildcard
                "enforcementType": (_txt(c, "enforcement_mode") or "").lower() or None,
                "performStaging": _b(_txt(c, "in_staging", "false")),
                "accessibleOnlyThroughTheHttpProtocol": _b(_txt(c, "http_only", "false")),
                "securedOverHttpsConnection": _b(_txt(c, "secure", "false")),
                "insertSameSiteAttribute": _txt(c, "same_site_attribute") or None,
                "attackSignaturesCheck": _b(_txt(c, "check_signatures", "true")),
                "signatureOverrides": overrides,
            })
    return out


def _host_names(root):
    """Valid host names (the policy's host allow-list), under <valid_host_names>.
    Children carry the name as a 'name' attribute or element text. (SSRF hosts
    under <ssrf_hosts>/<host> are a different list and are not included here.)"""
    out = []
    for el in root.iter("valid_host_names"):
        for c in list(el):
            name = c.get("name") or (c.text or "").strip()
            if name:
                out.append({
                    "name": name,
                    "includeSubdomains": _b(c.get("include_subdomains", "false")),
                })
    return out


def _login_enforcement(root):
    """Login-enforcement config under <flow_access>: the session <expiration_period>
    (seconds; 0/absent = no expiry) and the <authenticated_url> list (URLs that
    require a valid login session to reach)."""
    out = {"sessionExpirationSeconds": None, "authenticatedUrls": []}
    for fa in root.iter("flow_access"):
        exp = _i(_txt(fa, "expiration_period"))
        if exp is not None:
            out["sessionExpirationSeconds"] = exp
        for au in fa.findall("authenticated_url"):
            out["authenticatedUrls"].append(au.get("url") or (au.text or "").strip())
    return out


def _login_pages(root):
    """Login pages live under <flow_access>/<login_url>, where the URL/method/
    protocol are attributes on <login_url> and the credential params are its
    children. Falls back to a <login_pages>/<login_page> container if present."""
    out = []
    for fa in root.iter("flow_access"):
        for lu in fa.findall("login_url"):
            out.append({
                "name": lu.get("url") or _txt(lu, "url"),
                "url": lu.get("url"),
                "method": lu.get("method"),
                "protocol": lu.get("protocol"),
                "authType": _txt(lu, "auth_type") or None,
                "usernameParameter": _txt(lu, "username_parameter") or None,
                "passwordParameter": _txt(lu, "password_parameter") or None,
            })
    if out:
        return out
    lp = root.find("login_pages")
    if lp is not None:
        for e in lp.findall("login_page"):
            out.append({
                "name": e.get("name") or _txt(e, "name") or _txt(e, "url"),
                "url": _txt(e, "url") or _txt(e, "target_pattern"),
            })
    return out


def _urls(root):
    p = root.find("urls")
    if p is None:
        return []
    out = []
    for u in p.findall("url"):
        overrides = [{"signatureId": a.get("sig_id"),
                      "enabled": (a.text or "").strip().lower() != "disabled"}
                     for a in u.findall("attack_signature")]
        out.append({
            "name": u.get("name"),
            "type": u.get("type"),
            "method": u.get("method"),
            "protocol": (u.get("protocol") or "").lower() or None,
            "isAllowed": _b(_txt(u, "is_allowed", "true")),
            "performStaging": _b(_txt(u, "in_staging", "false")),
            "wildcardOrder": _i(_txt(u, "wildcard_order")),
            "attackSignaturesCheck": _b(_txt(u, "check_attack_signatures", "true")),
            "signatureOverrides": overrides,
        })
    # <urls><disallowed_urls><url .../> are the blocked URLs (block-list).
    dis = p.find("disallowed_urls")
    if dis is not None:
        for u in dis.findall("url"):
            out.append({
                "name": u.get("name"),
                "type": "disallowed",
                "method": u.get("method"),
                "protocol": (u.get("protocol") or "").lower() or None,
                "isAllowed": False,
            })
    return out


def _parameters(root):
    p = root.find("parameters")
    if p is None:
        return []
    out = []
    for e in p.findall("parameter"):
        overrides = [{"signatureId": a.get("sig_id"),
                      "enabled": (a.text or "").strip().lower() != "disabled"}
                     for a in e.findall("attack_signature")]
        out.append({
            "name": e.get("name"),
            "type": e.get("type"),
            "level": _dash(_txt(e, "location")),
            "valueType": _dash(_txt(e, "value_type")),
            "dataType": _dash(_txt(e, "data_type")),
            "mandatory": _b(_txt(e, "is_mandatory", "false")),
            "isBase64": _b(_txt(e, "is_base64", "false")),
            "allowEmptyValue": _b(_txt(e, "allow_empty_value", "false")),
            "allowRepeatedName": _b(_txt(e, "allow_repeated_parameter_name", "false")),
            "checkMetachars": _b(_txt(e, "check_metachars", "true")),
            "metacharOverrides": [{"character": m.get("character"),
                                   "action": (m.text or "").strip().lower()}
                                  for m in e.findall("metachar")],
            "sensitiveParameter": _b(_txt(e, "is_sensitive", "false")),
            "performStaging": _b(_txt(e, "in_staging", "false")),
            "attackSignaturesCheck": _b(_txt(e, "check_attack_signatures", "true")),
            "signatureOverrides": overrides,
        })
    return out


def _filetypes(root):
    p = root.find("file_types")
    if p is None:
        return []
    out = []
    # Direct <file_type> children are the allowed / wildcard entries.
    for e in p.findall("file_type"):
        out.append({
            "name": e.get("name"),
            "type": e.get("type") or "explicit",
            "allowed": True,
            "performStaging": _b(_txt(e, "in_staging", "false")),
            "wildcardOrder": _i(_txt(e, "wildcard_order")),
            "urlLength": _i(_txt(e, "url_length")),
            "requestLength": _i(_txt(e, "request_length")),
            "postDataLength": _i(_txt(e, "post_data_length")),
            "queryStringLength": _i(_txt(e, "query_string_length")),
            "checkUrlLength": _b(_txt(e, "check_url_length", "true")),
            "checkRequestLength": _b(_txt(e, "check_request_length", "true")),
            "checkPostDataLength": _b(_txt(e, "check_post_data_length", "true")),
            "checkQueryStringLength": _b(_txt(e, "check_query_string_length", "true")),
        })
    # <disallowed_file_types><file_type name="..."/> are the blocked extensions.
    dft = p.find("disallowed_file_types")
    if dft is not None:
        for e in dft.findall("file_type"):
            out.append({"name": e.get("name"), "type": "disallowed", "allowed": False})
    return out


def _headers(root):
    # <header> elements are top-level siblings in the export, not under <headers>.
    out = []
    for e in root.findall("header"):
        overrides = [{"signatureId": a.get("sig_id"),
                      "enabled": (a.text or "").strip().lower() != "disabled"}
                     for a in e.findall("attack_signature")]
        out.append({
            "name": e.get("name"),
            "type": e.get("type"),
            "mandatory": _b(_txt(e, "is_mandatory", "false")),
            "checkSignatures": _b(_txt(e, "check_signatures", "true")),
            "base64Decoding": _b(_txt(e, "is_base64", "false")),
            "maskValueInLogs": _b(_txt(e, "mask_value", "false")),
            "allowRepeatedOccurrences": _b(_txt(e, "allow_repeated", "false")),
            "signatureOverrides": overrides,
        })
    return out


def _signatures(root):
    """Per-signature state: the export lists every signature as
    <signature signature_id="..."> with <enabled> and <in_staging>. Count-only
    mapping (no full signature definitions) — enough for the disabled / staging
    coverage checks."""
    out = []
    for s in root.iter("signature"):
        out.append({
            "signatureId": s.get("signature_id"),
            "enabled": _b(_txt(s, "enabled", "true")),
            "performStaging": _b(_txt(s, "in_staging", "false")),
        })
    return out


def _threat_campaign_settings(root):
    t = root.find("threat_campaign_attributes")
    out = {
        "threatCampaignStaging": _b(_txt(t, "enable_staging", "false")) if t is not None else False,
        "threatCampaignEnforcementReadinessPeriod": _i(_txt(t, "staging_period_in_days")) if t is not None else None,
    }
    tcs = list(root.iter("threat_campaign"))
    if tcs:
        enabled = [tc for tc in tcs if _b(tc.findtext("enabled") or "false")]
        active = [tc for tc in enabled if not _b(tc.findtext("in_staging") or "false")]
        out["total"] = len(tcs)
        out["enabledCount"] = len(enabled)
        out["activeCount"] = len(active)
        out["stagingCount"] = len(enabled) - len(active)
        out["isEnabled"] = len(enabled) > 0
    return out


def _simple_list(root, parent, child, name_attr="name"):
    p = root.find(parent)
    if p is None:
        return []
    return [{"name": e.get(name_attr) or _txt(e, name_attr)} for e in p.findall(child)]


def _methods(root):
    m = root.find("methods")
    if m is None:
        return []
    return [{"name": e.get("name"), "actAs": _txt(e, "act_as")} for e in m.findall("method")]


def _sensitive_parameters(root):
    sp = root.find("sensitive_parameters")
    if sp is None:
        return []
    return [{"name": e.text} for e in sp.findall("parameter_name") if e.text]


# ---- policy-builder sub-objects -------------------------------------------

def _pb(root):
    """Map the policy-builder sub-objects used by the learning-mode checks."""
    out = {}
    pb = root.find("policy_builder")
    if pb is not None:
        out["policy-builder"] = {
            "learningMode": (_txt(pb, "learning_mode") or "").lower() or None,
            "enableFullPolicyInspection": _b(_txt(pb, "enable_full_policy_inspection", "false")),
            "learnFromResponses": _b(_txt(pb, "learn_from_responses", "false")),
        }
    pbf = root.find("policy_builder_filetype")
    if pbf is not None:
        out["policy-builder-filetype"] = {
            "learnExplicitFiletypes": (_txt(pbf, "learn_file_types") or "").lower() or None,
            "maximumFiletypes": _i(_txt(pbf, "maximum_file_types")),
        }
    pbu = root.find("policy_builder_url")
    if pbu is not None:
        out["policy-builder-url"] = {
            "learnExplicitUrls": (_txt(pbu, "learn_urls") or "").lower() or None,
            "maximumUrls": _i(_txt(pbu, "maximum_urls")),
        }
    pbp = root.find("policy_builder_parameter")
    if pbp is not None:
        out["policy-builder-parameter"] = {
            "learnExplicitParameters": (_txt(pbp, "learn_parameters") or "").lower() or None,
            "parameterLearningLevel": (_txt(pbp, "parameter_level") or "").lower() or None,
            "maximumParameters": _i(_txt(pbp, "maximum_parameters")),
        }
    pbc = root.find("policy_builder_cookie")
    if pbc is not None:
        out["policy-builder-cookie"] = {
            "learnExplicitCookies": (_txt(pbc, "learn_cookies") or "").lower() or None,
        }
    pbh = root.find("policy_builder_header")
    if pbh is not None:
        out["policy-builder-header"] = {
            "valid-host-names": (_txt(pbh, "valid_host_names") or "").lower() or None,
        }
    pbr = root.find("policy_builder_redirection_protection")
    if pbr is not None:
        out["policy-builder-redirection-protection"] = {
            "learnExplicitRedirectionDomains": (_txt(pbr, "learn_redirection_domains") or "").lower() or None,
        }
    return out


# ---- entry point -----------------------------------------------------------

def xml_to_policy(xml_bytes: bytes) -> dict:
    """Parse an ASM policy XML export and return {"policy": {declarative...}}."""
    root = ET.fromstring(xml_bytes)
    if root.tag != "policy":
        raise ValueError("Not an F5 ASM policy XML export (root <policy> expected)")

    blocking = root.find("blocking")
    csrf_prot, csrf_urls = _csrf(root)

    name = root.get("name") or _txt(root, "policy_version/policy_name") or "uploaded-policy"
    short = name.rsplit("/", 1)[-1]

    pol = {
        "name": short,
        "fullPath": name,
        "description": _txt(root, "description") or "",
        "enforcementMode": (_txt(blocking, "enforcement_mode") if blocking is not None else "") or "",
        "enablePassiveMode": _b(_txt(blocking, "passive_mode", "false")) if blocking is not None else False,
        "caseInsensitive": _b(_txt(root, "case_insensitive", "false")),
        "protocolIndependent": _b(_txt(root, "protocol_free", "false")),
        "general": _general(root),
        "blocking-settings": {
            "violations": _violations(blocking) if blocking is not None else [],
            "evasions": _evasions(blocking) if blocking is not None else [],
            "http-protocols": _http_protocols(blocking) if blocking is not None else [],
        },
        "csrf-protection": csrf_prot,
        "csrf-urls": csrf_urls,
        "disallowed-geolocations": _geolocations(root),
        "signature-settings": _signature_settings(root),
        "signature-sets": _signature_sets(root),
        "signatures": _signatures(root),
        "data-guard": _data_guard(root),
        "antivirus": _antivirus(root),
        "ip-intelligence": _ip_intelligence(root),
        "redirection-protection": _redirection(root),
        "whitelist-ips": _whitelist_ips(root),
        "ssrf-hosts": _ssrf_hosts(root),
        "session-awareness": _session_awareness(root),
        "redirection-protection-domains": [
            {"domainName": (e.text or "").strip() or e.get("name") or ""}
            for e in root.findall("redirection_domain")
            if (e.text or "").strip() or e.get("name")
        ],
        "brute-force-attack-preventions": _brute_force(root),
        "login-pages": _login_pages(root),
        "login-enforcement": _login_enforcement(root),
        "host-names": _host_names(root),
        "cookies": _cookies(root),
        "methods": _methods(root),
        "urls": _urls(root),
        "parameters": _parameters(root),
        "filetypes": _filetypes(root),
        "headers": _headers(root),
        "threat-campaign-settings": _threat_campaign_settings(root),
        "sensitive-parameters": _sensitive_parameters(root),
        "server-technologies": [{"serverTechnologyName": e.get("name") or (e.text or "").strip()}
                                for e in (root.find("server_technologies") or [])],
        "cookie-settings": {"maximumCookieHeaderLength": _i(_txt(root.find("cookie_settings"), "maximum_cookie_length"))}
        if root.find("cookie_settings") is not None else {},
        "header-settings": {"maximumHttpHeaderLength": _i(_txt(root.find("header_settings"), "maximum_http_length"))}
        if root.find("header_settings") is not None else {},
    }
    pol.update(_pb(root))
    return {"policy": pol}
