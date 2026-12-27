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


def _evasions(blocking):
    out = []
    for e in blocking.findall("evasion_setting"):
        out.append({
            "description": _txt(e, "description") or e.get("name") or "",
            "enabled": _b(_txt(e, "enabled", _txt(e, "enable", "false"))),
            "learn": _b(_txt(e, "learn", "false")),
        })
    return out


def _http_protocols(blocking):
    out = []
    for e in blocking.findall("http_protocol_compliance_setting"):
        out.append({
            "description": _txt(e, "description") or e.get("name") or "",
            "enabled": _b(_txt(e, "enabled", _txt(e, "enable", "false"))),
            "learn": _b(_txt(e, "learn", "false")),
        })
    return out


def _csrf(root):
    c = root.find("csrf")
    if c is None:
        return {}, []
    prot = {"enabled": _b(_txt(c, "enabled", "false"))}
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
    out = {
        "signatureStaging": _b(_txt(s, "enable_staging", "false")),
        "placeSignaturesInStaging": _b(_txt(s, "place_signatures_in_staging", "false")),
        "attackSignatureFalsePositiveMode": _txt(s, "attack_signature_false_positive_mode"),
        "minimumAccuracyForAutoAddedSignatures": _txt(s, "min_accuracy_for_auto_added_signatures"),
    }
    return {k: v for k, v in out.items() if v is not None}


def _signature_sets(root):
    s = root.find("attack_signatures")
    if s is None:
        return []
    out = []
    for ss in s.findall("signature_set"):
        out.append({
            "name": ss.get("name") or _txt(ss, "name"),
            "alarm": _b(_txt(ss, "alarm", "false")),
            "block": _b(_txt(ss, "block", "false")),
            "learn": _b(_txt(ss, "learn", "false")),
        })
    return out


def _data_guard(root):
    d = root.find("data_guard")
    if d is None:
        return {}
    return {
        "enabled": _b(_txt(d, "enabled", "false")),
        "enforcementMode": _txt(d, "enforcement_mode"),
    }


def _antivirus(root):
    a = root.find("antivirus")
    if a is None:
        return {}
    return {"inspectHttpUploads": _b(_txt(a, "inspect_http_uploads", "false"))}


def _ip_intelligence(root):
    ip = root.find("ip_reputation")
    if ip is None:
        return {}
    return {"enabled": _b(_txt(ip, "enabled", "false"))}


def _redirection(root):
    r = root.find("redirection_protection")
    if r is None:
        return {}
    return {"enabled": _b(_txt(r, "enabled", "false"))}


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
        "data-guard": _data_guard(root),
        "antivirus": _antivirus(root),
        "ip-intelligence": _ip_intelligence(root),
        "redirection-protection": _redirection(root),
        "methods": _methods(root),
        "sensitive-parameters": _sensitive_parameters(root),
        "server-technologies": _simple_list(root, "server_technologies", "server_technology"),
        "cookie-settings": {"maximumCookieHeaderLength": _i(_txt(root.find("cookie_settings"), "maximum_cookie_length"))}
        if root.find("cookie_settings") is not None else {},
        "header-settings": {"maximumHttpHeaderLength": _i(_txt(root.find("header_settings"), "maximum_http_length"))}
        if root.find("header_settings") is not None else {},
    }
    pol.update(_pb(root))
    return {"policy": pol}
