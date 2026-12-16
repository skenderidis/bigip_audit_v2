# Config Quality Checks

This document describes **everything the BIG-IP WAF audit tool evaluates** on an
ASM / Advanced WAF policy. Use it to review current coverage and decide where to add
more.

There are **two layers**:

1. **Config-quality checks** — per-entity rules in
   `app/backend/app/services/analyzer.py`. Each produces a finding with a
   `severity` (info / warning / error) and a `score`, both pulled from the
   **tunable violation catalog** (`app/backend/app/data/violation_list.json`), so a
   user can change them in **Settings**. Scores feed the overall **WAF Score**.
2. **Template coverage** — `compare_to_template()` measures how much of the
   protection a chosen template (Level 1/2/3) intends to block is actually blocked,
   expressed as a **risk %**.

> **Note on values:** the severities/scores below are the current shipped catalog
> values. They are tunable per deployment, so a live device may differ.

## How checks are gated

Many checks only run when a governing violation is active, via two helpers:

- **`_violation_enforced(pol, NAME…)`** — true if the violation is set to **block or
  alarm**, or is listed with no explicit flags (policy default). Absent or
  explicitly-off violations count as *not* enforced.
- **`_violation_blocking(pol, NAME)`** — true only when the violation is set to
  **block** (not merely alarm).

---

## Overview (`check_overview`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `enforcementMode` | Policy is in **transparent** mode (nothing blocks) | **Error** | 100 |
| `caseInsensitive` | Policy is case-sensitive | Info | 0 |
| `brute_force` | Brute Force protection is disabled | Warning | 1 |
| `brute_force_login` | Brute Force enabled but **no Login Pages** configured | Warning | 1 |
| `icap` | Antivirus/ICAP inspection disabled — *only when `VIOL_VIRUS` enforced* | Warning | 2 |
| `icap_server` | No Antivirus server configured — *only when `VIOL_VIRUS` enforced* | Warning | 2 |

## Policy Builder (`check_policy_builder`)

Mostly Info / score 0 best-practice recommendations (each reports the current value), with `learn_host_names` as the one exception.

| Check (key) | Condition |
|---|---|
| `learningMode` | Global learning mode is not **Manual** |
| `learn_host_names` | "Learn New Host Names" (`policy-builder-header.validHostNames`) is not enabled — **always** recommended (**Warning, score 0.5**) |
| `learnExplicitFiletypes` | "Learn New File Types" ≠ **Always** — *only when `VIOL_FILETYPE` is blocking* |
| `learnExplicitUrls` | "Learn New URLs" ≠ **Selective** |
| `learnExplicitParameters` | "Learn New Parameters" ≠ **Selective** |
| `learnExplicitCookies` | "Learn New Cookies" ≠ **Selective** |
| `parameterLearningLevel` | "Parameter Learning Level" ≠ **Global** |
| `parametersIntegerValue` | "Learn Integer Parameter values" is enabled |
| `learnExplicitRedirectionDomains` | "Learn New Redirection Domains" = **Always** — *only when `VIOL_REDIRECT` is blocking* |
| `trusted_loosen_source` | Untrusted "different sources" ≠ 100 |
| `trusted_loosen_hours` | Trusted "min hours between samples" ≠ 0 |
| `untrusted_loosen_hours` | Untrusted "min hours between samples" not in {1 hour, 30 min} |

## Blocking Settings (`check_blocking_settings`)

For every violation that carries block/alarm/learn flags:

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `violation_alarm_block` | Partly active but **both alarm and block off** | Info | 0 |
| `violation_alarm` | **Alarm off** (block on) — acts silently | Info | 0 |
| `violation_block` | **Block off** while alarm on and policy enforcing (skipped in transparent mode) | Info | 0 |
| `violation_learn` | **Learn off** | Info | 0 |

A violation with *all* flags off is treated as an intentional choice and **not** flagged.
`violation_disabled` exists in the catalog but is **not currently emitted** (unused).

These two correlate a blocking-settings violation with the feature config it needs
(`check_data_guard`, `check_csrf`) — each fires only when its violation is **enforced**
(block or alarm):

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `data_guard_unconfigured` | `VIOL_DATA_GUARD` enforced but Data Guard is off, or on with **no** data type/custom pattern selected to mask | Warning | 1 |
| `csrf_unconfigured` | `VIOL_CSRF` enforced but CSRF Protection (`csrf-protection.enabled`) is not on | Warning | 1 |

## Evasions (`check_evasions`) — *only when `VIOL_EVASION` enforced*

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `evasions_disabled` | **Half or more** (but not all) evasion techniques disabled | Info | 0 |
| `all_evasions_disabled` | **All** evasion techniques disabled | **Error** | 5 |

## HTTP Compliance (`check_compliance`) — *only when `VIOL_HTTP_PROTOCOL` enforced*

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `compliance_disabled` | **Half or more** (but not all) HTTP compliance checks disabled | Info | 0 |
| `all_compliance_disabled` | **All** HTTP compliance checks disabled | **Error** | 5 |

## Signature Sets (`check_signature_sets`)

Per signature set attached to the policy:

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `sig_set_block` | Signature set has **blocking** disabled | Info | 0 |
| `sig_set_alarm` | Signature set has **logging/alarm** disabled | Info | 0 |
| `sig_set_learn` | Signature set has **learning** disabled | Info | 0 |

## Signatures (`check_signature_overview`, `check_server_technologies`, `check_threat_campaign`)

Thresholds are based on the **count** of disabled / staged individual signatures.
`server_technologies` and `threat_campaign` are policy-wide (always recommended) and
grouped here under the **Signatures** section since they refine signature coverage.

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `signatureStaging` | Signature staging switch is **off** in blocking settings | Info | 0 |
| `placeSignaturesInStaging` | Signature staging is **on** but "Retain previous rule enforcement and place updated rule in staging" (`placeSignaturesInStaging`) is not — *only when `signatureStaging` is on* | Warning | 0.5 |
| `server_technologies` | **No Server Technologies configured** — always recommended so ASM applies the most relevant signatures | Warning | 0.5 |
| `threat_campaign` | **Threat Campaigns not enabled** (`threat-campaign-settings.isEnabled` ≠ true) — always recommended | Warning | 1 |
| `sig_disabled_low` | 1–9 signatures disabled | Info | 0 |
| `sig_disabled_medium` | 10–29 signatures disabled | Warning | 5 |
| `sig_disabled_high` | 30+ (but not all) disabled | **Error** | 15 |
| `sig_disabled_all` | **All** signatures disabled | **Error** | 100 |
| `sig_staging_low` | 1–9 signatures in staging | Info | 0 |
| `sig_staging_medium` | 10–29 in staging | Warning | 9 |
| `sig_staging_high` | 30+ (but not all) in staging | **Error** | 19 |
| `sig_staging_all` | **All** signatures in staging | **Error** | 100 |

## URLs (`check_urls`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `url_star_staging` | Wildcard `*` URL in staging | **Error** | 8 |
| `url_star_sig_disabled` | Wildcard `*` URL has signatures disabled | **Error** | 8 |
| `url_staging` | Non-wildcard URLs in staging (count reported) | Warning | 3 |
| `url_sig_disabled` | Non-wildcard URLs with signatures disabled (count) | Warning | 3 |
| `url_sig_overrides` | URLs carry signature overrides (count) | Info | 0 |

## Parameters (`check_parameters` + `check_sensitive_parameters`)

Signature checks skip parameters whose `valueType` is `ignore`, `xml`, `json`,
`dynamic-content`, or `static-content`.

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `param_star_staging` | Wildcard `*` parameter in staging | **Error** | 20 |
| `param_star_sig_disabled` | Wildcard `*` parameter has signatures disabled | **Error** | 20 |
| `param_staging` | Non-wildcard parameters in staging (count) | Warning | 5 |
| `param_sig_disabled` | Non-wildcard parameters with signatures disabled (count) | Warning | 3 |
| `param_sig_overrides` | Parameters carry signature overrides (count) | Info | 0 |
| `param_file_uploads` | **`VIOL_FILE_UPLOAD`/`_IN_BODY` enforced** AND no File Upload parameter (`valueType=user-input`, `dataType=file`) | Warning | 2 |
| `param_non_wildcard` | **`VIOL_PARAMETER` enforced** AND the only configured parameter is the wildcard `*` (no explicit parameter) | Warning | 1 |
| `sensitive_param` | Sensitive-parameters list empty or only the default `password` entry | Warning | 2 |

## Headers (`check_headers`, `check_host_names`)

The `cookie` header is skipped. Header-length check needs `VIOL_HEADER_LENGTH` enforced.

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `maximumHttpHeaderLength` | Header length = `any`/0/unset while `VIOL_HEADER_LENGTH` enforced | Warning | 1 |
| `mandatory_header_missing` | `VIOL_MANDATORY_HEADER` enforced but **no header is marked mandatory** | Warning | 1 |
| `host_names_empty` | `VIOL_HOSTNAME` (Illegal Host Name) enforced but **no Host Names** are configured (`host-names` empty) | Warning | 1 |
| `header_sig_disabled` | Headers with signature check disabled (count) | Warning | 1 |
| `header_sig_overrides` | Headers carry signature overrides (count) | Info | 0 |

## Cookies (`check_cookies`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `maximumCookieHeaderLength` | Cookie length = `any`/0/unset while `VIOL_COOKIE_LENGTH` enforced | Warning | 1 |
| `enforced_cookies` | No **enforced** cookies while `VIOL_ASM_COOKIE_MODIFIED` enforced | **Error** | 4 |
| `cookie_star_staging` | Wildcard `*` cookie in staging | Warning | 2 |
| `cookie_star_sig_disabled` | Wildcard `*` cookie has signatures disabled | Warning | 1 |
| `staged_cookies` | Non-wildcard cookies in staging (count) | Warning | 1 |
| `cookie_sig_disabled` | Non-wildcard cookies with signatures disabled (count) | Warning | 1 |
| `cookie_sig_overrides` | Cookies carry signature overrides (count) | Info | 0 |
| `insertSameSiteAttribute` | Cookies with SameSite = none (count) | Info | 0 |
| `securedOverHttpsConnection` | Cookies without the Secure flag (count) | Info | 0 |
| `accessibleOnlyThroughTheHttpProtocol` | Cookies without the HTTPOnly flag (count) | Info | 0 |

## Methods (`check_methods`) — *only when `VIOL_METHOD` enforced*

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `delete_method` | `DELETE` configured as an allowed method | Warning | 1 |
| `methods_count` | More than 6 allowed methods configured | Info | 0 |

## Response Codes (`check_response_codes`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `methods_count` *(reused)* | More than 10 allowed response codes | Info | 0 |

## Trusted IPs (`check_trusted_ips`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `trusted_ips` | No trusted IPs configured | Info | 0 |

## IP Intelligence (`check_ipi`) — *only when `VIOL_MALICIOUS_IP` enforced*

The whole check is now gated on the **"Access from malicious IP address"**
(`VIOL_MALICIOUS_IP`) violation being enforced. If it isn't, IP Intelligence does
nothing, so **none** of these suggestions are produced.

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `ipi_enabled` | IP Intelligence disabled | Warning | 0 |
| `ipi_services_disabled` | Some (not all) IPI categories have blocking off (count) | Info | 0 |
| `all_ipi_services_disabled` | **All** IPI categories have blocking off | **Error** | 5 |

## File Types (`check_file_types`) — *only when `VIOL_FILETYPE` enforced*

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `file_type_star` | A file type named `*` (wildcard) exists | **Error** | 3 |
| `both_file_types` | Policy maintains **both** allowed and disallowed lists | Info | 0 |
| `file_type_staging` | One or more file types in staging (count) | Warning | 0.5 |
| `file_type_non_wildcard` | No explicit (non-wildcard) file type exists — empty list or only `*` | Warning | 1 |

### File Type Lengths

Each file type carries four length limits: `urlLength`, `queryStringLength`,
`postDataLength`, `requestLength`. They are **displayed per file type** in the DOCX
report, and scored by:

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `file_type_no_length` | An **allowed**, non-wildcard file type has **all four** lengths unset/`any`/0 (count reported). Wildcard excluded; `disallowed` types excluded; camelCase and hyphenated keys handled. | Warning | 0.5 |

## Redirection Domains (`check_redirection_domains`)

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `redirectionProtectionEnabled` | Redirection protection not enabled | Warning | 1 |
| `wildcard_domain` | A `*` wildcard redirection domain exists while `VIOL_REDIRECT` enforced | Warning | 1 |

## Geolocation (`check_geolocation`) — *only when `VIOL_GEOLOCATION` enforced*

| Check (key) | Condition | Severity | Score |
|---|---|---|---|
| `geo_count` | No countries configured on the disallowed list | Warning | 1 |

---

## Template coverage & risk score (`compare_to_template`)

Separate from the per-entity checks above. Given a template (Level 1/2/3) that lists
the violations it intends to **block** (`VIOL_* = yes`), each wanted violation is
classified against the policy:

| State | Meaning | Weight |
|---|---|---|
| **covered** | Violation blocks (`block:true`, or listed at policy default) | 0.0 |
| **partial** | Enabled but alarm-only (block off) | 0.5 |
| **missing** | Explicitly off, or absent from the policy entirely | 1.0 |

**`risk = 100 × Σ(weights) / (count of template-wanted violations)`** — the percentage
of intended protection that is absent. Policy-wide transparent mode is deliberately
**excluded** here (it's a config-quality issue reflected in the WAF Score instead).

This is where violations like **"Disallowed file upload content detected"**
(`VIOL_FILE_UPLOAD`) and its `_IN_BODY` sibling are evaluated for coverage — they are
template-wanted at **Level 2 and Level 3**, not at Level 1.

`strengths()` additionally produces positive highlights of what the policy already
gets right, for the report summary.
