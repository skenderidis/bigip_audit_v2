# Config Quality Checks

This document describes the configuration-quality checks the BIG-IP WAF audit tool
performs on an ASM / Advanced WAF policy, organized by policy entity.

## File Types

**File Types** is the policy entity that lists allowed/disallowed file extensions
(`html`, `php`, `js`, etc.). The checks below are implemented in
`app/backend/app/services/analyzer.py` (`check_file_types`).

### Precondition

The File Types checks only run **if the `Illegal File Type Extension` violation
(`VIOL_FILETYPE`) is enforced** in the policy. If that violation isn't enforced,
File Types is skipped entirely.

### What we evaluate for File Types

| # | Check (catalog key) | Condition that triggers a finding | Severity | Score | Message |
|---|---|---|---|---|---|
| 1 | **Wildcard present** (`file_type_star`) | A file type named `*` exists | **Error** | 3 | "The File Type wildcard (*) needs to be removed for the Illegal File Type Extension violation to be enforced." |
| 2 | **Both lists maintained** (`both_file_types`) | The policy has **both** `allowed` *and* `disallowed` file types | Info | 0 | "There is no need to maintain both Allowed and Disallowed File Types. Please use only one of them." |
| 3 | **Still in staging** (`file_type_staging`) | One or more file types have `performStaging = true` | **Warning** | 0.5 | "File Type is still on Staging. Length violations will not be applied." (reports the count in staging) |
| 4 | **No explicit file type** (`file_type_non_wildcard`) | No file type exists whose name ≠ `*` (empty list, or only the wildcard) | **Warning** | 1 | "The Illegal File Type violation is enforced but no explicit (non-wildcard) File Type is configured. Add at least one specific File Type." |

### Related File-Types check (lives under "Policy Builder", not "File Types")

| Check (key) | Condition | Severity | Score | Message |
|---|---|---|---|---|
| **Learn New File Types** (`learnExplicitFiletypes`) | Only when `VIOL_FILETYPE` is **blocking**, and the learning mode isn't `Always` | Info | 0 | "We recommend that you configure (Learn New File Types) to (Always)." |

## File Type Lengths

Each File Type entity carries four **length limits**:

| Field (policy key) | Meaning |
|---|---|
| **URL Len** (`urlLength`) | Max URL length allowed for requests of this file type |
| **Query Len** (`queryStringLength`) | Max query-string length |
| **POST Len** (`postDataLength`) | Max POST data length |
| **Request Len** (`requestLength`) | Max total request length |

### What the tool does with them

The four length values are **displayed per file type** in the generated report — in
the DOCX report's "File Types" table, as columns `URL Len`, `Query Len`, `POST Len`,
`Request Len` (`app/backend/app/services/report_docx.py`, "File Types" section:
*"File-type entities and their length limits."*).

They are also **scored** by the analyzer:

| Check (catalog key) | Condition that triggers a finding | Severity | Score | Message |
|---|---|---|---|---|
| **No length limits** (`file_type_no_length`) | An **allowed**, non-wildcard file type has **all four** lengths (`urlLength`, `queryStringLength`, `postDataLength`, `requestLength`) unset / `any` / 0. Fires if **≥1** such file type exists; reports how many are affected. | **Warning** | 0.5 | "One or more allowed File Types have no length limits configured (URL, Query String, POST Data and Request are all unset); length violations will not be applied to them." |

Notes on scope:
- Only **allowed**-type file types are considered — length limits on a `disallowed`
  file type are moot (it's blocked regardless).
- The `*` wildcard entity is **excluded** (it's owned by the File Types rules above).
- Both camelCase (`urlLength`) and hyphenated (`url-length`) key shapes are handled.

## Parameters

Checks on the policy's **Parameters** entity. Implemented in
`app/backend/app/services/analyzer.py` (`check_parameters` and
`check_sensitive_parameters`). The signature-related checks skip parameters whose
`valueType` is `ignore`, `xml`, `json`, `dynamic-content`, or `static-content`
(attack signatures don't apply to those).

### What we evaluate for Parameters

| # | Check (catalog key) | Condition that triggers a finding | Severity | Score | Message |
|---|---|---|---|---|---|
| 1 | **Wildcard in staging** (`param_star_staging`) | The `*` wildcard parameter has `performStaging = true` | **Error** | 20 | "Wildcard (*) Parameter is still on staging." |
| 2 | **Wildcard signatures off** (`param_star_sig_disabled`) | The `*` wildcard parameter has `attackSignaturesCheck = false` | **Error** | 20 | "Wildcard (*) Parameter has the attack signature disabled." |
| 3 | **Parameters in staging** (`param_staging`) | One or more non-wildcard parameters have `performStaging = true` | **Warning** | 5 | "Parameters are still in staging mode which will prevent attack signatures from being enforced." (reports the count) |
| 4 | **Signatures disabled** (`param_sig_disabled`) | One or more non-wildcard parameters have `attackSignaturesCheck = false` | **Warning** | 3 | "Parameters have their attack signatures disabled." (reports the count) |
| 5 | **Signature overrides** (`param_sig_overrides`) | One or more parameters carry `signatureOverrides` | Info | 0 | "Parameters have attack signatures overrides." (reports the count) |
| 6 | **No File Upload parameter** (`param_file_uploads`) | `VIOL_FILE_UPLOAD` (or `VIOL_FILE_UPLOAD_IN_BODY`) is **enforced** AND no parameter is configured as File Upload (`valueType = user-input`, `dataType = file`) | **Warning** | 2 | "No Parameters have been configured as (File Upload). Therefore ASM cannot mitigate (Illegal File Content upload) violations." |
| 7 | **Sensitive parameters** (`sensitive_param`) | The sensitive-parameters list is empty or contains only the default `password` entry | **Warning** | 2 | "There is only the default configuration for the sensitive parameters. Please add all the password related parameters to the list." |

Note on check #6: it is **conditional** on the file-upload violation being enforced —
a policy that doesn't enforce "Disallowed file upload content detected" has nothing
for ASM to inspect, so the finding stays silent in that case.

### Related nuance

The File Types **staging** check ties directly to lengths — its message is:
*"File Type is still on Staging. Length violations will not be applied."* So while a
file type is in staging, these length limits are effectively **not enforced** (that
staging finding is already documented under File Types above).
