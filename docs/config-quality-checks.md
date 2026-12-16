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

### Related File-Types check (lives under "Policy Builder", not "File Types")

| Check (key) | Condition | Severity | Score | Message |
|---|---|---|---|---|
| **Learn New File Types** (`learnExplicitFiletypes`) | Only when `VIOL_FILETYPE` is **blocking**, and the learning mode isn't `Always` | Info | 0 | "We recommend that you configure (Learn New File Types) to (Always)." |
