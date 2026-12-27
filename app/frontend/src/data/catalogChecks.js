// Catalog of analyzer checks — reviewed and curated one by one.
//
// This list starts empty. Add one object per check as it is reviewed. Keep the
// field shape below so the Catalog page renders every entry consistently.
//
// Entry shape:
// {
//   id:            'file_type_non_wildcard',   // analyzer control key (catalog key)
//   label:         'Wildcard file types',      // short human title
//   violation:     'VIOL_FILETYPE',            // BIG-IP violation code, or null
//   violationName: 'Illegal file type',        // BIG-IP GUI display name, or ''
//   section:       'File Types',               // grouping / area
//   severity:      'warning',                  // 'error' | 'warning' | 'info'
//   score:         1,                          // risk weight from the catalog
//   condition:     'What the check looks at and when it fires.',
//   risk:          'Security risk if this is misconfigured.',
//   remediation:   'How to fix / configure it correctly.',
//   notes:         '',                         // review notes (optional)
// }

export const CATALOG_CHECKS = [
  {
    id: 'csrf_unconfigured',
    label: 'CSRF protection',
    violation: 'VIOL_CSRF',
    violationName: 'CSRF attack detected',
    section: 'Blocking Settings',
    severity: 'warning',
    score: 1,
    condition: 'The CSRF violation is enforced, but CSRF Protection is not enabled on the policy, so no anti-CSRF tokens are issued or validated.',
    risk: 'Authenticated users can be tricked into submitting forged state-changing requests (CSRF), letting an attacker perform actions on their behalf such as changing credentials, email or submitting transactions.',
    remediation: 'Enable CSRF Protection under Security > Application Security > CSRF Protection, define the URLs to protect and the token/expiration settings, and confirm the CSRF violation stays enforced.',
    notes: '',
  },
]

// Ids of checks migrated to the new Catalog — the old Violation Catalog
// (Settings) marks these red so we can track what's been moved over.
export const MIGRATED_CHECK_IDS = new Set(CATALOG_CHECKS.map(c => c.id))
