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
  // ← checks will be added here, one by one
]
