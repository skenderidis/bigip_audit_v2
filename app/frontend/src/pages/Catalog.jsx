import { useEffect, useMemo, useState, Fragment } from 'react'
import { getCatalogV2 } from '../api/auditPolicies'

// Read-only review catalog of migrated analyzer checks. Mirrors the look of the
// old Violation Catalog (Settings): a Name column with one field per row.

const SEV_DOT = { error: '#dc2626', warning: '#f59e0b', info: '#0ea5e9' }

function SevValue({ severity }) {
  return (
    <span className="inline-flex items-center gap-1.5 text-sm text-gray-700">
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: SEV_DOT[severity] || '#9ca3af' }} />
      {severity || '—'}
    </span>
  )
}

export default function Catalog() {
  const [search, setSearch] = useState('')
  const [section, setSection] = useState('all')
  const [checks, setChecks] = useState(null)   // null = loading

  useEffect(() => { getCatalogV2().then(setChecks).catch(() => setChecks([])) }, [])

  const all = checks || []
  const sections = useMemo(
    () => [...new Set(all.map(c => c.section).filter(Boolean))].sort(),
    [all])

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return all
      .filter(c => {
        if (section !== 'all' && (c.section || '') !== section) return false
        if (!q) return true
        return [c.id, c.label, c.violation, c.violation_name, c.section, c.txt, c.risk, c.remediation, c.notes]
          .some(v => v && String(v).toLowerCase().includes(q))
      })
      .sort((a, b) => {
        const sa = (a.section || '').toLowerCase(), sb = (b.section || '').toLowerCase()
        if (sa !== sb) return sa < sb ? -1 : 1
        return (a.id || '') < (b.id || '') ? -1 : 1
      })
  }, [all, search, section])

  return (
    <div className="max-w-[1600px]">
      {/* header */}
      <div className="flex items-start justify-between mb-5">
        <div>
          <h1 className="text-xl font-semibold text-gray-900">Catalog</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Reviewed analyzer checks — per-check severity, score, section, and the condition, security risk and remediation used on the policy page.
          </p>
        </div>
      </div>

      {/* filter card */}
      <div className="rounded-lg border border-gray-200 bg-white p-3 mb-4 flex flex-wrap items-center gap-3">
        <input value={search} onChange={e => setSearch(e.target.value)}
          placeholder="Search name, condition, risk or remediation…"
          className="text-sm border border-gray-200 rounded px-3 py-1.5 w-72" />
        <select value={section} onChange={e => setSection(e.target.value)}
          className="text-sm border border-gray-200 rounded px-2 py-1.5 bg-white">
          <option value="all">All sections</option>
          {sections.map(s => <option key={s} value={s}>{s}</option>)}
        </select>
        <span className="text-xs text-gray-400 ml-auto">{rows.length} {rows.length === 1 ? 'check' : 'checks'}</span>
      </div>

      {/* table */}
      <div className="rounded-lg border border-gray-200 bg-white overflow-hidden">
        {checks === null ? (
          <div className="p-8 text-center text-sm text-gray-400">Loading…</div>
        ) : all.length === 0 ? (
          <div className="p-8 text-center text-sm text-gray-400">No checks yet — they’ll be added here one by one as we review them.</div>
        ) : rows.length === 0 ? (
          <div className="p-8 text-center text-sm text-gray-400">No matches.</div>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-xs text-gray-500 bg-gray-50 border-b border-gray-200">
                <th className="px-3 py-2 font-medium w-1/5">Name</th>
                <th className="px-3 py-2 font-medium w-4/5"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(c => {
                const fieldRows = [
                  { key: 'violation', label: 'Violation', value: c.violation_name ? `${c.violation_name}${c.violation ? ` (${c.violation})` : ''}` : (c.violation || '—') },
                  { key: 'section', label: 'Section', value: c.section || '—' },
                  { key: 'severity', label: 'Severity', value: <SevValue severity={c.severity} /> },
                  { key: 'score', label: 'Score', value: c.score != null ? String(c.score) : '—' },
                  { key: 'condition', label: 'Condition', value: c.txt || '—' },
                  { key: 'risk', label: 'Security risk', value: c.risk || '—' },
                  { key: 'remediation', label: 'Remediation', value: c.remediation || '—' },
                  ...(c.notes ? [{ key: 'notes', label: 'Notes', value: c.notes }] : []),
                ]
                return (
                  <Fragment key={c.id || c.label}>
                    {fieldRows.map((f, i) => (
                      <tr key={f.key} className="align-top">
                        {i === 0 && (
                          <td rowSpan={fieldRows.length}
                            className="w-1/5 px-3 pt-3 align-top border-t border-r border-gray-200">
                            <span className="text-sm font-semibold text-gray-800">{c.label || c.id}</span>
                          </td>
                        )}
                        <td className={`px-3 py-1 ${i === 0 ? 'border-t border-gray-200 pt-3' : ''} ${i === fieldRows.length - 1 ? 'pb-3' : ''}`}>
                          <div className="flex items-start gap-3">
                            <span className="w-28 shrink-0 pt-0.5 text-[10px] uppercase tracking-wide text-gray-400">{f.label}</span>
                            <span className="text-sm leading-relaxed text-gray-700">{f.value}</span>
                          </div>
                        </td>
                      </tr>
                    ))}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        )}
      </div>
    </div>
  )
}
