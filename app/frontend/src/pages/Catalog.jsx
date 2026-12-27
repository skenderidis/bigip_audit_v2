import { useMemo, useState } from 'react'
import { Card, PageHeader } from '../components/ui'
import { CATALOG_CHECKS } from '../data/catalogChecks'

const SEV = {
  error:   { label: 'Error',   dot: '#dc2626', chip: 'bg-rose-50 text-rose-700 ring-1 ring-rose-200' },
  warning: { label: 'Warning', dot: '#f59e0b', chip: 'bg-amber-50 text-amber-700 ring-1 ring-amber-200' },
  info:    { label: 'Info',    dot: '#0ea5e9', chip: 'bg-sky-50 text-sky-700 ring-1 ring-sky-200' },
}

function SevChip({ severity }) {
  const s = SEV[severity] || SEV.info
  return (
    <span className={`inline-flex items-center gap-1.5 rounded px-2 py-0.5 text-[11px] font-semibold ${s.chip}`}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.dot }} />
      {s.label}
    </span>
  )
}

function Field({ label, children }) {
  if (!children) return null
  return (
    <div>
      <div className="mb-1 text-[10px] font-semibold uppercase tracking-wide text-gray-400">{label}</div>
      <div className="text-sm leading-relaxed text-gray-700">{children}</div>
    </div>
  )
}

function CheckCard({ check }) {
  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-center gap-2">
        <span className="text-sm font-semibold text-gray-900">{check.label || check.id}</span>
        {check.id && <code className="rounded bg-gray-100 px-1.5 py-0.5 text-[10px] text-gray-500">{check.id}</code>}
        <span className="flex-1" />
        {check.severity && <SevChip severity={check.severity} />}
        {check.score != null && (
          <span className="rounded bg-gray-100 px-1.5 py-0.5 text-[11px] font-semibold text-gray-600" title="Risk score (catalog weight)">
            score {check.score}
          </span>
        )}
      </div>

      {(check.violationName || check.violation || check.section) && (
        <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-gray-500">
          {(check.violationName || check.violation) && (
            <span>BIG-IP violation: <span className="font-medium text-gray-700">{check.violationName || check.violation}</span>
              {check.violation && check.violationName && <code className="ml-1 text-[10px] text-gray-400">{check.violation}</code>}</span>
          )}
          {check.section && <span>Section: <span className="font-medium text-gray-700">{check.section}</span></span>}
        </div>
      )}

      <div className="mt-3 grid gap-3 md:grid-cols-3">
        <Field label="Condition">{check.condition}</Field>
        <Field label="Security risk">{check.risk}</Field>
        <Field label="Remediation">{check.remediation}</Field>
      </div>

      {check.notes && (
        <div className="mt-3 rounded-lg bg-amber-50 px-3 py-2 text-xs text-amber-800 ring-1 ring-amber-100">
          <span className="font-semibold">Notes: </span>{check.notes}
        </div>
      )}
    </Card>
  )
}

export default function Catalog() {
  const [q, setQ] = useState('')
  const checks = CATALOG_CHECKS

  const filtered = useMemo(() => {
    const t = q.trim().toLowerCase()
    if (!t) return checks
    return checks.filter(c =>
      [c.id, c.label, c.violation, c.violationName, c.section, c.condition, c.risk, c.remediation, c.notes]
        .some(v => v && String(v).toLowerCase().includes(t)))
  }, [checks, q])

  // group by section for scannability
  const groups = useMemo(() => {
    const m = new Map()
    for (const c of filtered) {
      const k = c.section || 'Uncategorized'
      if (!m.has(k)) m.set(k, [])
      m.get(k).push(c)
    }
    return [...m.entries()].sort((a, b) => a[0].localeCompare(b[0]))
  }, [filtered])

  return (
    <div>
      <PageHeader title="Catalog"
        actions={checks.length > 0 && (
          <input value={q} onChange={e => setQ(e.target.value)} placeholder="Search checks…"
            className="w-56 rounded-md border border-gray-200 px-3 py-1.5 text-sm focus:border-gray-400 focus:outline-none" />
        )} />

      <p className="mb-4 text-sm text-gray-500">
        A reviewed catalog of the analyzer checks. {checks.length} check{checks.length === 1 ? '' : 's'} so far.
      </p>

      {checks.length === 0 ? (
        <Card className="p-10 text-center text-sm text-gray-400">
          No checks yet — they’ll be added here one by one as we review them.
        </Card>
      ) : (
        <div className="space-y-6">
          {groups.map(([section, items]) => (
            <div key={section}>
              <div className="mb-2 text-xs font-semibold uppercase tracking-wide text-gray-500">
                {section} <span className="font-normal text-gray-400">({items.length})</span>
              </div>
              <div className="space-y-3">
                {items.map(c => <CheckCard key={c.id || c.label} check={c} />)}
              </div>
            </div>
          ))}
          {filtered.length === 0 && (
            <Card className="p-8 text-center text-sm text-gray-400">No checks match “{q}”.</Card>
          )}
        </div>
      )}
    </div>
  )
}
