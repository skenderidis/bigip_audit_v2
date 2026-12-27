import { useEffect, useMemo, useState, useRef, Fragment } from 'react'
import { getCatalogV2, saveCatalogV2 } from '../api/auditPolicies'

// Editable catalog of migrated analyzer checks. Mirrors the look of the old
// Violation Catalog (Settings): a Name column with one editable field per row.

const SEV_DOT = { error: '#dc2626', warning: '#f59e0b', info: '#0ea5e9' }
const inputCls = 'text-sm border border-gray-200 rounded px-2 py-1 w-full focus:outline-none focus:ring-1 focus:ring-indigo-300'

export default function Catalog() {
  const [search, setSearch] = useState('')
  const [section, setSection] = useState('all')
  const [checks, setChecks] = useState(null)   // null = loading; else { id -> entry }
  const [edits, setEdits] = useState({})         // id -> partial overlay
  const [dirty, setDirty] = useState(new Set())
  const [banner, setBanner] = useState(null)
  const bannerTimer = useRef(null)

  useEffect(() => {
    getCatalogV2()
      .then(list => setChecks(Object.fromEntries(list.map(({ id, ...meta }) => [id, meta]))))
      .catch(() => setChecks({}))
  }, [])
  useEffect(() => () => clearTimeout(bannerTimer.current), [])

  function flash(msg) {
    setBanner(msg)
    clearTimeout(bannerTimer.current)
    bannerTimer.current = setTimeout(() => setBanner(null), 1800)
  }

  const cat = checks || {}
  const val = (id, field) => (edits[id] && field in edits[id]) ? edits[id][field] : (cat[id]?.[field] ?? '')
  const setField = (id, field, value) => {
    setEdits(e => ({ ...e, [id]: { ...e[id], [field]: value } }))
    setDirty(d => new Set(d).add(id))
  }

  async function save(id) {
    const patch = { ...(edits[id] || {}) }
    if ('score' in patch) patch.score = parseFloat(patch.score) || 0
    try {
      const { id: _, ...updated } = await saveCatalogV2(id, patch)
      setChecks(c => ({ ...c, [id]: updated }))
      setEdits(e => { const n = { ...e }; delete n[id]; return n })
      setDirty(d => { const n = new Set(d); n.delete(id); return n })
      flash(`Saved ${updated.label || id}`)
    } catch (err) {
      alert(err.response?.data?.detail || 'Save failed')
    }
  }

  const sections = useMemo(
    () => [...new Set(Object.values(cat).map(e => e.section).filter(Boolean))].sort(),
    [cat])

  const rows = useMemo(() => {
    const q = search.trim().toLowerCase()
    return Object.keys(cat)
      .filter(id => {
        if (section !== 'all' && (val(id, 'section') || '') !== section) return false
        if (!q) return true
        return [id, val(id, 'label'), val(id, 'violation'), val(id, 'violation_name'),
          val(id, 'section'), val(id, 'txt'), val(id, 'risk'), val(id, 'remediation'), val(id, 'notes')]
          .some(v => v && String(v).toLowerCase().includes(q))
      })
      .sort((a, b) => {
        const sa = (val(a, 'section') || '').toLowerCase(), sb = (val(b, 'section') || '').toLowerCase()
        if (sa !== sb) return sa < sb ? -1 : 1
        return a < b ? -1 : 1
      })
  }, [cat, edits, search, section])   // eslint-disable-line react-hooks/exhaustive-deps

  return (
    <div className="w-full">
      {/* header */}
      <div className="flex items-start justify-between mb-5">
        <div>
          <h1 className="text-xl font-semibold text-gray-900">Catalog</h1>
          <p className="text-sm text-gray-500 mt-0.5">
            Migrated analyzer checks — edit each check’s severity, score, section, condition, security risk and remediation used on the policy page.
          </p>
        </div>
        {banner && <span className="text-sm text-emerald-600 font-medium">{banner}</span>}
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
        ) : Object.keys(cat).length === 0 ? (
          <div className="p-8 text-center text-sm text-gray-400">No checks yet — they’ll be added here one by one as we review them.</div>
        ) : rows.length === 0 ? (
          <div className="p-8 text-center text-sm text-gray-400">No matches.</div>
        ) : (
          <table className="w-full text-sm table-fixed">
            <thead>
              <tr className="text-left text-xs text-gray-500 bg-gray-50 border-b border-gray-200">
                <th className="px-3 py-2 font-medium w-72">Name</th>
                <th className="px-3 py-2 font-medium"></th>
              </tr>
            </thead>
            <tbody>
              {rows.map(id => {
                const isDirty = dirty.has(id)
                const fieldRows = [
                  { key: 'violation_name', label: 'Violation name', control: (
                    <input value={val(id, 'violation_name')} onChange={e => setField(id, 'violation_name', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'violation', label: 'Violation code', control: (
                    <input value={val(id, 'violation')} onChange={e => setField(id, 'violation', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'section', label: 'Section', control: (
                    <input value={val(id, 'section')} onChange={e => setField(id, 'section', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'severity', label: 'Severity', control: (
                    <span className="inline-flex items-center gap-2">
                      <span className="h-2 w-2 rounded-full" style={{ background: SEV_DOT[val(id, 'severity')] || '#9ca3af' }} />
                      <select value={val(id, 'severity')} onChange={e => setField(id, 'severity', e.target.value)}
                        className="text-sm border border-gray-200 rounded px-2 py-1 bg-white">
                        <option value="error">error</option>
                        <option value="warning">warning</option>
                        <option value="info">info</option>
                      </select>
                    </span>
                  ) },
                  { key: 'score', label: 'Score', control: (
                    <input type="number" step="0.5" value={val(id, 'score')} onChange={e => setField(id, 'score', e.target.value)}
                      className="text-sm border border-gray-200 rounded px-2 py-1 w-24" />
                  ) },
                  { key: 'txt', label: 'Condition', control: (
                    <textarea rows={2} value={val(id, 'txt')} onChange={e => setField(id, 'txt', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'risk', label: 'Security risk', control: (
                    <textarea rows={2} value={val(id, 'risk')} onChange={e => setField(id, 'risk', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'remediation', label: 'Remediation', control: (
                    <textarea rows={2} value={val(id, 'remediation')} onChange={e => setField(id, 'remediation', e.target.value)} className={inputCls} />
                  ) },
                  { key: 'notes', label: 'Notes', control: (
                    <textarea rows={2} value={val(id, 'notes')} onChange={e => setField(id, 'notes', e.target.value)} className={inputCls} />
                  ) },
                ]
                return (
                  <Fragment key={id}>
                    {fieldRows.map((f, i) => (
                      <tr key={f.key} className="align-top">
                        {i === 0 && (
                          <td rowSpan={fieldRows.length}
                            className="px-3 pt-3 align-top border-t border-r border-gray-200">
                            <input value={val(id, 'label')} onChange={e => setField(id, 'label', e.target.value)}
                              className="text-sm font-semibold text-gray-800 border border-transparent hover:border-gray-200 focus:border-gray-300 rounded px-1 py-0.5 w-full focus:outline-none" />
                            <div className="text-[10px] text-gray-400 mt-1 px-1 font-mono">{id}</div>
                            <button onClick={() => save(id)} disabled={!isDirty}
                              className={`mt-3 text-xs rounded px-3 py-1 ${isDirty ? 'bg-indigo-600 text-white hover:bg-indigo-700' : 'bg-gray-100 text-gray-400 cursor-not-allowed'}`}>
                              {isDirty ? 'Save' : 'Saved'}
                            </button>
                          </td>
                        )}
                        <td className={`px-3 py-1 ${i === 0 ? 'border-t border-gray-200 pt-3' : ''} ${i === fieldRows.length - 1 ? 'pb-3' : ''}`}>
                          <div className="flex items-start gap-3">
                            <span className="w-28 shrink-0 pt-1.5 text-[10px] uppercase tracking-wide text-gray-400">{f.label}</span>
                            <span className="flex-1">{f.control}</span>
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
