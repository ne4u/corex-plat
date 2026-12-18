import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Download, RefreshCw, Trash2 } from 'lucide-react'
import { apiArmor } from '../services/api'

type Msg = { text: string; isError: boolean }

interface PiiRow { class: string; location: string; n: number; unauth: number }
interface Endpoint {
  id: number
  host: string
  method: string
  path: string
  request_count: number
  denied_count: number
  status_counts: Record<string, number>
  auth_counts: Record<string, number>
  pii: PiiRow[]
  state: string
  last_seen: string | null
}
interface Finding {
  id: number
  kind: string
  severity: string
  subject: string
  details: Record<string, unknown>
  status: 'open' | 'ack' | 'resolved'
  ack_note?: string | null
}
interface DiffRow {
  id?: number
  method: string
  path: string
  host?: string
  spec?: string
  reason?: string
  served_2xx?: number
}
interface Diff {
  spec_operations: number
  dormant_ready: boolean
  dormant_days: number
  matched: DiffRow[]
  shadow: DiffRow[]
  zombie: DiffRow[]
  dormant: DiffRow[]
}

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'bg-red-900 text-red-100',
  high: 'bg-orange-900 text-orange-100',
  medium: 'bg-yellow-900 text-yellow-100',
  low: 'bg-blue-900 text-blue-100',
  info: 'bg-zinc-800 text-zinc-200',
}

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']

function errorText(e: unknown, fallback: string): string {
  const detail = (e as { response?: { data?: { detail?: unknown } } })?.response?.data?.detail
  return typeof detail === 'string' && detail ? detail : fallback
}

function MessageLine({ msg }: { msg: Msg | null }) {
  if (!msg) return null
  return <p className={`text-sm ${msg.isError ? 'text-red-400' : 'text-green-400'}`}>{msg.text}</p>
}

// --- Discovery tab: settings + inventory ---

export function DiscoveryTab() {
  const { t } = useTranslation(['pages', 'common'])
  const [cfg, setCfg] = useState<Record<string, any> | null>(null)
  const [items, setItems] = useState<Endpoint[]>([])
  const [total, setTotal] = useState(0)
  const [q, setQ] = useState('')
  const [method, setMethod] = useState('')
  const [msg, setMsg] = useState<Msg | null>(null)
  const [confirmReset, setConfirmReset] = useState(false)

  const loadEndpoints = useCallback((query: string, m: string) => {
    apiArmor.discovery
      .endpoints({ q: query || undefined, method: m || undefined, limit: 200 })
      .then((r) => {
        setItems(r.data.items)
        setTotal(r.data.total)
      })
      .catch(() => setMsg({ text: t('pages:apiArmor.discovery.failedToLoad'), isError: true }))
  }, [t])

  useEffect(() => {
    apiArmor.discovery
      .settings()
      .then((r) => setCfg(r.data))
      .catch(() => setMsg({ text: t('pages:apiArmor.discovery.failedToLoad'), isError: true }))
    loadEndpoints('', '')
  }, [loadEndpoints, t])

  const save = async () => {
    if (!cfg) return
    try {
      const r = await apiArmor.discovery.updateSettings(cfg)
      setCfg(r.data)
      setMsg({ text: t('pages:apiArmor.discovery.saved'), isError: false })
    } catch (e) {
      setMsg({ text: errorText(e, t('pages:apiArmor.discovery.failedToSave')), isError: true })
    }
  }

  const doReset = async () => {
    try {
      await apiArmor.discovery.reset()
      setConfirmReset(false)
      loadEndpoints(q, method)
    } catch (e) {
      setConfirmReset(false)
      setMsg({ text: errorText(e, t('pages:apiArmor.discovery.failedToLoad')), isError: true })
    }
  }

  const toggleState = async (ep: Endpoint) => {
    try {
      await apiArmor.discovery.setEndpointState(ep.id, ep.state === 'ignored' ? 'active' : 'ignored')
      loadEndpoints(q, method)
    } catch {
      /* ignore */
    }
  }

  const set = (key: string, value: unknown) => setCfg((c) => ({ ...(c || {}), [key]: value }))

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4 max-w-4xl">
        <h2 className="text-lg font-semibold">{t('pages:apiArmor.discovery.title')}</h2>
        <p className="text-sm text-muted-foreground">{t('pages:apiArmor.discovery.intro')}</p>
        {cfg && (
          <div className="space-y-3" aria-label={t('pages:apiArmor.discovery.settings')}>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!cfg.enabled} onChange={(e) => set('enabled', e.target.checked)} />
              {t('pages:apiArmor.discovery.enabled')}
            </label>
            <div className="grid grid-cols-2 gap-3 max-w-2xl">
              <label className="text-sm space-y-1">
                <span className="block">{t('pages:apiArmor.discovery.scope')}</span>
                <select className="input w-full" value={cfg.scope} onChange={(e) => set('scope', e.target.value)}>
                  <option value="armor">{t('pages:apiArmor.discovery.scopeArmor')}</option>
                  <option value="all">{t('pages:apiArmor.discovery.scopeAll')}</option>
                </select>
              </label>
              <label className="text-sm space-y-1">
                <span className="block">{t('pages:apiArmor.discovery.sampleRate')}</span>
                <input
                  className="input w-full"
                  type="number"
                  min={0}
                  max={1}
                  step={0.05}
                  value={cfg.pii_sample_rate ?? 0.25}
                  onChange={(e) => set('pii_sample_rate', parseFloat(e.target.value))}
                />
              </label>
              <label className="text-sm space-y-1">
                <span className="block">{t('pages:apiArmor.discovery.retentionDays')}</span>
                <input
                  className="input w-full"
                  type="number"
                  min={1}
                  value={cfg.retention_days ?? 90}
                  onChange={(e) => set('retention_days', parseInt(e.target.value, 10) || 1)}
                />
              </label>
              <label className="text-sm space-y-1">
                <span className="block">{t('pages:apiArmor.discovery.dormantDays')}</span>
                <input
                  className="input w-full"
                  type="number"
                  min={1}
                  value={cfg.dormant_days ?? 30}
                  onChange={(e) => set('dormant_days', parseInt(e.target.value, 10) || 1)}
                />
              </label>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!cfg.pii_request} onChange={(e) => set('pii_request', e.target.checked)} />
              {t('pages:apiArmor.discovery.piiRequest')}
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={!!cfg.pii_response} onChange={(e) => set('pii_response', e.target.checked)} />
              {t('pages:apiArmor.discovery.piiResponse')}
            </label>
            <div className="flex items-center gap-3">
              <button className="btn-primary" onClick={save}>{t('pages:apiArmor.discovery.save')}</button>
              {!confirmReset ? (
                <button className="text-red-400 hover:underline text-xs flex items-center gap-1" onClick={() => setConfirmReset(true)}>
                  <Trash2 className="h-3 w-3" /> {t('pages:apiArmor.discovery.reset')}
                </button>
              ) : (
                <span className="text-xs flex items-center gap-2">
                  <span className="text-muted-foreground">{t('pages:apiArmor.discovery.confirmReset')}</span>
                  <button className="text-red-400 hover:underline" onClick={doReset}>{t('common:yes', 'Yes')}</button>
                  <button className="text-primary hover:underline" onClick={() => setConfirmReset(false)}>{t('common:cancel', 'Cancel')}</button>
                </span>
              )}
            </div>
          </div>
        )}
        <MessageLine msg={msg} />
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center gap-2">
          <input
            className="input"
            placeholder={t('pages:apiArmor.discovery.searchPlaceholder')}
            value={q}
            onChange={(e) => setQ(e.target.value)}
          />
          <select className="input" aria-label={t('pages:apiArmor.discovery.cols.method')} value={method} onChange={(e) => setMethod(e.target.value)}>
            <option value="">{t('pages:apiArmor.discovery.allMethods')}</option>
            {METHODS.map((m) => <option key={m} value={m}>{m}</option>)}
          </select>
          <button className="btn-primary flex items-center gap-1" onClick={() => loadEndpoints(q, method)}>
            <RefreshCw className="h-3 w-3" /> {t('pages:apiArmor.discovery.refresh')}
          </button>
          <span className="text-xs text-muted-foreground ml-auto">{t('pages:apiArmor.discovery.total', { count: total })}</span>
        </div>
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('pages:apiArmor.discovery.noEndpoints')}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left text-xs text-muted-foreground">
                  <th className="py-1 pr-3">{t('pages:apiArmor.discovery.cols.method')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.path')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.host')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.requests')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.denied')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.status')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.auth')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.pii')}</th>
                  <th className="pr-3">{t('pages:apiArmor.discovery.cols.lastSeen')}</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {items.map((ep) => {
                  const piiClasses = Array.from(new Set(ep.pii.map((p) => p.class)))
                  return (
                    <tr key={ep.id} className={`border-t border-subtle ${ep.state === 'ignored' ? 'opacity-50' : ''}`}>
                      <td className="py-1 pr-3 font-mono text-xs">{ep.method}</td>
                      <td className="pr-3 font-mono text-xs">{ep.path}</td>
                      <td className="pr-3 text-xs">{ep.host || '*'}</td>
                      <td className="pr-3">{ep.request_count}</td>
                      <td className="pr-3">{ep.denied_count}</td>
                      <td className="pr-3 text-xs">
                        {Object.entries(ep.status_counts).map(([k, v]) => `${k}:${v}`).join(' ')}
                      </td>
                      <td className="pr-3 text-xs">
                        {Object.entries(ep.auth_counts).map(([k, v]) => `${k}:${v}`).join(' ')}
                      </td>
                      <td className="pr-3 text-xs">{piiClasses.join(', ')}</td>
                      <td className="pr-3 text-xs text-muted-foreground">{ep.last_seen?.replace('T', ' ').slice(0, 19)}</td>
                      <td>
                        <button className="text-primary hover:underline text-xs" onClick={() => toggleState(ep)}>
                          {ep.state === 'ignored' ? t('pages:apiArmor.discovery.unignore') : t('pages:apiArmor.discovery.ignore')}
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

// --- Posture tab: spec diff + findings ---

const BUCKETS: Array<keyof Pick<Diff, 'matched' | 'shadow' | 'zombie' | 'dormant'>> = ['shadow', 'zombie', 'dormant', 'matched']
const STATUS_FILTERS = ['open', 'ack', 'resolved', ''] as const

function downloadJson(name: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = name
  a.click()
  URL.revokeObjectURL(url)
}

export function PostureTab() {
  const { t } = useTranslation(['pages', 'common'])
  const [diff, setDiff] = useState<Diff | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [counts, setCounts] = useState<Record<string, number>>({})
  const [status, setStatus] = useState<string>('open')
  const [msg, setMsg] = useState<Msg | null>(null)
  const [expanded, setExpanded] = useState<string | null>('shadow')

  const loadFindings = useCallback((st: string) => {
    apiArmor.discovery
      .findings({ status: st || undefined })
      .then((r) => {
        setFindings(r.data.items)
        setCounts(r.data.open_by_severity || {})
      })
      .catch(() => setMsg({ text: t('pages:apiArmor.posture.failedToLoad'), isError: true }))
  }, [t])

  const loadAll = useCallback((st: string) => {
    apiArmor.discovery
      .diff()
      .then((r) => setDiff(r.data))
      .catch(() => setMsg({ text: t('pages:apiArmor.posture.failedToLoad'), isError: true }))
    loadFindings(st)
  }, [loadFindings, t])

  useEffect(() => { loadAll('open') }, [loadAll])

  const runAnalysis = async () => {
    try {
      await apiArmor.discovery.analyze()
      setMsg({ text: t('pages:apiArmor.posture.analysisDone'), isError: false })
      loadAll(status)
    } catch (e) {
      setMsg({ text: errorText(e, t('pages:apiArmor.posture.failedToLoad')), isError: true })
    }
  }

  const exportSkeleton = async () => {
    try {
      const r = await apiArmor.discovery.openapiSkeleton('shadow')
      downloadJson('discovered-api.openapi.json', r.data)
    } catch {
      setMsg({ text: t('pages:apiArmor.posture.exportFailed'), isError: true })
    }
  }

  const ack = async (f: Finding, next: 'ack' | 'open') => {
    try {
      await apiArmor.discovery.ackFinding(f.id, { status: next })
      loadFindings(status)
    } catch (e) {
      setMsg({ text: errorText(e, t('pages:apiArmor.posture.ackFailed')), isError: true })
    }
  }

  const changeStatus = (st: string) => {
    setStatus(st)
    loadFindings(st)
  }

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-lg font-semibold">{t('pages:apiArmor.posture.title')}</h2>
          <div className="ml-auto flex items-center gap-3">
            <button className="btn-primary flex items-center gap-1" onClick={runAnalysis}>
              <RefreshCw className="h-3 w-3" /> {t('pages:apiArmor.posture.runAnalysis')}
            </button>
            <button className="text-primary hover:underline text-xs flex items-center gap-1" onClick={exportSkeleton}>
              <Download className="h-3 w-3" /> {t('pages:apiArmor.posture.exportSkeleton')}
            </button>
          </div>
        </div>
        <p className="text-sm text-muted-foreground">{t('pages:apiArmor.posture.intro')}</p>
        <MessageLine msg={msg} />
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <h3 className="font-semibold">{t('pages:apiArmor.posture.diffTitle')}</h3>
        {diff && diff.spec_operations === 0 && (
          <p className="text-sm text-muted-foreground">{t('pages:apiArmor.posture.noSpecs')}</p>
        )}
        {diff && !diff.dormant_ready && diff.spec_operations > 0 && (
          <p className="text-xs text-muted-foreground">{t('pages:apiArmor.posture.dormantNotReady', { days: diff.dormant_days })}</p>
        )}
        {diff && (
          <div className="grid grid-cols-4 gap-2">
            {BUCKETS.map((b) => (
              <button
                key={b}
                onClick={() => setExpanded(expanded === b ? null : b)}
                className={`border rounded p-3 text-left ${expanded === b ? 'border-primary' : 'border-subtle'}`}
              >
                <div className="text-2xl font-semibold">{diff[b].length}</div>
                <div className="text-xs text-muted-foreground">{t(`pages:apiArmor.posture.buckets.${b}`)}</div>
              </button>
            ))}
          </div>
        )}
        {diff && expanded && (
          <ul className="text-sm space-y-1">
            {diff[expanded as 'shadow'].map((row, i) => (
              <li key={`${row.method}-${row.path}-${i}`} className="font-mono text-xs flex gap-2">
                <span className="w-14">{row.method}</span>
                <span>{row.path}</span>
                {row.host && <span className="text-muted-foreground">{row.host}</span>}
                {row.reason && <span className="text-yellow-400">{row.reason}</span>}
                {row.spec && <span className="text-muted-foreground">{row.spec}</span>}
              </li>
            ))}
          </ul>
        )}
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
        <div className="flex flex-wrap items-center gap-3">
          <h3 className="font-semibold">{t('pages:apiArmor.posture.findingsTitle')}</h3>
          {Object.entries(counts).map(([sev, n]) => (
            <span key={sev} className={`text-xs px-2 py-0.5 rounded ${SEVERITY_STYLE[sev] || SEVERITY_STYLE.info}`}>
              {t(`pages:apiArmor.posture.severity.${sev}`)} {n}
            </span>
          ))}
          <label className="ml-auto text-xs flex items-center gap-2">
            {t('pages:apiArmor.posture.statusFilter')}
            <select className="input" value={status} onChange={(e) => changeStatus(e.target.value)}>
              {STATUS_FILTERS.map((s) => (
                <option key={s || 'all'} value={s}>
                  {s === 'open' ? t('pages:apiArmor.posture.statusOpen')
                    : s === 'ack' ? t('pages:apiArmor.posture.statusAck')
                    : s === 'resolved' ? t('pages:apiArmor.posture.statusResolved')
                    : t('pages:apiArmor.posture.statusAll')}
                </option>
              ))}
            </select>
          </label>
        </div>
        <div className="space-y-2">
          {findings.map((f) => (
            <div key={f.id} className="border border-subtle rounded p-3">
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <span className={`text-xs px-2 py-0.5 rounded ${SEVERITY_STYLE[f.severity] || SEVERITY_STYLE.info}`}>
                    {t(`pages:apiArmor.posture.severity.${f.severity}`, f.severity)}
                  </span>
                  <span className="text-sm font-medium">{t(`pages:apiArmor.posture.kinds.${f.kind}`, f.kind)}</span>
                  <code className="text-xs">{f.subject}</code>
                </div>
                {f.status === 'open' && (
                  <button className="text-primary hover:underline text-xs flex items-center gap-1" onClick={() => ack(f, 'ack')}>
                    <Check className="h-3 w-3" /> {t('pages:apiArmor.posture.ack')}
                  </button>
                )}
                {f.status === 'ack' && (
                  <button className="text-primary hover:underline text-xs" onClick={() => ack(f, 'open')}>
                    {t('pages:apiArmor.posture.reopen')}
                  </button>
                )}
              </div>
              <div className="text-xs text-muted-foreground mt-1 font-mono break-all">
                {Object.entries(f.details || {})
                  .filter(([, v]) => typeof v !== 'object')
                  .map(([k, v]) => `${k}=${String(v)}`)
                  .join('  ')}
              </div>
            </div>
          ))}
          {findings.length === 0 && <p className="text-sm text-muted-foreground">{t('pages:apiArmor.posture.noFindings')}</p>}
        </div>
      </div>
    </div>
  )
}
