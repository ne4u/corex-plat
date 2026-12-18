import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Eye, AlertTriangle, ExternalLink, CheckCheck, ShieldCheck } from 'lucide-react'
import { waf, listeners as listenersApi, getConfigStatus, getErrorDetail } from '../services/api'
import Modal from '../components/Modal'
import { Badge, IconButton } from '../components/ui'

type Mode = 'block' | 'detect'
type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface VpatchPack {
  id: string
  title: string
  summary: string
  cves: string[]
  products: string[]
  severity: Severity
  published: string
  revision: number
  references: string[]
  rule_ids: number[]
  false_positive_notes: string
  enabled: boolean
  mode: Mode
  excluded_listener_ids: number[]
  seen_revision: number | null
  is_new: boolean
  hits_24h: number
  updated_at: string | null
  rules_text?: string
  tests?: { name: string; expect: 'block' | 'pass'; method: string; uri: string; headers?: Record<string, string>; body?: string }[]
}

interface VpatchList {
  packs: VpatchPack[]
  listeners_without_waf: { id: number; name: string }[]
  rule_id_range: [number, number]
}

const severityVariant: Record<Severity, 'error' | 'warning' | 'info' | 'default'> = {
  critical: 'error',
  high: 'warning',
  medium: 'info',
  low: 'default',
}

async function notifyConfigChanged() {
  let unapplied = true
  try {
    unapplied = (await getConfigStatus()).data.unapplied
  } catch {
    // Assume unapplied so the banner still shows.
  }
  window.dispatchEvent(new CustomEvent('config-status-changed', { detail: { unapplied } }))
}

export default function WafVirtualPatches() {
  const { t } = useTranslation(['pages', 'common'])
  const [data, setData] = useState<VpatchList | null>(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [detail, setDetail] = useState<VpatchPack | null>(null)
  const [listenerList, setListenerList] = useState<{ id: number; name: string }[]>([])

  const load = () => {
    waf.vpatches.list()
      .then(r => { setData(r.data); setError('') })
      .catch(err => setError(getErrorDetail(err)))
  }
  useEffect(load, [])

  const replacePack = (p: VpatchPack) =>
    setData(d => d && { ...d, packs: d.packs.map(x => (x.id === p.id ? { ...x, ...p } : x)) })

  const update = async (pack: VpatchPack, change: { enabled?: boolean; mode?: Mode; excluded_listener_ids?: number[] }) => {
    setBusy(true)
    try {
      const r = await waf.vpatches.update(pack.id, change)
      replacePack(r.data)
      if (detail?.id === pack.id) setDetail(d => d && { ...d, ...r.data })
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setBusy(false)
    }
  }

  const enableCriticalDetect = async () => {
    if (!confirm(t('pages:waf.vpatches.bulkConfirm'))) return
    setBusy(true)
    try {
      const r = await waf.vpatches.bulk({ severities: ['critical'], enabled: true, mode: 'detect' })
      setData(r.data)
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setBusy(false)
    }
  }

  const markAllSeen = async () => {
    setBusy(true)
    try {
      await waf.vpatches.seen()
      load()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setBusy(false)
    }
  }

  const openDetail = async (pack: VpatchPack) => {
    setDetail(pack)
    try {
      const [d, l] = await Promise.all([
        waf.vpatches.get(pack.id),
        listenerList.length ? Promise.resolve(null) : listenersApi.list(),
      ])
      setDetail(d.data)
      if (l) setListenerList(l.data)
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const toggleExcluded = (pack: VpatchPack, listenerId: number) => {
    const current = new Set(pack.excluded_listener_ids)
    if (current.has(listenerId)) current.delete(listenerId)
    else current.add(listenerId)
    void update(pack, { excluded_listener_ids: [...current].sort((a, b) => a - b) })
  }

  if (!data) {
    return error
      ? <div className="rounded-lg border border-border bg-card p-6 text-red-400">{error}</div>
      : <div className="rounded-lg border border-border bg-card p-6 text-muted-foreground">{t('pages:waf.vpatches.loading')}</div>
  }

  const newCount = data.packs.filter(p => p.is_new).length
  const enabledCount = data.packs.filter(p => p.enabled).length

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-xl font-bold flex items-center gap-2">
            {t('pages:waf.vpatches.title')}
            {newCount > 0 && <Badge variant="info" size="sm">{t('pages:waf.vpatches.newCount', { n: newCount })}</Badge>}
          </h3>
          <p className="text-sm text-muted-foreground">
            {t('pages:waf.vpatches.intro', { enabled: enabledCount, total: data.packs.length })}
          </p>
        </div>
        <div className="flex items-center gap-2">
          {newCount > 0 && (
            <button type="button" className="btn-secondary" disabled={busy} onClick={markAllSeen}>
              <CheckCheck className="w-4 h-4 inline me-1" />{t('pages:waf.vpatches.markAllSeen')}
            </button>
          )}
          <button type="button" className="btn-primary" disabled={busy} onClick={enableCriticalDetect}>
            <ShieldCheck className="w-4 h-4 inline me-1" />{t('pages:waf.vpatches.enableCriticalDetect')}
          </button>
        </div>
      </div>

      {error && <div className="rounded-lg border border-red-700/50 p-3 text-sm text-red-400">{error}</div>}

      {data.listeners_without_waf.length > 0 && (
        <div className="flex items-start gap-2 rounded-lg border border-amber-700/50 p-3 text-sm text-amber-400">
          <AlertTriangle className="h-4 w-4 mt-0.5 shrink-0" />
          <span>{t('pages:waf.vpatches.listenersWithoutWaf', { names: data.listeners_without_waf.map(l => l.name).join(', ') })}</span>
        </div>
      )}

      <div className="rounded-lg border border-border bg-card shadow-sm overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b border-border text-start text-muted-foreground">
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.cve')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.product')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.severity')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.published')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.revision')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.enabled')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.mode')}</th>
              <th className="p-2 text-start">{t('pages:waf.vpatches.columns.hits')}</th>
              <th className="p-2" />
            </tr>
          </thead>
          <tbody>
            {data.packs.map(p => (
              <tr key={p.id} data-testid={`vpatch-row-${p.id}`} className="border-b border-border last:border-0 align-top">
                <td className="p-2 font-mono text-xs whitespace-nowrap">
                  {p.cves.map(c => <div key={c}>{c}</div>)}
                </td>
                <td className="p-2">
                  <div className="font-medium">{p.title}</div>
                  <div className="text-xs text-muted-foreground line-clamp-2">{p.products.join('; ')}</div>
                </td>
                <td className="p-2"><Badge size="sm" variant={severityVariant[p.severity]}>{t(`pages:waf.vpatches.severity.${p.severity}`)}</Badge></td>
                <td className="p-2 whitespace-nowrap">{p.published}</td>
                <td className="p-2 whitespace-nowrap">
                  r{p.revision}
                  {p.is_new && <Badge size="sm" variant="info" className="ms-1">{t('pages:waf.vpatches.new')}</Badge>}
                </td>
                <td className="p-2">
                  <input
                    type="checkbox"
                    aria-label={t('pages:waf.vpatches.toggleAria', { name: p.title })}
                    checked={p.enabled}
                    disabled={busy}
                    onChange={e => update(p, { enabled: e.target.checked })}
                  />
                </td>
                <td className="p-2">
                  <select
                    className="input py-1"
                    aria-label={t('pages:waf.vpatches.modeAria', { name: p.title })}
                    value={p.mode}
                    disabled={busy}
                    onChange={e => update(p, { mode: e.target.value as Mode })}
                  >
                    <option value="block">{t('pages:waf.vpatches.modes.block')}</option>
                    <option value="detect">{t('pages:waf.vpatches.modes.detect')}</option>
                  </select>
                </td>
                <td className="p-2">{p.hits_24h}</td>
                <td className="p-2">
                  <IconButton icon={Eye} aria-label={t('pages:waf.vpatches.details')} onClick={() => openDetail(p)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <p className="text-xs text-muted-foreground">
        {t('pages:waf.vpatches.footnote', { min: data.rule_id_range[0], max: data.rule_id_range[1] })}
      </p>

      <Modal open={!!detail} onClose={() => setDetail(null)} title={detail ? `${detail.cves.join(', ')}: ${detail.title}` : ''} size="xl">
        {detail && (
          <div className="space-y-4 text-sm max-h-[80vh] overflow-y-auto">
            <p>{detail.summary}</p>
            <div className="flex flex-wrap gap-1">
              <Badge size="sm" variant={severityVariant[detail.severity]}>{t(`pages:waf.vpatches.severity.${detail.severity}`)}</Badge>
              <Badge size="sm">r{detail.revision}</Badge>
              <Badge size="sm">{t('pages:waf.vpatches.ruleIds', { ids: detail.rule_ids.join(', ') })}</Badge>
            </div>
            <div>
              <h4 className="font-semibold">{t('pages:waf.vpatches.products')}</h4>
              <ul className="list-disc ps-5">{detail.products.map(x => <li key={x}>{x}</li>)}</ul>
            </div>
            {detail.false_positive_notes && (
              <div>
                <h4 className="font-semibold">{t('pages:waf.vpatches.falsePositives')}</h4>
                <p className="text-muted-foreground">{detail.false_positive_notes}</p>
              </div>
            )}
            <div>
              <h4 className="font-semibold">{t('pages:waf.vpatches.references')}</h4>
              <ul className="space-y-1">
                {detail.references.map(u => (
                  <li key={u}>
                    <a href={u} target="_blank" rel="noopener noreferrer" className="text-primary hover:underline inline-flex items-center gap-1 break-all">
                      {u} <ExternalLink className="h-3 w-3 shrink-0" />
                    </a>
                  </li>
                ))}
              </ul>
            </div>
            {listenerList.length > 0 && (
              <div>
                <h4 className="font-semibold">{t('pages:waf.vpatches.excludedListeners')}</h4>
                <p className="text-xs text-muted-foreground mb-1">{t('pages:waf.vpatches.excludedHelp')}</p>
                <div className="flex flex-wrap gap-3">
                  {listenerList.map(l => (
                    <label key={l.id} className="flex items-center gap-1">
                      <input
                        type="checkbox"
                        checked={detail.excluded_listener_ids.includes(l.id)}
                        disabled={busy}
                        onChange={() => toggleExcluded(detail, l.id)}
                      />
                      {l.name}
                    </label>
                  ))}
                </div>
              </div>
            )}
            {detail.rules_text && (
              <div>
                <h4 className="font-semibold">{t('pages:waf.vpatches.rules')}</h4>
                <pre className="text-xs bg-background border border-border rounded-lg p-3 overflow-x-auto font-mono text-secondary-foreground">{detail.rules_text}</pre>
              </div>
            )}
            {detail.tests && (
              <div>
                <h4 className="font-semibold">{t('pages:waf.vpatches.tests')}</h4>
                <ul className="space-y-1">
                  {detail.tests.map(tc => (
                    <li key={tc.name} className="flex items-start gap-2">
                      <Badge size="sm" variant={tc.expect === 'block' ? 'error' : 'success'}>
                        {t(`pages:waf.vpatches.expect.${tc.expect}`)}
                      </Badge>
                      <div className="min-w-0">
                        <div>{tc.name}</div>
                        <code className="text-xs text-muted-foreground break-all">{tc.method} {tc.uri}</code>
                      </div>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </div>
        )}
      </Modal>
    </div>
  )
}
