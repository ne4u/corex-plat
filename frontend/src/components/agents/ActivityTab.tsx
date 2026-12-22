import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Activity, Link2, RefreshCw, X } from 'lucide-react'
import { agents, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import Modal from '../Modal'
import { Badge } from '../ui'

interface AgentEvent {
  id: number
  captured_at: string | null
  plane: 'http' | 'mcp' | null
  unique_id: string | null
  trace_id: string | null
  identity_id: number | null
  identity_name: string | null
  team_id: number | null
  cred_kind: string | null
  root_subject: string | null
  chain: { sub: string; iid: number | null }[] | null
  target: string | null
  scope: string | null
  decision: string | null
  approval_id: string | null
  budget: Record<string, unknown>[] | null
  status: number | null
  detail: Record<string, unknown> | null
}

const DECISIONS = ['allow', 'deny', 'approval_pending', 'deny:insufficient_scope', 'deny:budget_exceeded'] as const

const decisionVariant = (d: string | null): 'success' | 'error' | 'warning' | 'default' => {
  if (!d) return 'default'
  if (d === 'allow' || d.startsWith('allow')) return 'success'
  if (d.startsWith('approval')) return 'warning'
  return 'error'
}

const chainText = (e: AgentEvent) => (e.chain && e.chain.length ? e.chain.map(a => a.sub).join(' → ') : e.identity_name || e.root_subject || '—')

export default function ActivityTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [rows, setRows] = useState<AgentEvent[]>([])
  const [plane, setPlane] = useState('')
  const [decision, setDecision] = useState('')
  const [traceId, setTraceId] = useState('')
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<AgentEvent | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params: Record<string, unknown> = { limit: 200 }
      if (plane) params.plane = plane
      if (decision) params.decision = decision
      if (traceId) params.trace_id = traceId
      const r = await agents.events.list(params)
      setRows(r.data)
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    } finally { setLoading(false) }
  }, [plane, decision, traceId, t])

  useEffect(() => { void load() }, [load])

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2"><Activity className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.activity.title')}</h2>
          <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.activity.description')}</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <select className="input" value={plane} onChange={e => setPlane(e.target.value)} aria-label={t('pages:agentGovernance.activity.plane')}>
            <option value="">{t('pages:agentGovernance.common.allPlanes')}</option>
            <option value="http">HTTP</option>
            <option value="mcp">MCP</option>
          </select>
          <select className="input" value={decision} onChange={e => setDecision(e.target.value)} aria-label={t('pages:agentGovernance.activity.decision')}>
            <option value="">{t('pages:agentGovernance.activity.allDecisions')}</option>
            {DECISIONS.map(d => <option key={d} value={d}>{t(`pages:agentGovernance.activity.decisions.${d.replace(':', '_')}`)}</option>)}
          </select>
          {traceId && (
            <button className="btn-secondary text-xs flex items-center gap-1" onClick={() => setTraceId('')}>
              <Link2 className="h-3 w-3" /> <code>{traceId.slice(0, 12)}…</code> <X className="h-3 w-3" />
            </button>
          )}
          <button className="btn-secondary flex items-center gap-1" onClick={() => void load()}><RefreshCw className="h-4 w-4" /> {t('common:actions.refresh')}</button>
        </div>
      </div>

      {error && <p className="text-sm text-red-400" role="alert">{error}</p>}

      <div className="card overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-muted-foreground border-b border-border">
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.time')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.principal')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.target')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.scope')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.decision')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.activity.trace')}</th>
            </tr>
          </thead>
          <tbody>
            {loading && rows.length === 0 && <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t('common:actions.loading')}</td></tr>}
            {!loading && rows.length === 0 && <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t('pages:agentGovernance.activity.empty')}</td></tr>}
            {rows.map(e => (
              <tr key={e.id} className="border-b border-border/50 hover:bg-muted/40 cursor-pointer" onClick={() => setSelected(e)}>
                <td className="py-2 px-3 whitespace-nowrap text-xs">{e.captured_at ? formatDateTime(e.captured_at) : '—'}</td>
                <td className="py-2 px-3 font-mono text-xs">
                  {chainText(e)}
                  {e.cred_kind && <span className="ms-1 text-muted-foreground">({e.cred_kind})</span>}
                </td>
                <td className="py-2 px-3">
                  <span className="text-xs uppercase text-muted-foreground me-1">{e.plane}</span>
                  <span className="font-mono text-xs break-all">{e.target}</span>
                </td>
                <td className="py-2 px-3 font-mono text-xs">{e.scope || '—'}</td>
                <td className="py-2 px-3">
                  <Badge variant={decisionVariant(e.decision)} size="sm">{e.decision || '—'}</Badge>
                  {e.status ? <span className="ms-1 text-xs text-muted-foreground">{e.status}</span> : null}
                </td>
                <td className="py-2 px-3">
                  {e.trace_id && (
                    <button className="text-primary text-xs hover:underline font-mono" onClick={ev => { ev.stopPropagation(); setTraceId(e.trace_id!) }} title={t('pages:agentGovernance.activity.followTrace')}>
                      {e.trace_id.slice(0, 8)}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={!!selected} onClose={() => setSelected(null)} title={t('pages:agentGovernance.activity.detailTitle')}>
        {selected && (
          <div className="space-y-3 text-sm">
            <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">
              <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.principal')}</dt>
              <dd className="font-mono break-all">{chainText(selected)}</dd>
              <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.target')}</dt>
              <dd className="font-mono break-all">{selected.plane} · {selected.target}</dd>
              <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.decision')}</dt>
              <dd>{selected.decision}</dd>
              {selected.approval_id && <>
                <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.approval')}</dt>
                <dd className="font-mono">{selected.approval_id}</dd>
              </>}
              <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.requestId')}</dt>
              <dd className="font-mono break-all">{selected.unique_id || '—'}</dd>
              <dt className="text-muted-foreground">{t('pages:agentGovernance.activity.trace')}</dt>
              <dd className="font-mono break-all">{selected.trace_id || '—'}</dd>
            </dl>
            {selected.budget && selected.budget.length > 0 && (
              <>
                <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.activity.budget')}</p>
                <pre className="max-h-40 overflow-auto rounded bg-muted p-2 text-xs font-mono">{JSON.stringify(selected.budget, null, 2)}</pre>
              </>
            )}
            {selected.detail && (
              <pre className="max-h-40 overflow-auto rounded bg-muted p-2 text-xs font-mono">{JSON.stringify(selected.detail, null, 2)}</pre>
            )}
            <div className="flex justify-end gap-2">
              {selected.trace_id && (
                <button className="btn-secondary" onClick={() => { setTraceId(selected.trace_id!); setSelected(null) }}>{t('pages:agentGovernance.activity.followTrace')}</button>
              )}
              <button className="btn-primary" onClick={() => setSelected(null)}>{t('common:actions.close')}</button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
