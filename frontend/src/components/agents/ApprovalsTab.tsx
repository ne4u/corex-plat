import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Ban, Check, RefreshCw, ShieldAlert } from 'lucide-react'
import { agents, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import Modal from '../Modal'
import { Badge } from '../ui'

export interface ApprovalRequest {
  id: string
  team_id: number | null
  identity_id: number | null
  principal_chain: string | null
  plane: string | null
  target: string | null
  args_preview: string | null
  reason: string | null
  status: string
  approver: string | null
  decision_note: string | null
  uses: number | null
  created_at: string | null
  decided_at: string | null
  expires_at: string | null
}

const STATUSES = ['pending', 'approved', 'denied', 'expired', 'consumed'] as const

const statusVariant = (s: string): 'warning' | 'success' | 'error' | 'default' | 'info' => {
  switch (s) {
    case 'pending': return 'warning'
    case 'approved': return 'success'
    case 'denied': return 'error'
    case 'consumed': return 'info'
    default: return 'default'
  }
}

function prettyPreview(preview: string | null): string {
  if (!preview) return ''
  try {
    return JSON.stringify(JSON.parse(preview), null, 2)
  } catch {
    return preview
  }
}

export default function ApprovalsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [status, setStatus] = useState<string>('pending')
  const [rows, setRows] = useState<ApprovalRequest[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [selected, setSelected] = useState<ApprovalRequest | null>(null)
  const [note, setNote] = useState('')
  const [deciding, setDeciding] = useState(false)

  const load = useCallback(async () => {
    try {
      const resp = await agents.approvals.list(status ? { status } : undefined)
      setRows(resp.data)
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.approvals.loadFailed')))
    } finally {
      setLoading(false)
    }
  }, [status, t])

  useEffect(() => { setLoading(true); void load() }, [load])
  usePollWhenVisible(load, 5000, status === 'pending')

  const open = (r: ApprovalRequest) => {
    setSelected(r)
    setNote('')
    setError('')
  }

  const decide = async (approve: boolean) => {
    if (!selected) return
    setDeciding(true)
    try {
      if (approve) await agents.approvals.approve(selected.id, note)
      else await agents.approvals.deny(selected.id, note)
      setSelected(null)
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.approvals.decideFailed')))
      await load()
    } finally {
      setDeciding(false)
    }
  }

  const pendingCount = status === 'pending' ? rows.length : null

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2">
            <ShieldAlert className="h-5 w-5 text-amber-400" />
            {t('pages:agentGovernance.approvals.title')}
            {pendingCount !== null && pendingCount > 0 && <Badge variant="warning">{pendingCount}</Badge>}
          </h2>
          <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.approvals.description')}</p>
        </div>
        <div className="flex items-center gap-2">
          <select className="input" value={status} onChange={e => setStatus(e.target.value)} aria-label={t('pages:agentGovernance.approvals.statusFilter')}>
            <option value="">{t('pages:agentGovernance.approvals.allStatuses')}</option>
            {STATUSES.map(s => <option key={s} value={s}>{t(`pages:agentGovernance.approvals.status.${s}`)}</option>)}
          </select>
          <button className="btn-secondary flex items-center gap-1" onClick={() => void load()}>
            <RefreshCw className="h-4 w-4" /> {t('common:actions.refresh')}
          </button>
        </div>
      </div>

      {error && !selected && <p className="text-sm text-red-400" role="alert">{error}</p>}

      <div className="card overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-muted-foreground border-b border-border">
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.requested')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.principal')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.target')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.reason')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.status')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.approvals.columns.expires')}</th>
            </tr>
          </thead>
          <tbody>
            {loading && rows.length === 0 && (
              <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t('common:actions.loading')}</td></tr>
            )}
            {!loading && rows.length === 0 && (
              <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t('pages:agentGovernance.approvals.empty')}</td></tr>
            )}
            {rows.map(r => (
              <tr key={r.id} className="border-b border-border/50 hover:bg-muted/40 cursor-pointer" onClick={() => open(r)}>
                <td className="py-2 px-3 whitespace-nowrap">{r.created_at ? formatDateTime(r.created_at) : '—'}</td>
                <td className="py-2 px-3 font-mono text-xs">{r.principal_chain || r.identity_id}</td>
                <td className="py-2 px-3">
                  <span className="text-xs uppercase text-muted-foreground mr-1">{r.plane}</span>
                  <span className="font-mono text-xs break-all">{r.target}</span>
                </td>
                <td className="py-2 px-3 text-xs">{r.reason}</td>
                <td className="py-2 px-3"><Badge variant={statusVariant(r.status)}>{t(`pages:agentGovernance.approvals.status.${r.status}`, r.status)}</Badge></td>
                <td className="py-2 px-3 whitespace-nowrap text-xs">{r.expires_at ? formatDateTime(r.expires_at) : '—'}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <Modal open={!!selected} onClose={() => setSelected(null)} title={t('pages:agentGovernance.approvals.reviewTitle')}>
        {selected && (
          <div className="space-y-3 text-sm">
            <div className={`rounded-lg border p-3 space-y-2 ${selected.status === 'pending' ? 'border-amber-500/50 bg-amber-500/10' : 'border-border'}`}>
              <p className="flex items-center gap-2 font-semibold">
                <ShieldAlert className="h-4 w-4 text-amber-400" />
                {selected.reason}
              </p>
              <dl className="grid grid-cols-[auto,1fr] gap-x-3 gap-y-1 text-xs">
                <dt className="text-muted-foreground">{t('pages:agentGovernance.approvals.columns.principal')}</dt>
                <dd className="font-mono break-all">{selected.principal_chain}</dd>
                <dt className="text-muted-foreground">{t('pages:agentGovernance.approvals.columns.target')}</dt>
                <dd className="font-mono break-all">{selected.plane} · {selected.target}</dd>
                <dt className="text-muted-foreground">{t('pages:agentGovernance.approvals.columns.status')}</dt>
                <dd><Badge variant={statusVariant(selected.status)} size="sm">{t(`pages:agentGovernance.approvals.status.${selected.status}`, selected.status)}</Badge></dd>
                {selected.approver && <>
                  <dt className="text-muted-foreground">{t('pages:agentGovernance.approvals.approver')}</dt>
                  <dd>{selected.approver}{selected.decision_note ? ` — ${selected.decision_note}` : ''}</dd>
                </>}
                <dt className="text-muted-foreground">{t('pages:agentGovernance.approvals.columns.expires')}</dt>
                <dd>{selected.expires_at ? formatDateTime(selected.expires_at) : '—'}</dd>
              </dl>
              <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.approvals.argumentsRedacted')}</p>
              <pre className="max-h-64 overflow-auto rounded bg-muted p-2 text-xs font-mono whitespace-pre-wrap break-all">
                {prettyPreview(selected.args_preview)}
              </pre>
            </div>
            {selected.status === 'pending' && (
              <>
                <div>
                  <label className="label">{t('pages:agentGovernance.approvals.note')}</label>
                  <input className="input w-full" value={note} maxLength={1000} onChange={e => setNote(e.target.value)} placeholder={t('pages:agentGovernance.approvals.notePlaceholder')} />
                </div>
                <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.approvals.retryHint')}</p>
              </>
            )}
            {error && <p className="text-sm text-red-400" role="alert">{error}</p>}
            <div className="flex justify-end gap-2">
              <button className="btn-secondary" onClick={() => setSelected(null)}>{t('common:actions.close')}</button>
              {selected.status === 'pending' && (
                <>
                  <button className="btn-secondary flex items-center gap-1" onClick={() => void decide(false)} disabled={deciding}>
                    <Ban className="h-4 w-4" /> {t('pages:agentGovernance.approvals.deny')}
                  </button>
                  <button className="btn-primary flex items-center gap-1" onClick={() => void decide(true)} disabled={deciding}>
                    <Check className="h-4 w-4" /> {t('pages:agentGovernance.approvals.approve')}
                  </button>
                </>
              )}
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
