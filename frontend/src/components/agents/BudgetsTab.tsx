import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { Pencil, Plus, RefreshCw, Trash2, Wallet } from 'lucide-react'
import { agents, getErrorDetail, mcp } from '../../services/api'
import Modal from '../Modal'
import { Badge, IconButton } from '../ui'
import TeamSelect from './TeamSelect'
import { nullIfEmpty, teamName, useTeams } from './teams'

interface Budget {
  id: number
  slug: string
  name: string
  team_id: number | null
  identity_id: number | null
  applies_to: 'http' | 'mcp' | 'both'
  scope: string | null
  metric: 'requests' | 'tokens' | 'cost_micros'
  window: 'hour' | 'day' | 'month'
  limit_value: number
  per: 'identity' | 'team' | 'root'
  on_exceed: 'block' | 'require_approval' | 'log'
  reserve_estimate: number
  usage_header: string | null
  usage_path: string | null
  fail_open: boolean
  enabled: boolean
}

interface Usage { budget_id: number; slug: string; subject: string; used: number; limit: number; remaining_pct: number }
interface Identity { id: number; name: string; team_id: number }

const emptyForm = {
  slug: '', name: '', team_id: null as number | null, identity_id: null as number | null,
  applies_to: 'both' as Budget['applies_to'], scope: '', metric: 'requests' as Budget['metric'],
  window: 'day' as Budget['window'], limit_value: 1000, per: 'identity' as Budget['per'],
  on_exceed: 'block' as Budget['on_exceed'], reserve_estimate: 0, usage_header: '', usage_path: '',
  fail_open: false, enabled: true,
}

function subjectLabel(subject: string, identities: Identity[], teams: { id: number; name: string }[], t: TFunction): string {
  const kind = subject[0]
  const rest = subject.slice(1)
  if (kind === 'i') return identities.find(i => String(i.id) === rest)?.name ?? t('pages:agentGovernance.budgets.subjectIdentity', { id: rest })
  if (kind === 't') return teams.find(team => String(team.id) === rest)?.name ?? t('pages:agentGovernance.budgets.subjectTeam', { id: rest })
  return t('pages:agentGovernance.budgets.subjectRoot', { hash: rest.slice(0, 8) })
}

export default function BudgetsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const teams = useTeams()
  const global = t('pages:agentGovernance.common.global')
  const [budgets, setBudgets] = useState<Budget[]>([])
  const [usage, setUsage] = useState<Usage[] | null>(null)
  const [usageError, setUsageError] = useState('')
  const [identities, setIdentities] = useState<Identity[]>([])
  const [form, setForm] = useState<typeof emptyForm | null>(null)
  const [editing, setEditing] = useState<Budget | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await agents.budgets.list()
      setBudgets(r.data)
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    }
    try {
      const u = await agents.budgets.usage()
      setUsage(u.data)
      setUsageError('')
    } catch (e) {
      setUsage(null)
      setUsageError(getErrorDetail(e, t('pages:agentGovernance.budgets.usageUnavailable')))
    }
  }, [t])

  useEffect(() => { void load() }, [load])
  useEffect(() => { mcp.identities.list().then(r => setIdentities(r.data)).catch(() => setIdentities([])) }, [])

  const open = (b: Budget | null) => {
    setEditing(b)
    setError('')
    if (b) {
      setForm({
        slug: b.slug, name: b.name, team_id: b.team_id, identity_id: b.identity_id, applies_to: b.applies_to,
        scope: b.scope || '', metric: b.metric, window: b.window, limit_value: b.limit_value, per: b.per,
        on_exceed: b.on_exceed, reserve_estimate: b.reserve_estimate, usage_header: b.usage_header || '',
        usage_path: b.usage_path || '', fail_open: b.fail_open, enabled: b.enabled,
      })
    } else {
      setForm({ ...emptyForm })
    }
  }

  const save = async () => {
    if (!form) return
    setSaving(true)
    setError('')
    try {
      const data = nullIfEmpty(form, ['scope', 'usage_header', 'usage_path'])
      if (data.metric === 'requests') Object.assign(data, { usage_header: null, usage_path: null })
      if (editing) await agents.budgets.update(editing.id, data)
      else await agents.budgets.create(data)
      setForm(null)
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setSaving(false) }
  }

  const del = async (b: Budget) => {
    if (!confirm(t('pages:agentGovernance.budgets.deleteConfirm', { name: b.name }))) return
    try { await agents.budgets.delete(b.id); await load() } catch (e) { setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed'))) }
  }

  const teamIdentities = identities.filter(i => form?.team_id == null || i.team_id === form.team_id)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2"><Wallet className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.budgets.title')}</h2>
          <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.budgets.description')}</p>
        </div>
        <div className="flex gap-2">
          <button className="btn-secondary text-sm flex items-center gap-1" onClick={() => void load()}><RefreshCw className="h-4 w-4" /> {t('common:actions.refresh')}</button>
          <button className="btn-primary text-sm" onClick={() => open(null)}><Plus className="w-4 h-4 inline me-1" /> {t('pages:agentGovernance.budgets.add')}</button>
        </div>
      </div>

      {error && !form && <p className="text-sm text-red-400" role="alert">{error}</p>}

      <div className="card overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-muted-foreground border-b border-border">
              <th className="py-2 px-3">{t('pages:agentGovernance.budgets.name')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.budgets.limit')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.budgets.per')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.budgets.onExceed')}</th>
              <th className="py-2 px-3">{t('pages:agentGovernance.common.team')}</th>
              <th className="py-2 px-3" />
            </tr>
          </thead>
          <tbody>
            {budgets.length === 0 && <tr><td colSpan={6} className="py-6 text-center text-muted-foreground">{t('pages:agentGovernance.budgets.empty')}</td></tr>}
            {budgets.map(b => (
              <tr key={b.id} className={`border-b border-border/50 ${b.enabled ? '' : 'opacity-60'}`}>
                <td className="py-2 px-3">
                  <div className="font-medium">{b.name}</div>
                  <div className="text-xs text-muted-foreground font-mono">{b.slug}{b.scope ? ` · ${b.scope}` : ''} · {b.applies_to}</div>
                </td>
                <td className="py-2 px-3 whitespace-nowrap">{b.limit_value.toLocaleString()} {t(`pages:agentGovernance.budgets.metrics.${b.metric}`)} / {t(`pages:agentGovernance.budgets.windows.${b.window}`)}</td>
                <td className="py-2 px-3">{t(`pages:agentGovernance.budgets.perOptions.${b.per}`)}</td>
                <td className="py-2 px-3"><Badge variant={b.on_exceed === 'block' ? 'error' : b.on_exceed === 'require_approval' ? 'warning' : 'default'} size="sm">{t(`pages:agentGovernance.budgets.exceedOptions.${b.on_exceed}`)}</Badge></td>
                <td className="py-2 px-3">{teamName(teams, b.team_id, global)}</td>
                <td className="py-2 px-3 text-right whitespace-nowrap">
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => open(b)} />
                  <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void del(b)} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <section className="space-y-2">
        <h3 className="font-semibold">{t('pages:agentGovernance.budgets.usageTitle')}</h3>
        {usageError && <p className="text-sm text-amber-400">{usageError}</p>}
        {usage && usage.length === 0 && <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.budgets.noUsage')}</p>}
        {usage && usage.length > 0 && (
          <div className="space-y-2">
            {usage.map(u => (
              <div key={`${u.budget_id}:${u.subject}`} className="rounded border border-border p-2">
                <div className="flex justify-between text-xs">
                  <span><code>{u.slug}</code> · {subjectLabel(u.subject, identities, teams, t)}</span>
                  <span className="text-muted-foreground">{u.used.toLocaleString()} / {u.limit.toLocaleString()}</span>
                </div>
                <div className="mt-1 h-2 rounded bg-muted overflow-hidden">
                  <div className={`h-full ${u.remaining_pct < 10 ? 'bg-red-500' : u.remaining_pct < 30 ? 'bg-amber-500' : 'bg-primary'}`} style={{ width: `${Math.min(100, 100 - u.remaining_pct)}%` }} />
                </div>
              </div>
            ))}
          </div>
        )}
      </section>

      <Modal open={!!form} onClose={() => setForm(null)} title={editing ? t('pages:agentGovernance.budgets.edit') : t('pages:agentGovernance.budgets.add')}>
        {form && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.name')}</label>
                <input className="input w-full" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.slug')}</label>
                <input className="input w-full font-mono" value={form.slug} onChange={e => setForm({ ...form, slug: e.target.value.toLowerCase() })} placeholder="llm_tokens" />
                <p className="text-xs text-muted-foreground mt-1">{t('pages:agentGovernance.budgets.slugHelp', { slug: form.slug || 'slug' })}</p>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.common.team')}</label>
                <TeamSelect teams={teams} value={form.team_id} onChange={v => setForm({ ...form, team_id: v, identity_id: null })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.identity')}</label>
                <select className="input w-full" value={form.identity_id ?? ''} onChange={e => setForm({ ...form, identity_id: e.target.value ? Number(e.target.value) : null })}>
                  <option value="">{t('pages:agentGovernance.budgets.anyIdentity')}</option>
                  {teamIdentities.map(i => <option key={i.id} value={i.id}>{i.name}</option>)}
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.policies.appliesTo')}</label>
                <select className="input w-full" value={form.applies_to} onChange={e => setForm({ ...form, applies_to: e.target.value as Budget['applies_to'] })}>
                  <option value="both">{t('pages:agentGovernance.policies.planes.both')}</option>
                  <option value="mcp">MCP</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.scope')}</label>
                <input className="input w-full font-mono" value={form.scope} onChange={e => setForm({ ...form, scope: e.target.value })} placeholder="llm:*" />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.metric')}</label>
                <select className="input w-full" value={form.metric} onChange={e => setForm({ ...form, metric: e.target.value as Budget['metric'] })}>
                  {(['requests', 'tokens', 'cost_micros'] as const).map(m => <option key={m} value={m}>{t(`pages:agentGovernance.budgets.metrics.${m}`)}</option>)}
                </select>
              </div>
              <div className="grid grid-cols-2 gap-2">
                <div>
                  <label className="label">{t('pages:agentGovernance.budgets.limit')}</label>
                  <input className="input w-full" type="number" min={1} value={form.limit_value} onChange={e => setForm({ ...form, limit_value: Math.max(1, Number(e.target.value) || 1) })} />
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.budgets.window')}</label>
                  <select className="input w-full" value={form.window} onChange={e => setForm({ ...form, window: e.target.value as Budget['window'] })}>
                    {(['hour', 'day', 'month'] as const).map(w => <option key={w} value={w}>{t(`pages:agentGovernance.budgets.windows.${w}`)}</option>)}
                  </select>
                </div>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.per')}</label>
                <select className="input w-full" value={form.per} onChange={e => setForm({ ...form, per: e.target.value as Budget['per'] })}>
                  {(['identity', 'team', 'root'] as const).map(p => <option key={p} value={p}>{t(`pages:agentGovernance.budgets.perOptions.${p}`)}</option>)}
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.budgets.onExceed')}</label>
                <select className="input w-full" value={form.on_exceed} onChange={e => setForm({ ...form, on_exceed: e.target.value as Budget['on_exceed'] })}>
                  {(['block', 'require_approval', 'log'] as const).map(o => <option key={o} value={o}>{t(`pages:agentGovernance.budgets.exceedOptions.${o}`)}</option>)}
                </select>
              </div>
            </div>
            {form.metric !== 'requests' && (
              <div className="grid grid-cols-3 gap-4">
                <div>
                  <label className="label">{t('pages:agentGovernance.budgets.reserveEstimate')}</label>
                  <input className="input w-full" type="number" min={0} value={form.reserve_estimate} onChange={e => setForm({ ...form, reserve_estimate: Math.max(0, Number(e.target.value) || 0) })} />
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.budgets.usageHeader')}</label>
                  <input className="input w-full font-mono" value={form.usage_header} onChange={e => setForm({ ...form, usage_header: e.target.value })} placeholder="X-Usage-Tokens" />
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.budgets.usagePath')}</label>
                  <input className="input w-full font-mono" value={form.usage_path} onChange={e => setForm({ ...form, usage_path: e.target.value })} placeholder="usage.total_tokens" />
                </div>
                <p className="col-span-3 text-xs text-muted-foreground -mt-2">{t('pages:agentGovernance.budgets.usageHelp')}</p>
              </div>
            )}
            <div className="flex items-center gap-4">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
                {t('common:status.enabled')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.fail_open} onChange={e => setForm({ ...form, fail_open: e.target.checked })} />
                {t('pages:agentGovernance.budgets.failOpen')}
              </label>
            </div>
            {error && <p className="text-sm text-red-400">{error}</p>}
            <div className="flex justify-end gap-2">
              <button className="btn-secondary" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
              <button className="btn-primary" onClick={() => void save()} disabled={saving || !form.slug || !form.name}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
