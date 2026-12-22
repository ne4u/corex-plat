import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, Pencil, Plus, Shield, Trash2, XCircle } from 'lucide-react'
import { agents, getErrorDetail, mcp } from '../../services/api'
import Modal from '../Modal'
import { Badge, IconButton } from '../ui'
import McpPolicyExpressionBuilder, { type BuilderMetadata } from '../mcp/McpPolicyExpressionBuilder'
import TeamSelect from './TeamSelect'
import { teamName, useTeams } from './teams'

interface AgentPolicy {
  id: number
  team_id: number | null
  name: string
  enabled: boolean
  priority: number
  expression: string
  action: string
  applies_to: 'mcp' | 'http' | 'both'
  log: boolean
  no_log: boolean
}

const ACTIONS = ['allow', 'deny', 'require_approval', 'skip_dlp', 'skip_ratelimit'] as const

const TEMPLATES = [
  { key: 'destructiveApproval', expr: 'mcp.tool.destructive', action: 'require_approval', applies_to: 'mcp' },
  { key: 'denyDeepChains', expr: 'principal.chain_depth > 2', action: 'deny', applies_to: 'both' },
  { key: 'requireScope', expr: 'not (principal.scopes contains "orders:write") and target.scope = "orders:write"', action: 'deny', applies_to: 'both' },
  { key: 'budgetLow', expr: 'budget.llm_tokens.remaining_pct < 10', action: 'require_approval', applies_to: 'both' },
  { key: 'wbaOnly', expr: 'principal.kind != "wba"', action: 'deny', applies_to: 'http' },
] as const

const GOVERNANCE_FIELDS = [
  'principal.id', 'principal.name', 'principal.kind', 'principal.subject', 'principal.team', 'principal.scopes',
  'principal.root', 'principal.chain_depth', 'principal.actors', 'principal.key_id', 'target.kind', 'target.scope',
  'budget.<slug>.remaining_pct', 'budget.<slug>.used', 'mcp.tool.destructive', 'mcp.tool.read_only',
]

const emptyForm = {
  team_id: null as number | null, name: '', enabled: true, expression: '', action: 'allow',
  applies_to: 'both' as AgentPolicy['applies_to'], log: true, no_log: false,
}

const actionVariant = (a: string): 'success' | 'error' | 'warning' | 'info' | 'default' =>
  a === 'allow' ? 'success' : a === 'deny' ? 'error' : a === 'require_approval' ? 'warning' : a === 'skip_dlp' ? 'info' : 'default'

export default function PoliciesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const teams = useTeams()
  const global = t('pages:agentGovernance.common.global')
  const [policies, setPolicies] = useState<AgentPolicy[]>([])
  const [plane, setPlane] = useState('')
  const [form, setForm] = useState<typeof emptyForm | null>(null)
  const [editing, setEditing] = useState<AgentPolicy | null>(null)
  const [useBuilder, setUseBuilder] = useState(false)
  const [metadata, setMetadata] = useState<BuilderMetadata | null>(null)
  const [validation, setValidation] = useState<{ ok: boolean; error?: string | null; fields: string[] } | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await agents.policies.list(plane ? { applies_to: plane } : undefined)
      setPolicies([...r.data].sort((a: AgentPolicy, b: AgentPolicy) => a.priority - b.priority))
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    }
  }, [plane, t])

  useEffect(() => { void load() }, [load])

  const loadMetadata = useCallback(() => {
    mcp.policies.builderMetadata().then(r => setMetadata(r.data)).catch(() => setMetadata(null))
  }, [])

  useEffect(() => { if (useBuilder && !metadata) loadMetadata() }, [useBuilder, metadata, loadMetadata])

  const open = (p: AgentPolicy | null) => {
    setEditing(p)
    setError('')
    setValidation(null)
    setUseBuilder(false)
    setForm(p ? {
      team_id: p.team_id, name: p.name, enabled: p.enabled, expression: p.expression, action: p.action,
      applies_to: p.applies_to, log: p.log, no_log: p.no_log,
    } : { ...emptyForm })
  }

  const validate = async () => {
    if (!form) return
    try {
      const r = await agents.policies.validate({ expression: form.expression, applies_to: form.applies_to, action: form.action })
      setValidation(r.data)
    } catch (e) {
      setValidation({ ok: false, error: getErrorDetail(e, t('pages:agentGovernance.policies.invalid')), fields: [] })
    }
  }

  const save = async () => {
    if (!form) return
    setSaving(true)
    setError('')
    try {
      if (editing) await agents.policies.update(editing.id, form)
      else await agents.policies.create(form)
      setForm(null)
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setSaving(false) }
  }

  const del = async (p: AgentPolicy) => {
    if (!confirm(t('pages:agentGovernance.policies.deleteConfirm', { name: p.name }))) return
    try { await agents.policies.delete(p.id); await load() } catch (e) { setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed'))) }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold flex items-center gap-2"><Shield className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.policies.title')}</h2>
          <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.policies.description')}</p>
        </div>
        <div className="flex items-center gap-2">
          <select className="input" value={plane} onChange={e => setPlane(e.target.value)} aria-label={t('pages:agentGovernance.policies.appliesTo')}>
            <option value="">{t('pages:agentGovernance.common.allPlanes')}</option>
            <option value="mcp">MCP</option>
            <option value="http">HTTP</option>
            <option value="both">{t('pages:agentGovernance.policies.planes.both')}</option>
          </select>
          <button className="btn-primary text-sm" onClick={() => open(null)}>
            <Plus className="w-4 h-4 inline me-1" /> {t('pages:agentGovernance.policies.add')}
          </button>
        </div>
      </div>

      {error && !form && <p className="text-sm text-red-400" role="alert">{error}</p>}

      {policies.length === 0 ? (
        <div className="rounded-lg border border-border bg-card p-8 text-center text-sm text-muted-foreground">{t('pages:agentGovernance.policies.empty')}</div>
      ) : (
        <div className="space-y-2">
          {policies.map(p => (
            <div key={p.id} className={`rounded-lg border border-border bg-card p-3 flex items-center justify-between ${p.enabled ? '' : 'opacity-60'}`}>
              <div className="flex-1 min-w-0">
                <div className="font-medium flex flex-wrap items-center gap-2">
                  <span className="text-xs text-muted-foreground">#{p.priority}</span>
                  {p.name}
                  <Badge variant={actionVariant(p.action)} size="sm">{t(`pages:agentGovernance.policies.actions.${p.action}`, p.action)}</Badge>
                  <Badge variant="default" size="sm">{p.applies_to === 'both' ? t('pages:agentGovernance.policies.planes.both') : p.applies_to.toUpperCase()}</Badge>
                  <span className="text-xs text-muted-foreground">{teamName(teams, p.team_id, global)}</span>
                </div>
                <div className="text-xs text-muted-foreground font-mono truncate">{p.expression}</div>
              </div>
              <div className="flex items-center gap-1">
                <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => open(p)} />
                <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void del(p)} />
              </div>
            </div>
          ))}
        </div>
      )}

      <Modal open={!!form} onClose={() => setForm(null)} title={editing ? t('pages:agentGovernance.policies.edit') : t('pages:agentGovernance.policies.add')}>
        {form && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="label">{t('pages:agentGovernance.policies.name')}</label>
                <input className="input w-full" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.common.team')}</label>
                <TeamSelect teams={teams} value={form.team_id} onChange={v => setForm({ ...form, team_id: v })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.policies.appliesTo')}</label>
                <select className="input w-full" value={form.applies_to} onChange={e => { setForm({ ...form, applies_to: e.target.value as AgentPolicy['applies_to'] }); setValidation(null) }}>
                  <option value="both">{t('pages:agentGovernance.policies.planes.both')}</option>
                  <option value="mcp">MCP</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.policies.action')}</label>
                <select className="input w-full" value={form.action} onChange={e => setForm({ ...form, action: e.target.value })}>
                  {ACTIONS.map(a => <option key={a} value={a}>{t(`pages:agentGovernance.policies.actions.${a}`)}</option>)}
                </select>
              </div>
            </div>

            <div>
              <div className="flex items-center justify-between">
                <label className="label">{t('pages:agentGovernance.policies.expression')}</label>
                {form.applies_to === 'mcp' && (
                  <label className="flex items-center gap-1 text-xs text-muted-foreground">
                    <input type="checkbox" checked={useBuilder} onChange={e => setUseBuilder(e.target.checked)} />
                    {t('pages:agentGovernance.policies.useBuilder')}
                  </label>
                )}
              </div>
              {useBuilder && form.applies_to === 'mcp' ? (
                <McpPolicyExpressionBuilder value={form.expression} onChange={v => { setForm(f => f && { ...f, expression: v }); setValidation(null) }} metadata={metadata} onRefreshMetadata={loadMetadata} />
              ) : (
                <textarea className="input w-full font-mono text-xs" rows={4} value={form.expression} onChange={e => { setForm({ ...form, expression: e.target.value }); setValidation(null) }} placeholder='principal.scopes contains "jira:admin"' />
              )}
              <div className="flex flex-wrap items-center gap-2 mt-2">
                <button type="button" className="btn-secondary text-xs" onClick={() => void validate()} disabled={!form.expression.trim()}>{t('pages:agentGovernance.policies.validate')}</button>
                {validation && (validation.ok
                  ? <span className="text-xs text-green-400 flex items-center gap-1"><CheckCircle2 className="h-3 w-3" /> {t('pages:agentGovernance.policies.valid')}{validation.fields.length > 0 && `: ${validation.fields.join(', ')}`}</span>
                  : <span className="text-xs text-red-400 flex items-center gap-1"><XCircle className="h-3 w-3" /> {validation.error || t('pages:agentGovernance.policies.invalid')}</span>)}
              </div>
            </div>

            <div className="space-y-2">
              <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.policies.templates')}</p>
              <div className="flex flex-wrap gap-1">
                {TEMPLATES.map(tpl => (
                  <button key={tpl.key} type="button" className="btn-secondary text-xs py-0.5 px-2" onClick={() => { setForm({ ...form, expression: tpl.expr, action: tpl.action, applies_to: tpl.applies_to }); setValidation(null) }}>
                    {t(`pages:agentGovernance.policies.template.${tpl.key}`)}
                  </button>
                ))}
              </div>
              <details className="text-xs">
                <summary className="cursor-pointer text-muted-foreground">{t('pages:agentGovernance.policies.fields')}</summary>
                <div className="flex flex-wrap gap-1 mt-2">
                  {GOVERNANCE_FIELDS.map(f => <code key={f} className="rounded bg-muted px-1.5 py-0.5">{f}</code>)}
                </div>
              </details>
            </div>

            <div className="flex flex-wrap items-center gap-4">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
                {t('common:status.enabled')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.log} onChange={e => setForm({ ...form, log: e.target.checked })} />
                {t('pages:mcpGateway.policies.log')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.no_log} onChange={e => setForm({ ...form, no_log: e.target.checked })} />
                {t('pages:mcpGateway.policies.noLogLabel')}
              </label>
            </div>
            {error && <p className="text-sm text-red-400">{error}</p>}
            <div className="flex justify-end gap-2">
              <button className="btn-secondary" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
              <button className="btn-primary" onClick={() => void save()} disabled={saving || !form.name || !form.expression.trim()}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </div>
        )}
      </Modal>
    </div>
  )
}
