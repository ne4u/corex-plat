import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, Pencil, Plus, Tags, Trash2 } from 'lucide-react'
import { agents, apiArmor, backends, getErrorDetail, mcp } from '../../services/api'
import Modal from '../Modal'
import { Badge, IconButton } from '../ui'
import TeamSelect from './TeamSelect'
import { nullIfEmpty, teamName, useTeams } from './teams'

interface Scope { id: number; team_id: number | null; name: string; description: string | null; binding_count: number }

interface Binding {
  id: number
  scope_id: number
  scope: string | null
  team_id: number | null
  target_kind: 'http' | 'mcp'
  backend_id: number | null
  methods: string[]
  path_pattern: string | null
  mcp_server_id: number | null
  tool_glob: string | null
  resource_glob: string | null
  prompt_glob: string | null
  requires_approval: boolean
  cost_units: number
  enabled: boolean
  source: string
  description: string | null
}

interface Suggestion {
  source: string
  scope: string
  target_kind: string
  backend_id: number | null
  methods: string[]
  path_pattern: string | null
  mcp_server_id: number | null
  tool_glob: string | null
  requires_approval: boolean
  cost_units: number
  description: string | null
  exists: boolean
}

interface Named { id: number; name: string }

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']

const emptyScope = { team_id: null as number | null, name: '', description: '' }
const emptyBinding = {
  scope_id: 0, team_id: null as number | null, target_kind: 'mcp' as 'http' | 'mcp',
  backend_id: null as number | null, methods: [] as string[], path_pattern: '',
  mcp_server_id: null as number | null, tool_glob: '', resource_glob: '', prompt_glob: '',
  requires_approval: false, cost_units: 0, enabled: true, description: '',
}

function bindingTarget(b: Binding | Suggestion, servers: Named[], backendsList: Named[]): string {
  if (b.target_kind === 'http') {
    const be = backendsList.find(x => x.id === b.backend_id)?.name ?? (b.backend_id ? `#${b.backend_id}` : '*')
    return `${b.methods.length ? b.methods.join(',') : '*'} ${be}${b.path_pattern || '/*'}`
  }
  const srv = servers.find(x => x.id === b.mcp_server_id)?.name ?? (b.mcp_server_id ? `#${b.mcp_server_id}` : '*')
  return `${srv} · ${b.tool_glob || ('resource_glob' in b && b.resource_glob) || ('prompt_glob' in b && b.prompt_glob) || '*'}`
}

export default function ScopesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const teams = useTeams()
  const global = t('pages:agentGovernance.common.global')
  const [scopes, setScopes] = useState<Scope[]>([])
  const [bindings, setBindings] = useState<Binding[]>([])
  const [servers, setServers] = useState<Named[]>([])
  const [backendsList, setBackendsList] = useState<Named[]>([])
  const [specs, setSpecs] = useState<Named[]>([])
  const [error, setError] = useState('')
  const [scopeForm, setScopeForm] = useState<typeof emptyScope | null>(null)
  const [editingScope, setEditingScope] = useState<Scope | null>(null)
  const [bindingForm, setBindingForm] = useState<typeof emptyBinding | null>(null)
  const [editingBinding, setEditingBinding] = useState<Binding | null>(null)
  const [saving, setSaving] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [importSource, setImportSource] = useState('')
  const [suggestions, setSuggestions] = useState<Suggestion[]>([])
  const [picked, setPicked] = useState<Set<number>>(new Set())
  const [importTeam, setImportTeam] = useState<number | null>(null)
  const [importResult, setImportResult] = useState('')

  const load = useCallback(async () => {
    try {
      const [s, b] = await Promise.all([agents.scopes.list(), agents.bindings.list()])
      setScopes(s.data)
      setBindings(b.data)
      setError('')
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    }
  }, [t])

  useEffect(() => { void load() }, [load])
  useEffect(() => {
    mcp.servers.list().then(r => setServers(r.data)).catch(() => setServers([]))
    backends.list().then(r => setBackendsList(r.data)).catch(() => setBackendsList([]))
    apiArmor.specs.list().then(r => setSpecs(r.data)).catch(() => setSpecs([]))
  }, [])

  const saveScope = async () => {
    if (!scopeForm) return
    setSaving(true)
    setError('')
    try {
      const data = nullIfEmpty(scopeForm, ['description'])
      if (editingScope) await agents.scopes.update(editingScope.id, data)
      else await agents.scopes.create(data)
      setScopeForm(null)
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setSaving(false) }
  }

  const deleteScope = async (s: Scope) => {
    if (!confirm(t('pages:agentGovernance.scopes.deleteConfirm', { name: s.name }))) return
    try { await agents.scopes.delete(s.id); await load() } catch (e) { setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed'))) }
  }

  const openBinding = (b: Binding | null) => {
    setEditingBinding(b)
    setError('')
    setBindingForm(b ? {
      scope_id: b.scope_id, team_id: b.team_id, target_kind: b.target_kind, backend_id: b.backend_id,
      methods: b.methods, path_pattern: b.path_pattern || '', mcp_server_id: b.mcp_server_id,
      tool_glob: b.tool_glob || '', resource_glob: b.resource_glob || '', prompt_glob: b.prompt_glob || '',
      requires_approval: b.requires_approval, cost_units: b.cost_units, enabled: b.enabled, description: b.description || '',
    } : { ...emptyBinding, scope_id: scopes[0]?.id || 0 })
  }

  const saveBinding = async () => {
    if (!bindingForm) return
    setSaving(true)
    setError('')
    try {
      const data = nullIfEmpty(bindingForm, ['path_pattern', 'tool_glob', 'resource_glob', 'prompt_glob', 'description'])
      if (data.target_kind === 'http') {
        Object.assign(data, { mcp_server_id: null, tool_glob: null, resource_glob: null, prompt_glob: null })
      } else {
        Object.assign(data, { backend_id: null, methods: [], path_pattern: null })
      }
      if (editingBinding) await agents.bindings.update(editingBinding.id, data)
      else await agents.bindings.create(data)
      setBindingForm(null)
      await load()
    } catch (e) {
      setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setSaving(false) }
  }

  const deleteBinding = async (b: Binding) => {
    if (!confirm(t('pages:agentGovernance.bindings.deleteConfirm'))) return
    try { await agents.bindings.delete(b.id); await load() } catch (e) { setError(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed'))) }
  }

  const fetchSuggestions = async (source: string) => {
    setImportSource(source)
    setSuggestions([])
    setPicked(new Set())
    setImportResult('')
    if (!source) return
    const [kind, id] = source.split(':')
    try {
      const r = await agents.bindings.suggestions(kind === 'spec' ? { openapi_spec_id: Number(id) } : { mcp_server_id: Number(id) })
      setSuggestions(r.data)
      setPicked(new Set(r.data.map((s: Suggestion, i: number) => (s.exists ? -1 : i)).filter((i: number) => i >= 0)))
    } catch (e) {
      setImportResult(getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')))
    }
  }

  const runImport = async () => {
    const chosen = suggestions.filter((_, i) => picked.has(i))
    if (!chosen.length) return
    setSaving(true)
    try {
      const r = await agents.bindings.import({ team_id: importTeam, suggestions: chosen })
      setImportResult(t('pages:agentGovernance.bindings.importResult', { created: r.data.created, skipped: r.data.skipped, scopes: r.data.scopes_created.length }))
      await load()
      await fetchSuggestions(importSource)
    } catch (e) {
      setImportResult(getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')))
    } finally { setSaving(false) }
  }

  const togglePick = (i: number) => setPicked(prev => {
    const next = new Set(prev)
    if (next.has(i)) next.delete(i)
    else next.add(i)
    return next
  })

  return (
    <div className="space-y-6">
      {error && !scopeForm && !bindingForm && <p className="text-sm text-red-400" role="alert">{error}</p>}

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold flex items-center gap-2"><Tags className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.scopes.title')}</h2>
            <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.scopes.description')}</p>
          </div>
          <button className="btn-primary text-sm" onClick={() => { setEditingScope(null); setError(''); setScopeForm({ ...emptyScope }) }}>
            <Plus className="w-4 h-4 inline me-1" /> {t('pages:agentGovernance.scopes.add')}
          </button>
        </div>
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground border-b border-border">
                <th className="py-2 px-3">{t('pages:agentGovernance.scopes.name')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.common.team')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.scopes.descriptionLabel')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.scopes.bindings')}</th>
                <th className="py-2 px-3" />
              </tr>
            </thead>
            <tbody>
              {scopes.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-muted-foreground">{t('pages:agentGovernance.scopes.empty')}</td></tr>}
              {scopes.map(s => (
                <tr key={s.id} className="border-b border-border/50">
                  <td className="py-2 px-3 font-mono text-xs">{s.name}</td>
                  <td className="py-2 px-3">{teamName(teams, s.team_id, global)}</td>
                  <td className="py-2 px-3 text-xs text-muted-foreground">{s.description}</td>
                  <td className="py-2 px-3">{s.binding_count}</td>
                  <td className="py-2 px-3 text-right whitespace-nowrap">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => { setEditingScope(s); setError(''); setScopeForm({ team_id: s.team_id, name: s.name, description: s.description || '' }) }} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void deleteScope(s)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-lg font-semibold">{t('pages:agentGovernance.bindings.title')}</h2>
            <p className="text-sm text-muted-foreground">{t('pages:agentGovernance.bindings.description')}</p>
          </div>
          <div className="flex gap-2">
            <button className="btn-secondary text-sm" onClick={() => { setImportOpen(true); void fetchSuggestions('') }}>
              <Download className="w-4 h-4 inline me-1" /> {t('pages:agentGovernance.bindings.import')}
            </button>
            <button className="btn-primary text-sm" onClick={() => openBinding(null)} disabled={scopes.length === 0}>
              <Plus className="w-4 h-4 inline me-1" /> {t('pages:agentGovernance.bindings.add')}
            </button>
          </div>
        </div>
        <div className="card overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground border-b border-border">
                <th className="py-2 px-3">{t('pages:agentGovernance.bindings.scope')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.bindings.target')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.common.team')}</th>
                <th className="py-2 px-3">{t('pages:agentGovernance.bindings.flags')}</th>
                <th className="py-2 px-3" />
              </tr>
            </thead>
            <tbody>
              {bindings.length === 0 && <tr><td colSpan={5} className="py-6 text-center text-muted-foreground">{t('pages:agentGovernance.bindings.empty')}</td></tr>}
              {bindings.map(b => (
                <tr key={b.id} className={`border-b border-border/50 ${b.enabled ? '' : 'opacity-60'}`}>
                  <td className="py-2 px-3 font-mono text-xs">{b.scope}</td>
                  <td className="py-2 px-3">
                    <span className="text-xs uppercase text-muted-foreground me-1">{b.target_kind}</span>
                    <span className="font-mono text-xs break-all">{bindingTarget(b, servers, backendsList)}</span>
                  </td>
                  <td className="py-2 px-3">{teamName(teams, b.team_id, global)}</td>
                  <td className="py-2 px-3 space-x-1">
                    {b.requires_approval && <Badge variant="warning" size="sm">{t('pages:agentGovernance.bindings.approval')}</Badge>}
                    {b.cost_units > 0 && <Badge variant="info" size="sm">{t('pages:agentGovernance.bindings.cost', { units: b.cost_units })}</Badge>}
                    {b.source !== 'manual' && <Badge variant="default" size="sm">{b.source}</Badge>}
                  </td>
                  <td className="py-2 px-3 text-right whitespace-nowrap">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openBinding(b)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void deleteBinding(b)} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <Modal open={!!scopeForm} onClose={() => setScopeForm(null)} title={editingScope ? t('pages:agentGovernance.scopes.edit') : t('pages:agentGovernance.scopes.add')}>
        {scopeForm && (
          <div className="space-y-4">
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="label">{t('pages:agentGovernance.common.team')}</label>
                <TeamSelect teams={teams} value={scopeForm.team_id} onChange={v => setScopeForm({ ...scopeForm, team_id: v })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.scopes.name')}</label>
                <input className="input w-full font-mono" value={scopeForm.name} onChange={e => setScopeForm({ ...scopeForm, name: e.target.value })} placeholder="orders:write" />
              </div>
            </div>
            <div>
              <label className="label">{t('pages:agentGovernance.scopes.descriptionLabel')}</label>
              <input className="input w-full" value={scopeForm.description} onChange={e => setScopeForm({ ...scopeForm, description: e.target.value })} />
            </div>
            {error && <p className="text-sm text-red-400">{error}</p>}
            <div className="flex justify-end gap-2">
              <button className="btn-secondary" onClick={() => setScopeForm(null)}>{t('common:actions.cancel')}</button>
              <button className="btn-primary" onClick={() => void saveScope()} disabled={saving || !scopeForm.name}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </div>
        )}
      </Modal>

      <Modal open={!!bindingForm} onClose={() => setBindingForm(null)} title={editingBinding ? t('pages:agentGovernance.bindings.edit') : t('pages:agentGovernance.bindings.add')}>
        {bindingForm && (
          <div className="space-y-4">
            <div className="grid grid-cols-3 gap-4">
              <div>
                <label className="label">{t('pages:agentGovernance.bindings.scope')}</label>
                <select className="input w-full" value={bindingForm.scope_id} onChange={e => setBindingForm({ ...bindingForm, scope_id: Number(e.target.value) })}>
                  {scopes.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.bindings.plane')}</label>
                <select className="input w-full" value={bindingForm.target_kind} onChange={e => setBindingForm({ ...bindingForm, target_kind: e.target.value as 'http' | 'mcp' })}>
                  <option value="mcp">MCP</option>
                  <option value="http">HTTP</option>
                </select>
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.common.team')}</label>
                <TeamSelect teams={teams} value={bindingForm.team_id} onChange={v => setBindingForm({ ...bindingForm, team_id: v })} />
              </div>
            </div>
            {bindingForm.target_kind === 'http' ? (
              <div className="space-y-3">
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="label">{t('pages:agentGovernance.bindings.backend')}</label>
                    <select className="input w-full" value={bindingForm.backend_id ?? ''} onChange={e => setBindingForm({ ...bindingForm, backend_id: e.target.value ? Number(e.target.value) : null })}>
                      <option value="">{t('pages:agentGovernance.bindings.anyBackend')}</option>
                      {backendsList.map(b => <option key={b.id} value={b.id}>{b.name}</option>)}
                    </select>
                  </div>
                  <div>
                    <label className="label">{t('pages:agentGovernance.bindings.pathPattern')}</label>
                    <input className="input w-full font-mono" value={bindingForm.path_pattern} onChange={e => setBindingForm({ ...bindingForm, path_pattern: e.target.value })} placeholder="/v1/orders/{id}" />
                  </div>
                </div>
                <div className="flex flex-wrap gap-3">
                  {METHODS.map(m => (
                    <label key={m} className="flex items-center gap-1 text-sm">
                      <input type="checkbox" checked={bindingForm.methods.includes(m)} onChange={e => setBindingForm({ ...bindingForm, methods: e.target.checked ? [...bindingForm.methods, m] : bindingForm.methods.filter(x => x !== m) })} />
                      {m}
                    </label>
                  ))}
                  <span className="text-xs text-muted-foreground">{t('pages:agentGovernance.bindings.methodsHelp')}</span>
                </div>
              </div>
            ) : (
              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="label">{t('pages:agentGovernance.bindings.server')}</label>
                  <select className="input w-full" value={bindingForm.mcp_server_id ?? ''} onChange={e => setBindingForm({ ...bindingForm, mcp_server_id: e.target.value ? Number(e.target.value) : null })}>
                    <option value="">{t('pages:agentGovernance.bindings.anyServer')}</option>
                    {servers.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
                  </select>
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.bindings.toolGlob')}</label>
                  <input className="input w-full font-mono" value={bindingForm.tool_glob} onChange={e => setBindingForm({ ...bindingForm, tool_glob: e.target.value })} placeholder="delete_*" />
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.bindings.resourceGlob')}</label>
                  <input className="input w-full font-mono" value={bindingForm.resource_glob} onChange={e => setBindingForm({ ...bindingForm, resource_glob: e.target.value })} />
                </div>
                <div>
                  <label className="label">{t('pages:agentGovernance.bindings.promptGlob')}</label>
                  <input className="input w-full font-mono" value={bindingForm.prompt_glob} onChange={e => setBindingForm({ ...bindingForm, prompt_glob: e.target.value })} />
                </div>
              </div>
            )}
            <div className="grid grid-cols-2 gap-4">
              <div>
                <label className="label">{t('pages:agentGovernance.bindings.costUnits')}</label>
                <input className="input w-full" type="number" min={0} value={bindingForm.cost_units} onChange={e => setBindingForm({ ...bindingForm, cost_units: Math.max(0, Number(e.target.value) || 0) })} />
              </div>
              <div>
                <label className="label">{t('pages:agentGovernance.scopes.descriptionLabel')}</label>
                <input className="input w-full" value={bindingForm.description} onChange={e => setBindingForm({ ...bindingForm, description: e.target.value })} />
              </div>
            </div>
            <div className="flex items-center gap-4">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={bindingForm.requires_approval} onChange={e => setBindingForm({ ...bindingForm, requires_approval: e.target.checked })} />
                {t('pages:agentGovernance.bindings.requiresApproval')}
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={bindingForm.enabled} onChange={e => setBindingForm({ ...bindingForm, enabled: e.target.checked })} />
                {t('common:status.enabled')}
              </label>
            </div>
            {error && <p className="text-sm text-red-400">{error}</p>}
            <div className="flex justify-end gap-2">
              <button className="btn-secondary" onClick={() => setBindingForm(null)}>{t('common:actions.cancel')}</button>
              <button className="btn-primary" onClick={() => void saveBinding()} disabled={saving || !bindingForm.scope_id}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </div>
        )}
      </Modal>

      <Modal open={importOpen} onClose={() => setImportOpen(false)} title={t('pages:agentGovernance.bindings.import')}>
        <div className="space-y-4 text-sm">
          <p className="text-muted-foreground">{t('pages:agentGovernance.bindings.importHelp')}</p>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="label">{t('pages:agentGovernance.bindings.importSource')}</label>
              <select className="input w-full" value={importSource} onChange={e => void fetchSuggestions(e.target.value)}>
                <option value="">—</option>
                {specs.length > 0 && (
                  <optgroup label={t('pages:agentGovernance.bindings.openapiSpecs')}>
                    {specs.map(s => <option key={`spec:${s.id}`} value={`spec:${s.id}`}>{s.name}</option>)}
                  </optgroup>
                )}
                {servers.length > 0 && (
                  <optgroup label={t('pages:agentGovernance.bindings.mcpServers')}>
                    {servers.map(s => <option key={`mcp:${s.id}`} value={`mcp:${s.id}`}>{s.name}</option>)}
                  </optgroup>
                )}
              </select>
            </div>
            <div>
              <label className="label">{t('pages:agentGovernance.common.team')}</label>
              <TeamSelect teams={teams} value={importTeam} onChange={setImportTeam} />
            </div>
          </div>
          {suggestions.length > 0 && (
            <div className="max-h-72 overflow-auto rounded border border-border">
              {suggestions.map((s, i) => (
                <label key={i} className={`flex items-start gap-2 px-3 py-2 border-b border-border/50 ${s.exists ? 'opacity-50' : ''}`}>
                  <input type="checkbox" disabled={s.exists} checked={picked.has(i)} onChange={() => togglePick(i)} />
                  <span className="flex-1 min-w-0">
                    <code className="text-xs">{s.scope}</code>
                    <span className="block font-mono text-xs text-muted-foreground break-all">{bindingTarget(s, servers, backendsList)}</span>
                  </span>
                  {s.requires_approval && <Badge variant="warning" size="sm">{t('pages:agentGovernance.bindings.approval')}</Badge>}
                  {s.exists && <Badge variant="default" size="sm">{t('pages:agentGovernance.bindings.exists')}</Badge>}
                </label>
              ))}
            </div>
          )}
          {importSource && suggestions.length === 0 && !importResult && <p className="text-muted-foreground">{t('pages:agentGovernance.bindings.noSuggestions')}</p>}
          {importResult && <p className="text-sm">{importResult}</p>}
          <div className="flex justify-end gap-2">
            <button className="btn-secondary" onClick={() => setImportOpen(false)}>{t('common:actions.close')}</button>
            <button className="btn-primary" onClick={() => void runImport()} disabled={saving || picked.size === 0}>
              {t('pages:agentGovernance.bindings.importSelected', { count: picked.size })}
            </button>
          </div>
        </div>
      </Modal>
    </div>
  )
}
