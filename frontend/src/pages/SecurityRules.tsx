import React, { useState, useMemo } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { ShieldCheck, GripVertical, Plus, Clock, Shield, Pencil, Trash2, WandSparkles } from 'lucide-react'
import { securityRules, listeners, errorPages, getErrorDetail } from '../services/api'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import ExpressionEditor from '../components/ExpressionEditor'
import { IconButton } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'
import SecurityRuleWizard from '../components/wizard/SecurityRuleWizard'

interface SecurityRule {
  id: number
  name: string
  enabled: boolean
  priority: number
  listener_ids: number[]
  expression: string
  expression_ast: any
  action: string
  log: boolean
  no_log: boolean
  status_code: number | null
  redirect_url: string | null
  redirect_code: number | null
  error_page_id: number | null
  challenge_mode?: 'captcha' | 'pow'
  created_at: string
  updated_at: string
}

interface Listener {
  id: number
  name: string
  enabled: boolean
}

const ACTIONS = [
  { value: 'block', labelKey: 'securityRules.actions.block' },
  { value: 'allow', labelKey: 'securityRules.actions.allow' },
  { value: 'redirect', labelKey: 'securityRules.actions.redirect' },
  { value: 'custom_response', labelKey: 'securityRules.actions.customResponse' },
  { value: 'challenge', labelKey: 'securityRules.actions.challenge' },
  { value: 'skip_rules', labelKey: 'securityRules.actions.skipRules' },
  { value: 'skip_rules_ratelimit', labelKey: 'securityRules.actions.skipRulesRatelimit' },
  { value: 'skip_rules_waf', labelKey: 'securityRules.actions.skipRulesWaf' },
  { value: 'skip_all', labelKey: 'securityRules.actions.skipAll' },
  { value: 'log', labelKey: 'securityRules.actions.log' },
] as const

export default function SecurityRules() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { items: rules, reload } = useApiList<SecurityRule>(securityRules.list)
  const { items: listenerList } = useApiList<Listener>(listeners.list)
  const { items: errorPageList } = useApiList<{ id: number; code: number; content_type: string }>(errorPages.list)
  const [modalOpen, setModalOpen] = useState(false)
  const [wizardOpen, setWizardOpen] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [form, setForm] = useState(initialForm())
  const [error, setError] = useState('')
  const [dragOverId, setDragOverId] = useState<number | null>(null)
  // '' = all rules, 'global' = unscoped rules only, '<id>' = rules that
  // apply to that listener (unscoped + scoped to it — matches the backend's
  // rules_for_listener semantics).
  const [listenerFilter, setListenerFilter] = useState<string>('')

  function initialForm() {
    return {
      name: '', enabled: true, listener_ids: [] as number[],
      expression: '', action: 'block', log: true, no_log: false, status_code: null as number | null,
      redirect_url: '' as string, redirect_code: null as number | null,
      error_page_id: null as number | null,
      challenge_mode: 'captcha' as 'captcha' | 'pow',
    }
  }

  const openAdd = () => {
    setEditing(null)
    setForm(initialForm())
    setError('')
    setModalOpen(true)
  }

  const openEdit = (r: SecurityRule) => {
    setEditing(r.id)
    setForm({
      name: r.name, enabled: r.enabled, listener_ids: r.listener_ids || [],
      expression: r.expression, action: r.action, log: r.log, no_log: r.no_log ?? false,
      status_code: r.status_code,
      redirect_url: r.redirect_url || '', redirect_code: r.redirect_code,
      error_page_id: r.error_page_id,
      challenge_mode: r.challenge_mode ?? 'captcha',
    })
    setError('')
    setModalOpen(true)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      if (editing) {
        await securityRules.update(editing, form)
      } else {
        await securityRules.create(form)
      }
      setModalOpen(false)
      reload()
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const remove = async (r: SecurityRule) => {
    if (!window.confirm(t('securityRules.confirmDelete', { name: r.name }))) return
    try {
      await securityRules.remove(r.id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const toggleEnabled = async (r: SecurityRule) => {
    try {
      await securityRules.update(r.id, { ...r, enabled: !r.enabled })
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const reorder = async (draggedId: number, targetId: number) => {
    if (draggedId === targetId) return
    const newList = [...rules]
    const from = newList.findIndex(r => r.id === draggedId)
    const to = newList.findIndex(r => r.id === targetId)
    if (from < 0 || to < 0) return
    const [moved] = newList.splice(from, 1)
    newList.splice(to, 0, moved)
    const orderedIds = newList.map(r => r.id)
    try {
      await securityRules.reorder(orderedIds)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const actionLabel = (a: string) => {
    const found = ACTIONS.find(x => x.value === a)
    return found ? t(found.labelKey) : a
  }

  // Single flat list sorted by priority — position in the list IS the
  // evaluation order. Scope only filters which listeners a rule applies to;
  // it does not affect ordering. The listener filter below answers "which
  // rules fire on listener X" (unscoped rules apply to every listener).
  const listenerName = (id: number) => listenerList.find(l => l.id === id)?.name ?? `#${id}`

  const visibleRules = useMemo(() => {
    if (!listenerFilter) return rules
    if (listenerFilter === 'global') return rules.filter(r => !r.listener_ids || r.listener_ids.length === 0)
    const lid = Number(listenerFilter)
    return rules.filter(r => !r.listener_ids || r.listener_ids.length === 0 || r.listener_ids.includes(lid))
  }, [rules, listenerFilter])

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <ShieldCheck className="h-5 w-5 text-primary" /> {t('securityRules.title')}
        </h2>
        <div className="flex gap-2">
          <button onClick={() => setWizardOpen(true)} className="btn-secondary flex items-center gap-1">
            <WandSparkles className="h-4 w-4" /> {t('wizards.common.launch')}
          </button>
          <button onClick={openAdd} className="btn-primary flex items-center gap-1">
            <Plus className="h-4 w-4" /> {t('securityRules.addRule')}
          </button>
        </div>
      </div>
      {wizardOpen && <SecurityRuleWizard onClose={() => setWizardOpen(false)} onDone={reload} />}

      {/* Execution order banner */}
      <div className="rounded-lg border border-border bg-card shadow-sm p-3">
        <div className="flex items-center gap-3 text-sm text-muted-foreground">
          <span className="text-secondary-foreground font-medium">{t('securityRules.executionOrder')}</span>
          <div className="flex items-center gap-2">
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-primary/20 text-primary font-medium">
              <span className="w-5 h-5 rounded-full bg-primary text-white text-xs flex items-center justify-center">1</span>
              {t('securityRules.securityRulesPhase')}
            </span>
            <span className="text-subtle">→</span>
            <Link to="/rate-limits" className="inline-flex items-center gap-1 px-2 py-0.5 rounded hover:bg-muted">
              <span className="w-5 h-5 rounded-full bg-subtle text-secondary-foreground text-xs flex items-center justify-center">2</span>
              <Clock className="h-3 w-3" /> {t('securityRules.rateLimitingPhase')}
            </Link>
            <span className="text-subtle">→</span>
            <Link to="/waf" className="inline-flex items-center gap-1 px-2 py-0.5 rounded hover:bg-muted">
              <span className="w-5 h-5 rounded-full bg-subtle text-secondary-foreground text-xs flex items-center justify-center">3</span>
              <Shield className="h-3 w-3" /> {t('securityRules.wafSignaturesPhase')}
            </Link>
          </div>
          <span className="text-xs text-muted-foreground ms-2">{t('securityRules.skipActionsNote')}</span>
        </div>
      </div>

      {/* Flat rules table — row position is the real evaluation order */}
      {rules.length === 0 ? (
        <div className="rounded-lg border border-border bg-card shadow-sm p-4 text-muted-foreground">{t('securityRules.noRulesYet')}</div>
      ) : (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
          <div className="flex items-center gap-2 mb-3">
            <label htmlFor="sr-listener-filter" className="text-sm text-muted-foreground whitespace-nowrap">{t('securityRules.filterByListener')}</label>
            <select
              id="sr-listener-filter"
              className="input w-auto"
              value={listenerFilter}
              onChange={e => setListenerFilter(e.target.value)}
            >
              <option value="">{t('securityRules.showAllRules')}</option>
              <option value="global">{t('securityRules.globalOnly')}</option>
              {listenerList.map(l => (
                <option key={l.id} value={String(l.id)}>{l.name}</option>
              ))}
            </select>
          </div>
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border">
              <tr>
                <th className="p-2 w-8"></th>
                <th className="p-2 w-16">{t('securityRules.tableHeaders.order')}</th>
                <th className="p-2">{t('securityRules.tableHeaders.name')}</th>
                <th className="p-2 w-44">{t('securityRules.tableHeaders.listeners')}</th>
                <th className="p-2 w-24">{t('securityRules.tableHeaders.enabled')}</th>
                <th className="p-2 w-40 whitespace-nowrap">{t('securityRules.tableHeaders.action')}</th>
                <th className="p-2">{t('securityRules.tableHeaders.expression')}</th>
                <th className="p-2 w-40">{t('securityRules.tableHeaders.updated')}</th>
                <th className="p-2 w-28"></th>
              </tr>
            </thead>
            <tbody>
              {visibleRules.length === 0 ? (
                <tr className="border-b border-border">
                  <td colSpan={9} className="p-4 text-sm text-muted-foreground">
                    {listenerFilter === 'global' ? t('securityRules.noRulesForAllListeners') : t('securityRules.noRulesForListener')}
                  </td>
                </tr>
              ) : (
                visibleRules.map(r => (
                  <tr
                    key={r.id}
                    className={`border-b border-border ${dragOverId === r.id ? 'bg-muted' : ''}`}
                    draggable
                    onDragStart={(e) => { e.dataTransfer.setData('text/plain', String(r.id)); e.dataTransfer.effectAllowed = 'move' }}
                    onDragOver={(e) => { e.preventDefault(); setDragOverId(r.id) }}
                    onDrop={(e) => { e.preventDefault(); const dragged = Number(e.dataTransfer.getData('text/plain')); if (dragged !== r.id) { setDragOverId(null); reorder(dragged, r.id) } }}
                    onDragEnd={() => setDragOverId(null)}
                  >
                    <td className="p-2 cursor-grab"><GripVertical className="h-4 w-4 text-muted-foreground" /></td>
                    <td className="p-2 text-muted-foreground">{r.priority + 1}</td>
                    <td className="p-2 font-medium">{r.name}</td>
                    <td className="p-2">
                      {!r.listener_ids || r.listener_ids.length === 0 ? (
                        <span className="px-2 py-0.5 rounded text-xs bg-primary/20 text-primary whitespace-nowrap">{t('securityRules.allListeners')}</span>
                      ) : (
                        <div className="flex flex-wrap gap-1">
                          {r.listener_ids.map(id => (
                            <span key={id} className="px-2 py-0.5 rounded text-xs bg-muted text-secondary-foreground whitespace-nowrap">{listenerName(id)}</span>
                          ))}
                        </div>
                      )}
                    </td>
                    <td className="p-2">
                      <button
                        onClick={() => toggleEnabled(r)}
                        className={`px-2 py-0.5 rounded text-xs font-medium ${r.enabled ? 'bg-green-500/20 text-green-400' : 'bg-subtle text-muted-foreground'}`}
                      >
                        {r.enabled ? t('common:status.enabled') : t('common:status.disabled')}
                      </button>
                    </td>
                    <td className="p-2 whitespace-nowrap">
                      <span className={`px-2 py-0.5 rounded text-xs ${
                        r.action === 'block' ? 'bg-red-500/20 text-red-400' :
                        r.action === 'allow' ? 'bg-green-500/20 text-green-400' :
                        r.action === 'redirect' ? 'bg-yellow-500/20 text-yellow-400' :
                        r.action === 'custom_response' ? 'bg-purple-500/20 text-purple-400' :
                        r.action === 'challenge' ? 'bg-cyan-500/20 text-cyan-400' :
                        'bg-blue-500/20 text-blue-400'
                      }`}>{actionLabel(r.action)}</span>
                      {r.action === 'challenge' && r.challenge_mode === 'pow' && (
                        <span className="ml-1 px-1.5 py-0.5 rounded text-[10px] bg-cyan-500/10 text-cyan-300">
                          {t('securityRules.challengeModes.powShort')}
                        </span>
                      )}
                    </td>
                    <td className="p-2 text-xs text-muted-foreground max-w-xs truncate" title={r.expression}>
                      <code className="text-secondary-foreground">{r.expression}</code>
                    </td>
                    <td className="p-2 text-xs text-muted-foreground whitespace-nowrap">{formatDateTime(r.updated_at)}</td>
                    <td className="p-2 whitespace-nowrap">
                      <div className="flex gap-1">
                        <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEdit(r)} />
                        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(r)} />
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* Add/Edit modal */}
      <Modal open={modalOpen} onClose={() => setModalOpen(false)} title={editing ? t('securityRules.modal.editTitle') : t('securityRules.modal.addTitle')}>
        <form onSubmit={submit} className="space-y-4">
          {error && <div className="bg-red-500/10 border border-red-500/30 text-red-400 rounded p-3 text-sm">{error}</div>}

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.name')}</label>
              <input
                className="input w-full"
                value={form.name}
                onChange={e => setForm({ ...form, name: e.target.value })}
                placeholder={t('securityRules.modal.namePlaceholder')}
                required
              />
            </div>
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.action')}</label>
              <select
                className="input w-full"
                value={form.action}
                onChange={e => setForm({ ...form, action: e.target.value })}
              >
                {ACTIONS.map(a => <option key={a.value} value={a.value}>{t(a.labelKey)}</option>)}
              </select>
            </div>
          </div>

          <div className="grid grid-cols-3 gap-4">
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.enabled')}</label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.enabled}
                  onChange={e => setForm({ ...form, enabled: e.target.checked })}
                />
                <span className="text-sm">{form.enabled ? t('common:status.enabled') : t('common:status.disabled')}</span>
              </label>
            </div>
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.logAction')}</label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.log}
                  onChange={e => setForm({ ...form, log: e.target.checked })}
                />
                <span className="text-sm">{form.log ? t('common:actions.yes') : t('common:actions.no')}</span>
              </label>
            </div>
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.suppressRequestLog')}</label>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={form.no_log}
                  onChange={e => setForm({ ...form, no_log: e.target.checked })}
                />
                <span className="text-sm">{form.no_log ? t('common:actions.yes') : t('common:actions.no')}</span>
              </label>
            </div>
            {form.action === 'block' && (
              <div>
                <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.statusCode')}</label>
                <input
                  type="number"
                  className="input w-full"
                  value={form.status_code ?? ''}
                  onChange={e => setForm({ ...form, status_code: e.target.value ? Number(e.target.value) : null })}
                  placeholder="403"
                  min={100}
                  max={599}
                />
              </div>
            )}
            {form.action === 'custom_response' && (
              <div>
                <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.statusCode')}</label>
                <input
                  type="number"
                  className="input w-full"
                  value={form.status_code ?? ''}
                  onChange={e => setForm({ ...form, status_code: e.target.value ? Number(e.target.value) : null })}
                  placeholder="403"
                  min={100}
                  max={599}
                />
              </div>
            )}
          </div>

          {/* Redirect URL + code */}
          {form.action === 'redirect' && (
            <div className="grid grid-cols-3 gap-4">
              <div className="col-span-2">
                <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.redirectUrl')}</label>
                <input
                  className="input w-full"
                  value={form.redirect_url}
                  onChange={e => setForm({ ...form, redirect_url: e.target.value })}
                  placeholder="https://example.com/blocked"
                  required
                />
              </div>
              <div>
                <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.redirectCode')}</label>
                <input
                  type="number"
                  className="input w-full"
                  value={form.redirect_code ?? ''}
                  onChange={e => setForm({ ...form, redirect_code: e.target.value ? Number(e.target.value) : null })}
                  placeholder="302"
                  min={300}
                  max={399}
                />
              </div>
            </div>
          )}

          {/* Challenge action note */}
          {form.action === 'challenge' && (
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.challengeMode')}</label>
              <select
                className="input w-full"
                value={form.challenge_mode}
                onChange={e => setForm({ ...form, challenge_mode: e.target.value as 'captcha' | 'pow' })}
              >
                <option value="captcha">{t('securityRules.challengeModes.captcha')}</option>
                <option value="pow">{t('securityRules.challengeModes.pow')}</option>
              </select>
              {form.challenge_mode === 'pow' && (
                <p className="text-xs text-muted-foreground mt-1">{t('securityRules.challengeModes.powHint')}</p>
              )}
            </div>
          )}
          {form.action === 'challenge' && (
            <div className="text-xs text-muted-foreground">
              <span dangerouslySetInnerHTML={{ __html: t('securityRules.challengeNote') }} />
              {form.redirect_url && <span className="block mt-1">{t('securityRules.challengeCustomUrl', { url: form.redirect_url })}</span>}
            </div>
          )}

          {/* Custom response page selector */}
          {form.action === 'custom_response' && (
            <div>
              <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.customResponsePage')}</label>
              <select
                className="input w-full"
                value={form.error_page_id ?? ''}
                onChange={e => setForm({ ...form, error_page_id: e.target.value ? Number(e.target.value) : null })}
              >
                <option value="">{t('securityRules.modal.selectPage')}</option>
                {errorPageList.map(ep => (
                  <option key={ep.id} value={ep.id}>{ep.code} — {ep.content_type}</option>
                ))}
              </select>
            </div>
          )}

          {/* Listener scope */}
          <div>
            <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.modal.listenerScope')}</label>
            <div className="flex items-center gap-4 mb-2">
              <label className="flex items-center gap-1">
                <input
                  type="radio"
                  checked={form.listener_ids.length === 0}
                  onChange={() => setForm({ ...form, listener_ids: [] })}
                />
                <span className="text-sm">{t('securityRules.modal.allListeners')}</span>
              </label>
              <label className="flex items-center gap-1">
                <input
                  type="radio"
                  checked={form.listener_ids.length > 0}
                  onChange={() => setForm({ ...form, listener_ids: listenerList.length ? [listenerList[0].id] : [] })}
                />
                <span className="text-sm">{t('securityRules.modal.selectedListeners')}</span>
              </label>
            </div>
            {form.listener_ids.length > 0 && (
              <div className="flex flex-wrap gap-2">
                {listenerList.map(l => (
                  <label key={l.id} className="flex items-center gap-1 px-2 py-1 rounded bg-muted text-sm">
                    <input
                      type="checkbox"
                      checked={form.listener_ids.includes(l.id)}
                      onChange={e => {
                        if (e.target.checked) setForm({ ...form, listener_ids: [...form.listener_ids, l.id] })
                        else setForm({ ...form, listener_ids: form.listener_ids.filter(id => id !== l.id) })
                      }}
                    />
                    {l.name}
                  </label>
                ))}
              </div>
            )}
          </div>

          {/* Expression editor */}
          <ExpressionEditor
            value={form.expression}
            onChange={expr => setForm({ ...form, expression: expr })}
            validate={securityRules.validate}
          />

          <div className="flex justify-end gap-2 pt-2">
            <button type="button" onClick={() => setModalOpen(false)} className="btn-secondary">{t('securityRules.modal.cancel')}</button>
            <button type="submit" className="btn-primary">{editing ? t('securityRules.modal.update') : t('securityRules.modal.create')}</button>
          </div>
        </form>
      </Modal>
    </div>
  )
}
