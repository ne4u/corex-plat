import { FormEvent, Fragment, ReactNode, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Pencil, Plus, RefreshCw, Trash2, Workflow, X } from 'lucide-react'
import { backends, businessLogic, getErrorDetail, listeners } from '../services/api'
import { useDateTime } from '../contexts/DateTimeContext'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import { Badge, IconButton } from '../components/ui'

type Source = 'param' | 'query' | 'form' | 'path' | 'cookie'
type Action = 'log' | 'challenge' | 'block'

interface ObjectRef { source: Source; name: string }
interface Condition extends ObjectRef { value: string }

interface LogicRule {
  id: number
  name: string
  description: string | null
  enabled: boolean
  listener_ids: number[] | null
  backend_ids: number[] | null
  methods: string[] | null
  path: string
  conditions: Condition[] | null
  object_refs: ObjectRef[] | null
  claim: string | null
  missing_claim: 'violation' | 'ignore'
  ignore_case: boolean
  allowed_values: string[] | null
  exempt_expression: string | null
  action: Action
  status_code: number
  events_24h: number
  warnings: { code: string; items: string[] }[]
}

interface LogicEvent {
  id: number
  captured_at: string
  rule_id: number | null
  rule_name: string | null
  action: Action | null
  reason: string | null
  identity: string | null
  client_ip: string | null
  method: string | null
  host: string | null
  path: string | null
  source: string | null
  object: string | null
  status: number | null
  repeats: number
}

interface Scope { id: number; name: string; mode?: string }

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
const OBJECT_SOURCES: Source[] = ['param', 'query', 'form', 'path', 'cookie']
const CONDITION_SOURCES: Source[] = ['param', 'query', 'form', 'cookie']
const COMMON_CLAIMS = ['sub', 'user_id', 'uid', 'preferred_username', 'email', 'tenant_id', 'org_id']
const ACTIONS: Action[] = ['log', 'challenge', 'block']
const ACTION_VARIANT = { log: 'info', challenge: 'warning', block: 'error' } as const
const EVENT_LIMIT = 100
const TABLE = 'w-full text-sm text-start [&_th]:pe-4 [&_th]:whitespace-nowrap [&_td]:pe-4'

const emptyForm = () => ({
  name: '',
  description: '',
  enabled: true,
  path: '',
  methods: [] as string[],
  conditions: [] as Condition[],
  object_refs: [{ source: 'param', name: '' }] as ObjectRef[],
  claim: 'sub',
  missing_claim: 'violation' as LogicRule['missing_claim'],
  ignore_case: false,
  allowed_values: '',
  exempt_expression: '',
  action: 'log' as Action,
  status_code: 403,
  listener_ids: [] as number[],
  backend_ids: [] as number[],
})
type Form = ReturnType<typeof emptyForm>

const toForm = (r: LogicRule): Form => ({
  name: r.name,
  description: r.description || '',
  enabled: r.enabled,
  path: r.path,
  methods: r.methods || [],
  conditions: r.conditions || [],
  object_refs: r.object_refs || [],
  claim: r.claim || '',
  missing_claim: r.missing_claim,
  ignore_case: r.ignore_case,
  allowed_values: (r.allowed_values || []).join('\n'),
  exempt_expression: r.exempt_expression || '',
  action: r.action,
  status_code: r.status_code,
  listener_ids: r.listener_ids || [],
  backend_ids: r.backend_ids || [],
})

const toPayload = (f: Form) => ({
  ...f,
  description: f.description.trim() || null,
  exempt_expression: f.exempt_expression.trim() || null,
  allowed_values: f.allowed_values.split('\n').map((v) => v.trim()).filter(Boolean),
})

function Field({ label, htmlFor, hint, children }: { label: string; htmlFor?: string; hint?: string; children: ReactNode }) {
  return (
    <div>
      <label className="label" htmlFor={htmlFor}>{label}</label>
      {children}
      {hint && <p className="text-xs text-muted-foreground mt-1">{hint}</p>}
    </div>
  )
}

/** Rows of "source + name", with a value column for conditions. */
function RefRows<T extends ObjectRef>({ rows, sources, blank, label, addLabel, min = 0, onChange }: {
  rows: T[]
  sources: Source[]
  blank: T
  label: string
  addLabel: string
  min?: number
  onChange: (rows: T[]) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const patch = (i: number, change: Partial<Condition>) =>
    onChange(rows.map((r, n) => (n === i ? { ...r, ...change } : r)))
  return (
    <fieldset className="space-y-2">
      <legend className="label">{label}</legend>
      {rows.map((row, i) => (
        <div key={i} className="flex items-center gap-2">
          <select
            className="input !w-52 shrink-0"
            aria-label={`${label}: ${t('pages:businessLogic.form.source')}`}
            value={row.source}
            onChange={(e) => patch(i, { source: e.target.value as Source })}
          >
            {sources.map((s) => <option key={s} value={s}>{t(`pages:businessLogic.sources.${s}`)}</option>)}
          </select>
          <input
            className="input font-mono"
            aria-label={`${label}: ${t('pages:businessLogic.form.field')}`}
            placeholder={t('pages:businessLogic.form.field')}
            value={row.name}
            required
            onChange={(e) => patch(i, { name: e.target.value })}
          />
          {'value' in row && (
            <>
              <span className="text-muted-foreground">=</span>
              <input
                className="input font-mono"
                aria-label={`${label}: ${t('pages:businessLogic.form.value')}`}
                placeholder={t('pages:businessLogic.form.value')}
                value={String(row.value)}
                required
                onChange={(e) => patch(i, { value: e.target.value })}
              />
            </>
          )}
          <IconButton
            icon={X}
            aria-label={t('common:actions.remove')}
            disabled={rows.length <= min}
            onClick={() => onChange(rows.filter((_, n) => n !== i))}
          />
        </div>
      ))}
      {rows.length < 10 && (
        <button type="button" className="text-xs text-primary hover:underline flex items-center gap-1" onClick={() => onChange([...rows, blank])}>
          <Plus className="h-3 w-3" /> {addLabel}
        </button>
      )}
    </fieldset>
  )
}

function ScopeSelect({ id, options, value, onChange }: { id: string; options: Scope[]; value: number[]; onChange: (ids: number[]) => void }) {
  // A saved id that is gone stays listed so it can be deselected: dropping it
  // silently could widen the rule to everything.
  const stale = value.filter((v) => !options.some((o) => o.id === v))
  return (
    <select
      id={id}
      multiple
      className="input !h-24"
      value={value.map(String)}
      onChange={(e) => onChange(Array.from(e.target.selectedOptions).map((o) => Number(o.value)))}
    >
      {options.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
      {stale.map((v) => <option key={`stale-${v}`} value={v}>#{v}</option>)}
    </select>
  )
}

export default function BusinessLogic() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { items: rules, loading, reload } = useApiList<LogicRule>(businessLogic.rules)
  const [events, setEvents] = useState<LogicEvent[]>([])
  const [filter, setFilter] = useState({ rule: '', identity: '' })
  const [scopes, setScopes] = useState<{ listeners: Scope[]; backends: Scope[] }>({ listeners: [], backends: [] })
  const [editing, setEditing] = useState<LogicRule | null>(null)
  const [form, setForm] = useState<Form | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [formError, setFormError] = useState('')

  const loadEvents = useCallback(() => {
    businessLogic
      .events({ limit: EVENT_LIMIT, rule_id: filter.rule || undefined, identity: filter.identity || undefined })
      .then((r) => setEvents(r.data))
      .catch((e) => setError(getErrorDetail(e)))
  }, [filter])

  useEffect(loadEvents, [loadEvents])
  useEffect(() => {
    listeners.list()
      .then((r) => setScopes((s) => ({ ...s, listeners: r.data.filter((l: Scope) => (l.mode || 'http') === 'http') })))
      .catch(() => {})
    backends.list().then((r) => setScopes((s) => ({ ...s, backends: r.data }))).catch(() => {})
  }, [])

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => (f ? { ...f, [key]: value } : f))

  const open = (rule: LogicRule | null) => {
    setEditing(rule)
    setForm(rule ? toForm(rule) : emptyForm())
    setFormError('')
  }

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (!form) return
    setSaving(true)
    setFormError('')
    try {
      await (editing ? businessLogic.updateRule(editing.id, toPayload(form)) : businessLogic.createRule(toPayload(form)))
      setForm(null)
      reload()
    } catch (err) {
      setFormError(getErrorDetail(err))
    } finally {
      setSaving(false)
    }
  }

  const run = async (request: () => Promise<unknown>) => {
    setError('')
    try {
      await request()
      reload()
    } catch (e) {
      setError(getErrorDetail(e))
    }
  }
  const toggle = (r: LogicRule) => run(() => businessLogic.updateRule(r.id, toPayload({ ...toForm(r), enabled: !r.enabled })))
  const remove = (r: LogicRule) => {
    if (confirm(t('pages:businessLogic.confirmDelete', { name: r.name }))) run(() => businessLogic.removeRule(r.id))
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <Workflow className="h-5 w-5 text-primary" /> {t('pages:businessLogic.title')}
        </h2>
        <button onClick={() => open(null)} className="btn-primary flex items-center gap-1">
          <Plus className="h-4 w-4" /> {t('pages:businessLogic.addRule')}
        </button>
      </div>
      <p className="text-sm text-muted-foreground max-w-4xl">{t('pages:businessLogic.description')}</p>
      {error && <div className="text-sm text-red-400">{error}</div>}

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className={TABLE}>
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th className="py-2">{t('pages:businessLogic.table.enabled')}</th>
              <th>{t('pages:businessLogic.table.name')}</th>
              <th>{t('pages:businessLogic.table.request')}</th>
              <th>{t('pages:businessLogic.table.check')}</th>
              <th>{t('pages:businessLogic.table.action')}</th>
              <th>{t('pages:businessLogic.table.hits')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <Fragment key={r.id}>
                <tr className="border-t border-border first:border-0">
                  <td className="py-2">
                    <input type="checkbox" checked={r.enabled} onChange={() => toggle(r)} aria-label={t('pages:businessLogic.toggleLabel', { name: r.name })} />
                  </td>
                  <td>
                    <div className="font-medium">{r.name}</div>
                    {r.description && <div className="text-xs text-muted-foreground">{r.description}</div>}
                  </td>
                  <td className="text-xs font-mono">
                    {!!r.methods?.length && <span className="text-muted-foreground">{r.methods.join(', ')} </span>}
                    {r.path}
                    {(r.conditions || []).map((c, i) => (
                      <div key={i} className="text-muted-foreground">{t(`pages:businessLogic.sources.${c.source}`)} {c.name}={c.value}</div>
                    ))}
                  </td>
                  <td className="text-xs">
                    {(r.object_refs || []).map((o, i) => (
                      <div key={i}>{t(`pages:businessLogic.sources.${o.source}`)} <code>{o.name}</code></div>
                    ))}
                    <div className="text-muted-foreground">= <code>auth.claim.{r.claim}</code></div>
                  </td>
                  <td><Badge size="sm" variant={ACTION_VARIANT[r.action]}>{t(`pages:businessLogic.actions.${r.action}`)}</Badge></td>
                  <td>{r.events_24h}</td>
                  <td className="whitespace-nowrap space-x-1 text-end">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => open(r)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(r)} />
                  </td>
                </tr>
                {r.enabled && r.warnings.map((w) => (
                  <tr key={w.code}>
                    <td></td>
                    <td colSpan={6} className="pb-2 text-xs text-amber-400">
                      <AlertTriangle className="h-3 w-3 inline me-1" />
                      {t(`pages:businessLogic.warnings.${w.code}`, { items: w.items.join(', ') })}
                    </td>
                  </tr>
                ))}
              </Fragment>
            ))}
          </tbody>
        </table>
        {!loading && rules.length === 0 && <p className="text-sm text-muted-foreground py-4">{t('pages:businessLogic.empty')}</p>}
        <p className="text-xs text-muted-foreground mt-3">{t('pages:businessLogic.applyHint')}</p>
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3 overflow-x-auto">
        <div className="flex flex-wrap items-center gap-3">
          <h3 className="text-lg font-semibold me-auto">{t('pages:businessLogic.events.title')}</h3>
          <select
            className="input !w-56"
            aria-label={t('pages:businessLogic.events.rule')}
            value={filter.rule}
            onChange={(e) => setFilter({ ...filter, rule: e.target.value })}
          >
            <option value="">{t('pages:businessLogic.events.allRules')}</option>
            {rules.map((r) => <option key={r.id} value={r.id}>{r.name}</option>)}
          </select>
          {filter.identity && (
            <button className="btn-secondary flex items-center gap-1 text-xs" onClick={() => setFilter({ ...filter, identity: '' })}>
              {filter.identity} <X className="h-3 w-3" />
            </button>
          )}
          <IconButton icon={RefreshCw} aria-label={t('common:actions.refresh')} onClick={() => { loadEvents(); reload() }} />
        </div>
        <table className={TABLE}>
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th className="py-2">{t('pages:businessLogic.events.time')}</th>
              <th>{t('pages:businessLogic.events.rule')}</th>
              <th>{t('pages:businessLogic.events.user')}</th>
              <th>{t('pages:businessLogic.events.object')}</th>
              <th>{t('pages:businessLogic.table.request')}</th>
              <th>{t('pages:businessLogic.events.client')}</th>
              <th>{t('pages:businessLogic.events.result')}</th>
            </tr>
          </thead>
          <tbody>
            {events.map((ev) => (
              <tr key={ev.id} className="border-b border-border last:border-0 align-top">
                <td className="py-2 text-xs text-muted-foreground whitespace-nowrap">{formatDateTime(ev.captured_at)}</td>
                <td>{ev.rule_name}</td>
                <td className="text-xs font-mono">
                  {ev.identity ? (
                    <button className="hover:underline" title={t('pages:businessLogic.events.filterUser')} onClick={() => setFilter({ ...filter, identity: ev.identity || '' })}>
                      {ev.identity}
                    </button>
                  ) : '—'}
                </td>
                <td className="text-xs">
                  {ev.object ? <><code className="break-all">{ev.object}</code> <span className="text-muted-foreground">{ev.source}</span></> : ev.source}
                  {ev.reason && <div className="text-muted-foreground">{t(`pages:businessLogic.reasons.${ev.reason}`, ev.reason)}</div>}
                </td>
                <td className="text-xs font-mono break-all">{ev.method} {ev.host}{ev.path}</td>
                <td className="text-xs font-mono">{ev.client_ip}</td>
                <td>
                  {ev.action && (
                    <Badge size="sm" className="whitespace-nowrap" variant={ACTION_VARIANT[ev.action] || 'default'}>
                      {t(`pages:businessLogic.actions.${ev.action}`, ev.action)}{ev.status ? ` ${ev.status}` : ''}
                    </Badge>
                  )}
                  {ev.repeats > 0 && <div className="text-xs text-muted-foreground">{t('pages:businessLogic.events.repeats', { count: ev.repeats })}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {events.length === 0 && <p className="text-sm text-muted-foreground">{t('pages:businessLogic.events.empty')}</p>}
      </div>

      <Modal
        open={!!form}
        onClose={() => setForm(null)}
        title={editing ? t('pages:businessLogic.form.editTitle', { name: editing.name }) : t('pages:businessLogic.addRule')}
      >
        {form && (
          <form onSubmit={save} className="space-y-5">
            <div className="grid grid-cols-2 gap-4">
              <Field label={t('pages:businessLogic.table.name')} htmlFor="bl-name">
                <input id="bl-name" className="input" required maxLength={120} value={form.name} onChange={(e) => set('name', e.target.value)} />
              </Field>
              <Field label={t('pages:businessLogic.form.description')} htmlFor="bl-description">
                <input id="bl-description" className="input" value={form.description} onChange={(e) => set('description', e.target.value)} />
              </Field>
            </div>

            <Field label={t('pages:businessLogic.form.path')} htmlFor="bl-path" hint={t('pages:businessLogic.form.pathHint')}>
              <input id="bl-path" className="input font-mono" required placeholder="/invoice.php" value={form.path} onChange={(e) => set('path', e.target.value)} />
            </Field>
            <fieldset>
              <legend className="label">{t('pages:businessLogic.form.methods')}</legend>
              <div className="flex flex-wrap gap-x-4 gap-y-1">
                {METHODS.map((m) => (
                  <label key={m} className="flex items-center gap-1.5 text-xs font-mono">
                    <input
                      type="checkbox"
                      checked={form.methods.includes(m)}
                      onChange={(e) => set('methods', e.target.checked ? [...form.methods, m] : form.methods.filter((x) => x !== m))}
                    />
                    {m}
                  </label>
                ))}
              </div>
            </fieldset>
            <div>
              <RefRows
                rows={form.conditions}
                sources={CONDITION_SOURCES}
                blank={{ source: 'param', name: '', value: '' }}
                label={t('pages:businessLogic.form.conditions')}
                addLabel={t('pages:businessLogic.form.addCondition')}
                onChange={(rows) => set('conditions', rows)}
              />
              <p className="text-xs text-muted-foreground mt-1">{t('pages:businessLogic.form.conditionsHint')}</p>
            </div>

            <div className="border-t border-border pt-4">
              <RefRows
                rows={form.object_refs}
                sources={OBJECT_SOURCES}
                blank={{ source: 'param', name: '' }}
                label={t('pages:businessLogic.form.objects')}
                addLabel={t('pages:businessLogic.form.addObject')}
                min={1}
                onChange={(rows) => set('object_refs', rows)}
              />
              <p className="text-xs text-muted-foreground mt-1">{t('pages:businessLogic.form.objectsHint')}</p>
            </div>
            <div className="grid grid-cols-2 gap-4">
              <Field label={t('pages:businessLogic.form.claim')} htmlFor="bl-claim" hint={t('pages:businessLogic.form.claimHint')}>
                <input id="bl-claim" className="input font-mono" list="bl-claims" required value={form.claim} onChange={(e) => set('claim', e.target.value)} />
                <datalist id="bl-claims">{COMMON_CLAIMS.map((c) => <option key={c} value={c} />)}</datalist>
              </Field>
              <Field label={t('pages:businessLogic.form.missingClaim')} htmlFor="bl-missing" hint={t('pages:businessLogic.form.missingClaimHint')}>
                <select id="bl-missing" className="input" value={form.missing_claim} onChange={(e) => set('missing_claim', e.target.value as Form['missing_claim'])}>
                  <option value="violation">{t('pages:businessLogic.form.missingViolation')}</option>
                  <option value="ignore">{t('pages:businessLogic.form.missingIgnore')}</option>
                </select>
              </Field>
              <Field label={t('pages:businessLogic.form.allowedValues')} htmlFor="bl-allowed" hint={t('pages:businessLogic.form.allowedValuesHint')}>
                <textarea id="bl-allowed" className="input font-mono text-xs !h-20" placeholder={'me\nself'} value={form.allowed_values} onChange={(e) => set('allowed_values', e.target.value)} />
              </Field>
              <Field label={t('pages:businessLogic.form.exempt')} htmlFor="bl-exempt" hint={t('pages:businessLogic.form.exemptHint')}>
                <textarea id="bl-exempt" className="input font-mono text-xs !h-20" placeholder={'auth.claim["role"] = "support"'} value={form.exempt_expression} onChange={(e) => set('exempt_expression', e.target.value)} />
              </Field>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.ignore_case} onChange={(e) => set('ignore_case', e.target.checked)} />
              {t('pages:businessLogic.form.ignoreCase')}
            </label>

            <div className="grid grid-cols-2 gap-4 border-t border-border pt-4">
              <Field label={t('pages:businessLogic.table.action')} htmlFor="bl-action" hint={t('pages:businessLogic.form.actionHint')}>
                <select id="bl-action" className="input" value={form.action} onChange={(e) => set('action', e.target.value as Action)}>
                  {ACTIONS.map((a) => <option key={a} value={a}>{t(`pages:businessLogic.actions.${a}`)}</option>)}
                </select>
              </Field>
              {form.action === 'block' && (
                <Field label={t('pages:businessLogic.form.status')} htmlFor="bl-status">
                  <input id="bl-status" className="input" type="number" required min={400} max={599} value={form.status_code || ''} onChange={(e) => set('status_code', Number(e.target.value))} />
                </Field>
              )}
            </div>
            <div className="grid grid-cols-2 gap-4">
              <Field label={t('pages:businessLogic.form.listeners')} htmlFor="bl-listeners" hint={t('pages:businessLogic.form.scopeHint')}>
                <ScopeSelect id="bl-listeners" options={scopes.listeners} value={form.listener_ids} onChange={(ids) => set('listener_ids', ids)} />
              </Field>
              <Field label={t('pages:businessLogic.form.backends')} htmlFor="bl-backends">
                <ScopeSelect id="bl-backends" options={scopes.backends} value={form.backend_ids} onChange={(ids) => set('backend_ids', ids)} />
              </Field>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.enabled} onChange={(e) => set('enabled', e.target.checked)} />
              {t('pages:businessLogic.form.enabled')}
            </label>

            {formError && <div role="alert" className="text-sm text-red-400">{formError}</div>}
            <div className="flex justify-end gap-2">
              <button type="button" className="btn-secondary" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
              <button type="submit" className="btn-primary" disabled={saving}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
            </div>
          </form>
        )}
      </Modal>
    </div>
  )
}
