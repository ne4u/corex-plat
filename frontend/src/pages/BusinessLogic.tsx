import { FormEvent, Fragment, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, Pencil, Plus, RefreshCw, Trash2, Workflow, X } from 'lucide-react'
import { backends, businessLogic, getErrorDetail, listeners } from '../services/api'
import { useDateTime } from '../contexts/DateTimeContext'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import { DurationInput, EndpointFields, EndpointSummary, Field, RefRows, ScopeSelect, TABLE } from '../components/businessLogic/fields'
import {
  Condition, formatSeconds, Limits, ObjectRef, Page, pageName, Pages, parseLines, parseStatuses, RuleUsage, Scope, Source, Step, toStep,
  toStepForm,
} from '../components/businessLogic/model'
import LimitsEditor from '../components/businessLogic/LimitsEditor'
import LoginsCard, { LogicLogin } from '../components/businessLogic/LoginsCard'
import PagesCard from '../components/businessLogic/PagesCard'
import StepsEditor from '../components/businessLogic/StepsEditor'
import { Badge, IconButton } from '../components/ui'

type Action = 'log' | 'challenge' | 'block'
type RuleType = 'claim_match' | 'login_match' | 'enumeration' | 'unseen' | 'sequence'

interface LogicRule {
  id: number
  name: string
  description: string | null
  enabled: boolean
  rule_type: RuleType
  listener_ids: number[] | null
  backend_ids: number[] | null
  methods: string[] | null
  path: string
  conditions: Condition[] | null
  object_refs: ObjectRef[] | null
  claim: string | null
  login_ids: number[] | null
  steps: Step[] | null
  window_seconds: number
  max_objects: number
  max_denied: number
  denied_statuses: number[] | null
  denied_location: string | null
  denied_texts: string[] | null
  missing_claim: 'violation' | 'ignore'
  on_unavailable: 'allow' | 'deny'
  ignore_case: boolean
  allowed_values: string[] | null
  exempt_expression: string | null
  action: Action
  status_code: number
  ban_seconds: number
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

const RULE_TYPES: RuleType[] = ['claim_match', 'login_match', 'enumeration', 'unseen', 'sequence']
const OBJECT_SOURCES: Source[] = ['param', 'query', 'form', 'path', 'cookie']
const COMMON_CLAIMS = ['sub', 'user_id', 'uid', 'preferred_username', 'email', 'tenant_id', 'org_id']
const ACTIONS: Action[] = ['log', 'challenge', 'block']
const ACTION_VARIANT = { log: 'info', challenge: 'warning', block: 'error' } as const
const EVENT_LIMIT = 100
const NEW_LIMITS: Limits = {
  count_by: 'login',
  window_seconds: 3600,
  max_objects: 100,
  max_denied: 20,
  denied_statuses: '401, 403, 404',
  denied_location: '',
  denied_texts: '',
}

const emptyForm = () => ({
  name: '',
  description: '',
  enabled: true,
  rule_type: 'claim_match' as RuleType,
  path: '',
  methods: [] as string[],
  conditions: [] as Condition[],
  object_refs: [{ source: 'param', name: '' }] as ObjectRef[],
  claim: 'sub',
  login_ids: [] as number[],
  steps: [toStepForm({ kind: 'login' })],
  ...NEW_LIMITS,
  /** How long a shown ID is remembered: the window of an `unseen` rule. */
  shown_seconds: 86400,
  missing_claim: 'violation' as LogicRule['missing_claim'],
  on_unavailable: 'allow' as LogicRule['on_unavailable'],
  ignore_case: false,
  allowed_values: '',
  exempt_expression: '',
  action: 'log' as Action,
  status_code: 403,
  ban_seconds: 0,
  listener_ids: [] as number[],
  backend_ids: [] as number[],
})
type Form = ReturnType<typeof emptyForm>

const toLimits = (r: LogicRule): Limits => (r.rule_type === 'enumeration' ? {
  count_by: r.login_ids?.length ? 'login' : 'token',
  window_seconds: r.window_seconds,
  max_objects: r.max_objects,
  max_denied: r.max_denied,
  denied_statuses: r.max_denied ? (r.denied_statuses || []).join(', ') : NEW_LIMITS.denied_statuses,
  denied_location: r.denied_location || '',
  denied_texts: (r.denied_texts || []).join('\n'),
} : NEW_LIMITS)

const toForm = (r: LogicRule): Form => ({
  name: r.name,
  description: r.description || '',
  enabled: r.enabled,
  rule_type: r.rule_type,
  path: r.path,
  methods: r.methods || [],
  conditions: r.conditions || [],
  object_refs: r.object_refs?.length ? r.object_refs : emptyForm().object_refs,
  claim: r.claim || 'sub',
  login_ids: r.login_ids || [],
  steps: r.steps?.length ? r.steps.map(toStepForm) : emptyForm().steps,
  ...toLimits(r),
  shown_seconds: r.rule_type === 'unseen' ? r.window_seconds : emptyForm().shown_seconds,
  missing_claim: r.missing_claim,
  on_unavailable: r.on_unavailable,
  ignore_case: r.ignore_case,
  allowed_values: (r.allowed_values || []).join('\n'),
  exempt_expression: r.exempt_expression || '',
  action: r.action,
  status_code: r.status_code,
  ban_seconds: r.ban_seconds,
  listener_ids: r.listener_ids || [],
  backend_ids: r.backend_ids || [],
})

/** A rule for an endpoint from discovery: who opens how many IDs there. */
const fromPage = (p: Page): Form => ({
  ...emptyForm(),
  name: pageName(p).slice(0, 120),
  rule_type: 'enumeration',
  path: p.path,
  conditions: p.conditions,
  object_refs: [p.object_ref],
  count_by: !p.login_ids.length && p.verified_tokens ? 'token' : 'login',
  login_ids: p.login_ids,
  listener_ids: [p.listener_id],
})

const usesLogin = (f: Pick<Form, 'rule_type' | 'steps' | 'count_by'>) =>
  f.rule_type === 'login_match'
  || f.rule_type === 'unseen'
  || (f.rule_type === 'sequence' && f.steps[0]?.kind === 'login')
  || (f.rule_type === 'enumeration' && f.count_by === 'login')
const usesToken = (f: Form) =>
  f.rule_type === 'claim_match'
  || (f.rule_type === 'sequence' && f.steps[0]?.kind === 'token')
  || (f.rule_type === 'enumeration' && f.count_by === 'token')
/** Whether IDs have to be someone's, the token's or the login's. */
const comparesIds = (f: Form) => f.rule_type === 'claim_match' || f.rule_type === 'login_match'
/** Whether the rule asks about something that happened before the request. */
const usesHistory = (f: Form) => usesLogin(f) || (f.rule_type === 'sequence' && f.steps.some((s) => s.kind === 'request'))

/** Where the texts are that differ by type. */
const hints = (f: Form) => (f.rule_type === 'enumeration' ? 'limits' : f.rule_type === 'unseen' ? 'shown' : 'form')

/** Fields the form hides for the chosen type may be half filled in, so they
 *  are left out. */
const toPayload = (form: Form) => {
  const { count_by, window_seconds, max_objects, max_denied, denied_statuses, denied_location, denied_texts, shown_seconds, ...f } = form
  return {
    ...f,
    ...(f.rule_type === 'enumeration' && { window_seconds, max_objects, max_denied }),
    ...(f.rule_type === 'unseen' && { window_seconds: shown_seconds }),
    ...(f.rule_type === 'enumeration' && max_denied > 0 && {
      denied_statuses: parseStatuses(denied_statuses),
      denied_location: denied_location.trim() || null,
      denied_texts: parseLines(denied_texts),
    }),
    object_refs: f.rule_type === 'sequence' ? [] : f.object_refs,
    claim: f.rule_type === 'claim_match' ? f.claim : null,
    login_ids: usesLogin({ ...f, count_by }) ? f.login_ids : [],
    steps: f.rule_type === 'sequence' ? f.steps.map(toStep) : [],
    ban_seconds: f.rule_type !== 'sequence' && f.action === 'block' ? f.ban_seconds : 0,
    description: f.description.trim() || null,
    exempt_expression: f.exempt_expression.trim() || null,
    allowed_values: parseLines(f.allowed_values),
  }
}

export default function BusinessLogic() {
  const { t, i18n } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { items: rules, loading, reload: reloadRules } = useApiList<LogicRule>(businessLogic.rules)
  const { items: logins, reload: reloadLogins } = useApiList<LogicLogin>(businessLogic.logins)
  const [events, setEvents] = useState<LogicEvent[]>([])
  const [filter, setFilter] = useState({ rule: '', identity: '' })
  const [found, setFound] = useState<Pages | null>(null)
  const [usage, setUsage] = useState<RuleUsage | null>(null)
  const [scopes, setScopes] = useState<{ listeners: Scope[]; backends: Scope[] }>({ listeners: [], backends: [] })
  const [editing, setEditing] = useState<LogicRule | null>(null)
  const [form, setForm] = useState<Form | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [formError, setFormError] = useState('')

  // Each list says something about the other: a login's rules, a rule's warnings.
  const reload = () => {
    reloadRules()
    reloadLogins()
    loadPages()
  }

  const loadPages = useCallback(() => {
    businessLogic.pages().then((r) => setFound(r.data)).catch(() => {})
  }, [])

  const loadEvents = useCallback(() => {
    businessLogic
      .events({ limit: EVENT_LIMIT, rule_id: filter.rule || undefined, identity: filter.identity || undefined })
      .then((r) => setEvents(r.data))
      .catch((e) => setError(getErrorDetail(e)))
  }, [filter])

  useEffect(loadEvents, [loadEvents])
  useEffect(loadPages, [loadPages])
  useEffect(() => {
    listeners.list()
      .then((r) => setScopes((s) => ({ ...s, listeners: r.data.filter((l: Scope) => (l.mode || 'http') === 'http') })))
      .catch(() => {})
    backends.list().then((r) => setScopes((s) => ({ ...s, backends: r.data }))).catch(() => {})
  }, [])

  const set = <K extends keyof Form>(key: K, value: Form[K]) => setForm((f) => (f ? { ...f, [key]: value } : f))

  /** No page shows what a cookie holds. */
  const setType = (rule_type: RuleType) => setForm((f) => (f ? {
    ...f,
    rule_type,
    object_refs: f.object_refs.map((r) => (rule_type === 'unseen' && r.source === 'cookie' ? { ...r, source: 'param' } : r)),
  } : f))

  const open = (rule: LogicRule | null, page?: Page) => {
    setEditing(rule)
    setForm(rule ? toForm(rule) : page ? fromPage(page) : emptyForm())
    setFormError('')
  }

  // Suggestions are extra: without them the form works as it is.
  const counting = editing?.rule_type === 'enumeration' ? editing.id : null
  useEffect(() => {
    setUsage(null)
    if (!counting) return undefined
    let current = true
    businessLogic.usage(counting).then((r) => { if (current) setUsage(r.data) }).catch(() => {})
    return () => { current = false }
  }, [counting, editing])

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

  const loginNames = (r: LogicRule) => (r.login_ids || []).map((id) => logins.find((l) => l.id === id)?.name || `#${id}`).join(', ')
  const describeStep = (r: LogicRule, step: Step) => {
    if (step.kind === 'login') return `${t('pages:businessLogic.steps.login')}: ${loginNames(r)}`
    if (step.kind === 'token') return `${t('pages:businessLogic.steps.token')}: ${step.claim}`
    return [step.methods?.join(', '), step.path].filter(Boolean).join(' ')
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
                    <EndpointSummary {...r} />
                  </td>
                  <td className="text-xs">
                    {(r.object_refs || []).map((o, i) => (
                      <div key={i}>{t(`pages:businessLogic.sources.${o.source}`)} <code>{o.name}</code></div>
                    ))}
                    {r.rule_type === 'claim_match' && <div className="text-muted-foreground">= <code>auth.claim.{r.claim}</code></div>}
                    {r.rule_type === 'login_match' && (
                      <div className="text-muted-foreground">= {t('pages:businessLogic.usernameAt', { logins: loginNames(r) })}</div>
                    )}
                    {r.rule_type === 'enumeration' && ([['objects', r.max_objects], ['denied', r.max_denied]] as const).map(([what, limit]) => limit > 0 && (
                      <div key={what} className="text-muted-foreground">
                        {t(`pages:businessLogic.limits.${what}`, { limit, time: formatSeconds(r.window_seconds, i18n.language) })}
                      </div>
                    ))}
                    {r.rule_type === 'unseen' && (
                      <div className="text-muted-foreground">
                        {t('pages:businessLogic.shown.summary', { time: formatSeconds(r.window_seconds, i18n.language) })}
                      </div>
                    )}
                    {(r.steps || []).map((s, i) => (
                      <div key={i}>
                        {i + 1}. {describeStep(r, s)} <span className="text-muted-foreground">({formatSeconds(s.within_seconds, i18n.language)})</span>
                      </div>
                    ))}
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

      <LoginsCard logins={logins} scopes={scopes} onChanged={reload} />

      {found && <PagesCard found={found} listeners={scopes.listeners} onAdd={(page) => open(null, page)} />}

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
                  {ev.object && <code className="break-all">{ev.object}</code>}{' '}
                  <span className={ev.object ? 'text-muted-foreground' : ''}>
                    {ev.source?.startsWith('step:') ? t('pages:businessLogic.steps.number', { number: ev.source.slice(5) }) : ev.source}
                  </span>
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

            <Field label={t('pages:businessLogic.form.type')} htmlFor="bl-type">
              <select id="bl-type" className="input" value={form.rule_type} onChange={(e) => setType(e.target.value as RuleType)}>
                {RULE_TYPES.map((r) => <option key={r} value={r}>{t(`pages:businessLogic.types.${r}`)}</option>)}
              </select>
            </Field>

            <EndpointFields
              id="bl"
              value={form}
              pathHint={t('pages:businessLogic.form.pathHint')}
              conditionsHint={t('pages:businessLogic.form.conditionsHint')}
              onChange={(change) => setForm({ ...form, ...change })}
            />

            <div className="border-t border-border pt-4">
              {form.rule_type === 'sequence' ? (
                <StepsEditor steps={form.steps} onChange={(steps) => set('steps', steps)} />
              ) : (
                <>
                  <RefRows
                    rows={form.object_refs}
                    sources={OBJECT_SOURCES.filter((s) => s !== 'cookie' || form.rule_type !== 'unseen')}
                    blank={{ source: 'param', name: '' }}
                    label={t('pages:businessLogic.form.objects')}
                    addLabel={t('pages:businessLogic.form.addObject')}
                    min={1}
                    onChange={(rows) => set('object_refs', rows)}
                  />
                  <p className="text-xs text-muted-foreground mt-1">
                    {t(`pages:businessLogic.${hints(form)}.objectsHint`)}
                  </p>
                </>
              )}
            </div>
            {form.rule_type === 'enumeration' && <LimitsEditor value={form} usage={usage} onChange={(change) => setForm({ ...form, ...change })} />}
            <div className="grid grid-cols-2 gap-4">
              {form.rule_type === 'claim_match' && (
                <Field label={t('pages:businessLogic.form.claim')} htmlFor="bl-claim" hint={t('pages:businessLogic.form.claimHint')}>
                  <input id="bl-claim" className="input font-mono" list="bl-claims" required value={form.claim} onChange={(e) => set('claim', e.target.value)} />
                  <datalist id="bl-claims">{COMMON_CLAIMS.map((c) => <option key={c} value={c} />)}</datalist>
                </Field>
              )}
              {usesLogin(form) && (
                <Field
                  label={t('pages:businessLogic.logins.title')}
                  htmlFor="bl-logins"
                  hint={t(`pages:businessLogic.${logins.length ? `${form.rule_type === 'unseen' ? 'shown' : 'form'}.loginsHint` : 'form.noLogins'}`)}
                >
                  <ScopeSelect id="bl-logins" required options={logins} value={form.login_ids} onChange={(ids) => set('login_ids', ids)} />
                </Field>
              )}
              {form.rule_type === 'unseen' && (
                <Field label={t('pages:businessLogic.shown.window')} htmlFor="bl-shown" hint={t('pages:businessLogic.shown.windowHint')}>
                  <DurationInput id="bl-shown" value={form.shown_seconds} onChange={(seconds) => set('shown_seconds', seconds)} />
                </Field>
              )}
              {comparesIds(form) && (
                <Field
                  label={t(`pages:businessLogic.form.${form.rule_type === 'login_match' ? 'missingLogin' : 'missingClaim'}`)}
                  htmlFor="bl-missing"
                  hint={t('pages:businessLogic.form.missingClaimHint')}
                >
                  <select id="bl-missing" className="input" value={form.missing_claim} onChange={(e) => set('missing_claim', e.target.value as Form['missing_claim'])}>
                    <option value="violation">{t('pages:businessLogic.form.missingViolation')}</option>
                    <option value="ignore">{t('pages:businessLogic.form.missingIgnore')}</option>
                  </select>
                </Field>
              )}
              {form.rule_type !== 'sequence' && (
                <Field label={t('pages:businessLogic.form.allowedValues')} htmlFor="bl-allowed" hint={t('pages:businessLogic.form.allowedValuesHint')}>
                  <textarea id="bl-allowed" className="input font-mono text-xs !h-20" placeholder={'me\nself'} value={form.allowed_values} onChange={(e) => set('allowed_values', e.target.value)} />
                </Field>
              )}
              <Field label={t('pages:businessLogic.form.exempt')} htmlFor="bl-exempt" hint={t('pages:businessLogic.form.exemptHint')}>
                <textarea
                  id="bl-exempt"
                  className="input font-mono text-xs !h-20"
                  placeholder={usesToken(form) ? 'auth.claim["role"] = "support"' : 'ip.src in $network:office'}
                  value={form.exempt_expression}
                  onChange={(e) => set('exempt_expression', e.target.value)}
                />
              </Field>
              {usesHistory(form) && (
                <Field label={t('pages:businessLogic.form.unavailable')} htmlFor="bl-unavailable" hint={t('pages:businessLogic.form.unavailableHint')}>
                  <select id="bl-unavailable" className="input" value={form.on_unavailable} onChange={(e) => set('on_unavailable', e.target.value as Form['on_unavailable'])}>
                    <option value="allow">{t('pages:businessLogic.form.unavailableAllow')}</option>
                    <option value="deny">{t('pages:businessLogic.form.missingViolation')}</option>
                  </select>
                </Field>
              )}
            </div>
            {comparesIds(form) && (
              <div className="space-y-1">
                <label className="flex items-center gap-2 text-sm">
                  <input type="checkbox" checked={form.ignore_case} onChange={(e) => set('ignore_case', e.target.checked)} />
                  {t('pages:businessLogic.form.ignoreCase')}
                </label>
                {form.rule_type === 'login_match' && (
                  <p className="text-xs text-muted-foreground">{t('pages:businessLogic.form.ignoreCaseHint')}</p>
                )}
              </div>
            )}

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
              {form.action === 'block' && form.rule_type !== 'sequence' && (
                <Field label={t('pages:businessLogic.form.ban')} htmlFor="bl-ban" hint={t('pages:businessLogic.form.banHint')}>
                  <DurationInput id="bl-ban" optional value={form.ban_seconds} onChange={(seconds) => set('ban_seconds', seconds)} />
                </Field>
              )}
            </div>
            {(usesHistory(form) || form.rule_type === 'enumeration') && (
              <p className={`text-xs ${form.action === 'log' ? 'text-muted-foreground' : 'text-amber-400'}`}>
                {t(`pages:businessLogic.${hints(form)}.rolloutHint`)}
              </p>
            )}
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
