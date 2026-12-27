import {
  Action, Condition, Limits, LogicLogin, LogicRule, ObjectRef, Page, pageName, parseLines, parseStatuses, pathParams, readsBody, RuleType,
  scopeOf, toStep, toStepForm,
} from './model'

const NEW_LIMITS: Limits = {
  count_by: 'login',
  window_seconds: 3600,
  max_objects: 100,
  max_denied: 20,
  denied_statuses: '401, 403, 404',
  denied_location: '',
  denied_texts: '',
}

export const emptyForm = () => ({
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
  /** null = all */
  listener_ids: null as number[] | null,
  backend_ids: null as number[] | null,
})
export type RuleForm = ReturnType<typeof emptyForm>

const toLimits = (r: LogicRule): Limits => (r.rule_type === 'enumeration' ? {
  count_by: r.login_ids?.length ? 'login' : 'token',
  window_seconds: r.window_seconds,
  max_objects: r.max_objects,
  max_denied: r.max_denied,
  denied_statuses: r.max_denied ? (r.denied_statuses || []).join(', ') : NEW_LIMITS.denied_statuses,
  denied_location: r.denied_location || '',
  denied_texts: (r.denied_texts || []).join('\n'),
} : NEW_LIMITS)

export const toForm = (r: LogicRule): RuleForm => ({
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
  listener_ids: scopeOf(r.listener_ids),
  backend_ids: scopeOf(r.backend_ids),
})

/** A new rule. With one login, there is nothing to choose. */
export const newRule = (logins: LogicLogin[]): RuleForm => {
  const usable = logins.filter((l) => l.enabled)
  return { ...emptyForm(), login_ids: usable.length === 1 ? [usable[0].id] : [] }
}

/** A rule for an endpoint from discovery: who opens how many IDs there. */
export const fromPage = (p: Page): RuleForm => ({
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

export const usesLogin = (f: Pick<RuleForm, 'rule_type' | 'steps' | 'count_by'>) =>
  f.rule_type === 'login_match'
  || f.rule_type === 'unseen'
  || (f.rule_type === 'sequence' && f.steps[0]?.kind === 'login')
  || (f.rule_type === 'enumeration' && f.count_by === 'login')
/** Whether IDs have to be someone's, the token's or the login's. */
export const comparesIds = (f: RuleForm) => f.rule_type === 'claim_match' || f.rule_type === 'login_match'
/** Whether the rule asks about something that happened before the request. */
export const usesHistory = (f: RuleForm) => usesLogin(f) || (f.rule_type === 'sequence' && f.steps.some((s) => s.kind === 'request'))

/** Whether listeners have to read request bodies for the rule, as `Gates.request_body` of the backend decides. */
export const needsBody = (f: RuleForm) =>
  f.rule_type === 'unseen'
  || readsBody(f.rule_type === 'sequence' ? [{ conditions: f.conditions }, ...f.steps.filter((s) => s.kind === 'request')] : [f])

/** Whether one of the options that few rules need is in use. */
export const hasExtras = (f: RuleForm) =>
  !!f.allowed_values.trim() || !!f.exempt_expression.trim() || f.missing_claim !== 'violation' || f.on_unavailable !== 'allow'

/** Which text of `businessLogic.errors` says why the rule cannot work. The browser and the server check the rest. */
export const problemOf = (f: RuleForm): { key: string; values?: Record<string, string> } | null => {
  if (f.rule_type !== 'sequence') {
    const lost = f.object_refs.find((r) => r.source === 'path' && !pathParams(f.path.toLowerCase()).includes(r.name.trim().replace(/^:/, '').toLowerCase()))
    if (lost) return { key: 'pathParam', values: { name: lost.name.trim().replace(/^:/, '') || 'id' } }
  }
  if (usesLogin(f) && f.login_ids.length === 0) return { key: 'login' }
  if (f.rule_type === 'enumeration') {
    if (!f.max_objects && !f.max_denied) return { key: 'limit' }
    if (f.max_denied && !parseStatuses(f.denied_statuses).length && !f.denied_location.trim() && !parseLines(f.denied_texts).length) return { key: 'refusal' }
  }
  const statuses = f.rule_type === 'sequence' ? f.steps.filter((s) => s.kind === 'request').map((s) => s.statuses)
    : f.rule_type === 'enumeration' && f.max_denied ? [f.denied_statuses] : []
  if (statuses.flatMap(parseStatuses).some((n) => !Number.isInteger(n))) return { key: 'statuses' }
  return null
}

/** Fields the form hides for the chosen type may be half filled in, so they
 *  are left out. */
export const toPayload = (form: RuleForm) => {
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
    listener_ids: f.listener_ids ?? [],
    backend_ids: f.backend_ids ?? [],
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
export type RulePayload = ReturnType<typeof toPayload>
