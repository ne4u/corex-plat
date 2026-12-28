export type Source = 'param' | 'query' | 'form' | 'path' | 'cookie'
export interface ObjectRef { source: Source; name: string }
export interface Condition extends ObjectRef { value: string }
export const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
export interface Endpoint { methods: string[]; path: string; conditions: Condition[] }
export interface Scope { id: number; name: string; mode?: string | null }

export type RuleType = 'claim_match' | 'login_match' | 'enumeration' | 'unseen' | 'sequence'
export type Action = 'log' | 'challenge' | 'block'
export const ACTIONS: Action[] = ['log', 'challenge', 'block']
export const ACTION_VARIANT = { log: 'info', challenge: 'warning', block: 'error' } as const

export interface LogicRule {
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

export type Outcome = 'login_ok' | 'login_failed' | 'login_no_user' | 'login_no_session'

export interface LogicLogin {
  id: number
  name: string
  enabled: boolean
  listener_ids: number[] | null
  backend_ids: number[] | null
  methods: string[] | null
  path: string
  conditions: Condition[] | null
  username_field: string | null
  session_cookie: string
  success_statuses: number[] | null
  success_location: string | null
  remember_seconds: number
  seen: Partial<Record<Outcome, string>>
  /** Names of the rules that rely on it. */
  used_by: string[]
}

export interface LogicEvent {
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

/** What the page works with. */
export interface LogicData {
  rules: LogicRule[]
  logins: LogicLogin[]
  listeners: Scope[]
  backends: Scope[]
  /** null when it could not be loaded. */
  found: Pages | null
}

/** No ids stand for all of them, also those that are added later. */
export const scopeOf = (ids: number[] | null | undefined) => (ids?.length ? ids : null)

/** The label of the first list that has nothing chosen, though not all are meant. */
export const emptyScope = (value: { listener_ids: number[] | null; backend_ids: number[] | null }) =>
  value.listener_ids?.length === 0 ? 'listeners' : value.backend_ids?.length === 0 ? 'backends' : null

/** The choices with those that are chosen but gone: left out, nobody could take them off again. */
export const withMissing = (options: Scope[], ids: number[] | null): Scope[] =>
  [...options, ...(ids ?? []).filter((id) => !options.some((o) => o.id === id)).map((id) => ({ id, name: `#${id}` }))]

/** Names of the variable parts of a path. */
export const pathParams = (path: string) => [...path.matchAll(/\/:([A-Za-z_][\w-]*)(?=\/|$)/g)].map(([, name]) => name)

/** Takes apart an address copied from the browser. Rules want the path, decoded and on its own. */
export const splitAddress = (text: string): { path: string; fields: { name: string; value: string }[] } => {
  const [rest, ...query] = text.trim().split('#')[0].split('?')
  let path = rest.replace(/^https?:\/\/[^/]*/i, '')
  try {
    path = decodeURIComponent(path)
  } catch {
    // Not encoded: as it was typed.
  }
  if (text.trim() && !path.startsWith('/')) path = `/${path}`
  const fields = [...new URLSearchParams(query.join('?'))].map(([name, value]) => ({ name, value }))
  return { path, fields: fields.filter(({ name, value }) => name && value) }
}

/** Whether a value may be in the body of a request, which coreX then has to read. */
const inBody = ({ source }: ObjectRef) => source === 'param' || source === 'form'
export const readsBody = (endpoints: { conditions: Condition[]; object_refs?: ObjectRef[] }[]) =>
  endpoints.some(({ conditions, object_refs = [] }) => [...conditions, ...object_refs].some(inBody))

export const UNITS = { days: 86400, hours: 3600, minutes: 60, seconds: 1 }
export type Unit = keyof typeof UNITS
export const UNIT_NAMES = Object.keys(UNITS) as Unit[]

/** The largest unit that shows a number of seconds as a whole number. */
export const unitOf = (seconds: number): Unit =>
  seconds ? UNIT_NAMES.find((u) => seconds % UNITS[u] === 0) || 'seconds' : 'minutes'

export const formatSeconds = (seconds: number, language: string) => {
  const unit = unitOf(seconds)
  return new Intl.NumberFormat(language, { style: 'unit', unit: unit.slice(0, -1), unitDisplay: 'short' }).format(seconds / UNITS[unit])
}

export const parseStatuses = (text: string) => text.split(/[\s,;]+/).filter(Boolean).map(Number)

export const parseLines = (text: string) => text.split('\n').map((v) => v.trim()).filter(Boolean)

/** How long a time window may be, in seconds: one minute to one day. */
export const WINDOW = { min: 60, max: 86400 }

/** The limits of an enumeration rule as the form holds them. */
export interface Limits {
  /** Not stored: a rule without logins goes by the token. */
  count_by: 'login' | 'token'
  window_seconds: number
  max_objects: number
  max_denied: number
  denied_statuses: string
  denied_location: string
  denied_texts: string
}

/** How far one of the counts goes: no suggestion while there is too little to
 *  go by, or while normal use may be over the limit. */
export interface Usage { windows: number; over: number; usual: number | null; suggested: number | null }

/** Usage of a rule under the settings it is saved with. */
export interface RuleUsage {
  windows_needed: number
  since: string | null
  objects: Usage | null
  denied: Usage | null
}

/** An endpoint with an ID that no rule looks at, from API discovery. */
export interface Page {
  listener_id: number
  hosts: string[]
  path: string
  conditions: Condition[]
  object_ref: ObjectRef
  requests: number
  login_ids: number[]
  verified_tokens: boolean
}

/** `/index.php page=invoice id`: also tells apart two fields of one page. */
export const pageName = (p: Page) => [p.path, ...p.conditions.map((c) => `${c.name}=${c.value}`), p.object_ref.name].join(' ')

export interface Pages { discovery: 'off' | 'armor' | 'all'; pages: Page[] }

/** Login forms as these ship. Where the cookie is named after the
 *  installation, `cookie_like` shows what to look for. */
export interface LoginPreset {
  name: string
  path: string
  username_field: string
  session_cookie?: string
  cookie_like?: string
}

export const LOGIN_PRESETS: LoginPreset[] = [
  { name: 'ASP.NET Core Identity', path: '/Identity/Account/Login', username_field: 'Input.Email', session_cookie: '.AspNetCore.Identity.Application' },
  { name: 'Django', path: '/accounts/login', username_field: 'username', session_cookie: 'sessionid' },
  { name: 'Drupal', path: '/user/login', username_field: 'name', cookie_like: 'SSESS5f4dcc3b5aa765d6…' },
  { name: 'Laravel', path: '/login', username_field: 'email', cookie_like: 'laravel_session' },
  { name: 'PHP', path: '/login.php', username_field: 'username', session_cookie: 'PHPSESSID' },
  { name: 'Ruby on Rails (Devise)', path: '/users/sign_in', username_field: 'user[email]', cookie_like: '_myapp_session' },
  { name: 'Symfony', path: '/login', username_field: '_username', session_cookie: 'PHPSESSID' },
  { name: 'WordPress', path: '/wp-login.php', username_field: 'log', cookie_like: 'wordpress_logged_in_5f4dcc3b…' },
]

export type StepKind = 'login' | 'token' | 'request'

/** A step as the API returns it: only a request step has an endpoint. */
export interface Step {
  kind: StepKind
  within_seconds: number
  claim?: 'auth_time' | 'iat'
  methods?: string[]
  path?: string
  conditions?: Condition[]
  statuses?: number[]
}

/** A step being edited: every field, so that changing its type loses nothing. */
export interface StepForm {
  kind: StepKind
  within_seconds: number
  claim: 'auth_time' | 'iat'
  methods: string[]
  path: string
  conditions: Condition[]
  statuses: string
}

export const toStepForm = (s: Partial<Step>): StepForm => ({
  kind: s.kind || 'request',
  within_seconds: s.within_seconds || 900,
  claim: s.claim || 'auth_time',
  methods: s.methods || [],
  path: s.path || '',
  conditions: s.conditions || [],
  statuses: (s.statuses || [200]).join(', '),
})

export const toStep = ({ kind, within_seconds, claim, methods, path, conditions, statuses }: StepForm): Step => {
  if (kind === 'login') return { kind, within_seconds }
  if (kind === 'token') return { kind, within_seconds, claim }
  return { kind, within_seconds, methods, path, conditions, statuses: parseStatuses(statuses) }
}
