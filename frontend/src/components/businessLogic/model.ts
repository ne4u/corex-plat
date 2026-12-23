export type Source = 'param' | 'query' | 'form' | 'path' | 'cookie'
export interface ObjectRef { source: Source; name: string }
export interface Condition extends ObjectRef { value: string }
export interface Endpoint { methods: string[]; path: string; conditions: Condition[] }
export interface Scope { id: number; name: string; mode?: string }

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
