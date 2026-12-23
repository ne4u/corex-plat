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
