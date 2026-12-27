import { fitsBuilder, parseToGroups } from './expression-parser'

export type HeaderKind = 'response' | 'request'

export interface HeaderRule {
  id: number
  header: string
  value: string
  /** `set` is the same as `override`. */
  action: string
  condition: string | null
  /** The condition in the current syntax; null if a condition from before has no equivalent. */
  condition_text: string | null
  /** Why the rule does not work. */
  problem: string | null
  backend_ids: number[] | null
  /** Request headers from before a rule could have several backends. */
  backend_id?: number | null
  /** Response headers from before they were for backends. */
  listener_id?: number | null
  listener_ids?: number[] | null
}

export interface HeaderBackend {
  id: number
  name: string
  protocol?: string
  mode?: string
  hsts_enabled: boolean
  hsts_max_age: number
  hsts_include_subdomains: boolean
  hsts_preload: boolean
}

const ids = (list: number[] | null | undefined, one: number | null | undefined) => list?.length ? list : one ? [one] : []
/** The backends that a rule is for; none stands for all of them. */
export const backendIds = (rule: HeaderRule) => ids(rule.backend_ids, rule.backend_id)
export const listenerIds = (rule: HeaderRule) => ids(rule.listener_ids, rule.listener_id)

export const isHttp = ({ protocol, mode }: { protocol?: string; mode?: string }) => protocol !== 'tcp' && mode !== 'tcp'

// -- Conditions ---------------------------------------------------------------

type ValueType = 'text' | 'method' | 'address' | 'status' | 'https'

interface FieldType {
  field: string
  type: ValueType
  /** The header, cookie or parameter is part of the field. */
  named?: boolean
  response?: boolean
}

/** What a condition can look at, in the order of the list. */
export const FIELDS = {
  path: { field: 'http.request.uri.path', type: 'text' },
  host: { field: 'http.host', type: 'text' },
  method: { field: 'http.request.method', type: 'method' },
  parameter: { field: 'http.request.uri.query', type: 'text', named: true },
  query: { field: 'http.request.uri.query', type: 'text' },
  requestHeader: { field: 'http.request.headers', type: 'text', named: true },
  cookie: { field: 'http.request.cookies', type: 'text', named: true },
  userAgent: { field: 'http.request.user_agent', type: 'text' },
  referer: { field: 'http.request.referer', type: 'text' },
  address: { field: 'ip.src', type: 'address' },
  https: { field: 'http.request.tls', type: 'https' },
  status: { field: 'http.response.status_code', type: 'status', response: true },
  contentType: { field: 'http.response.headers["Content-Type"]', type: 'text', response: true },
  responseHeader: { field: 'http.response.headers', type: 'text', named: true, response: true },
} as const satisfies Record<string, FieldType>

export type FieldName = keyof typeof FIELDS
export const fieldType = (name: FieldName): FieldType => FIELDS[name]

const OPERATORS = {
  is: ['=', false],
  isNot: ['!=', false],
  oneOf: ['in', false],
  notOneOf: ['in', true],
  startsWith: ['starts_with', false],
  notStartsWith: ['starts_with', true],
  endsWith: ['ends_with', false],
  notEndsWith: ['ends_with', true],
  contains: ['contains', false],
  notContains: ['contains', true],
  matches: ['~', false],
  notMatches: ['!~', false],
  atLeast: ['>=', false],
  atMost: ['<=', false],
  exists: ['exists', false],
  missing: ['exists', true],
} as const

export type OperatorName = keyof typeof OPERATORS

const LISTS: OperatorName[] = ['is', 'isNot', 'oneOf', 'notOneOf']
const TEXTS: OperatorName[] = [
  'startsWith', 'notStartsWith', 'endsWith', 'notEndsWith', 'contains', 'notContains', 'matches', 'notMatches',
]

export function operators(name: FieldName): OperatorName[] {
  const { type, named } = fieldType(name)
  if (type === 'https') return ['exists', 'missing']
  if (type === 'method' || type === 'address') return LISTS
  if (type === 'status') return [...LISTS, 'atLeast', 'atMost']
  return [...LISTS, ...TEXTS, ...(named || name === 'referer' || name === 'userAgent' ? ['exists', 'missing'] as const : [])]
}

export const hasValue = (operator: OperatorName) => operator !== 'exists' && operator !== 'missing'
export const hasList = (operator: OperatorName) => operator === 'oneOf' || operator === 'notOneOf'

export interface Row {
  field: FieldName
  /** Of the header, cookie or parameter. */
  name: string
  operator: OperatorName
  /** Several are separated with commas. */
  value: string
}

export interface Condition {
  rows: Row[]
  /** One row is enough. */
  any: boolean
}

export const emptyRow = (field: FieldName = 'path'): Row => ({
  field, name: '', value: field === 'method' ? 'GET' : '',
  operator: ({ path: 'startsWith', contentType: 'contains', userAgent: 'contains', https: 'exists' } as Partial<Record<FieldName, OperatorName>>)[field] ?? 'is',
})

const quote = (value: string) => `"${value.replace(/\\/g, '\\\\').replace(/"/g, '\\"')}"`
const items = (value: string) => value.split(',').map((item) => item.trim()).filter(Boolean)

export function rowProblem(row: Row): 'name' | 'value' | 'status' | null {
  const { type, named } = fieldType(row.field)
  if (named && !/^[\w-]+$/.test(row.name.trim())) return 'name'
  if (!hasValue(row.operator)) return null
  const values = hasList(row.operator) ? items(row.value) : [row.value.trim()].filter(Boolean)
  if (values.length === 0) return 'value'
  return type === 'status' && !values.every((value) => /^[1-5]\d\d$/.test(value)) ? 'status' : null
}

function rowText({ field, name, operator, value }: Row): string {
  const { field: base, named, type } = fieldType(field)
  const left = named ? `${base}["${name.trim()}"]` : base
  const [op, negated] = OPERATORS[operator]
  const start = negated ? `not ${left}` : left
  if (type === 'https') return start
  if (!hasValue(operator)) return `${start} exists`
  const literal = type === 'status' ? (text: string) => text : quote
  return `${start} ${op} ${hasList(operator) ? `[${items(value).map(literal).join(', ')}]` : literal(value.trim())}`
}

export const conditionText = ({ rows, any }: Condition) => rows.map(rowText).join(any ? ' or ' : ' and ')

function readList(text: string): string | null {
  const found = [...text.matchAll(/"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|(\d+)/g)]
    .map(([, double, single, number]) => number ?? (double ?? single).replace(/\\(.)/g, '$1'))
  // With a comma inside, one value would become two.
  return found.length === 0 || found.some((item) => item.includes(',')) ? null : found.join(', ')
}

/** The rows of a condition, or null if it can only be shown as text. */
export function readCondition(text: string): Condition | null {
  if (!text.trim() || !fitsBuilder(text)) return null
  const groups = parseToGroups(text)
  const any = groups.length > 1
  if (any && groups.some((group) => group.conditions.length > 1)) return null
  const rows: Row[] = []
  for (const { field, op, value, negated } of groups.flatMap((group) => group.conditions)) {
    const [, base, name] = /^([^[]*)(?:\[["'](.*)["']\])?$/.exec(field) ?? []
    const isContentType = base === 'http.response.headers' && name?.toLowerCase() === 'content-type'
    const found = isContentType ? 'contentType' : (Object.keys(FIELDS) as FieldName[])
      .find((key) => fieldType(key).field === base && Boolean(fieldType(key).named) === (name !== undefined))
    if (!found) return null
    const operator = operators(found).find((key) => OPERATORS[key][0] === op && OPERATORS[key][1] === negated)
    const read = operator && hasList(operator) ? readList(value) : value
    // The text also has something like `not path != "/a"`, or `tls = true`.
    if (!operator || read === null || (value === '' && hasValue(operator))) return null
    rows.push({ field: found, name: isContentType ? '' : name ?? '', operator, value: read })
  }
  return { rows, any }
}

/** What the dialog edits: `rows`, unless `asText`. */
export interface When {
  always: boolean
  asText: boolean
  rows: Condition
  text: string
}

export function readWhen({ condition, condition_text }: Pick<HeaderRule, 'condition' | 'condition_text'>): When {
  // A condition from before that has no equivalent is shown as it is.
  const text = condition_text ?? condition?.trim() ?? ''
  const rows = readCondition(text)
  return { always: !text, asText: Boolean(text) && !rows, rows: rows ?? { rows: [emptyRow()], any: false }, text }
}

/** The condition to save, or what is missing. */
export function writeWhen({ always, asText, rows, text }: When): { condition: string | null } | 'condition' | 'name' | 'value' | 'status' {
  if (always) return { condition: null }
  if (asText) return text.trim() ? { condition: text.trim() } : 'condition'
  return rows.rows.map(rowProblem).find(Boolean) ?? { condition: conditionText(rows) }
}

// -- Strict-Transport-Security ------------------------------------------------

export const HSTS = 'Strict-Transport-Security'
export const isHsts = (header: string) => header.trim().toLowerCase() === HSTS.toLowerCase()

const DAY = 86400
/** Seconds that a browser remembers to use HTTPS. */
export const AGES = { day: DAY, month: 30 * DAY, halfYear: 182 * DAY, year: 365 * DAY, twoYears: 730 * DAY } as const
export const ageName = (seconds: number) =>
  (Object.keys(AGES) as (keyof typeof AGES)[]).find((name) => AGES[name] === seconds) ?? null

export interface HstsPolicy {
  max_age: number
  include_subdomains: boolean
  preload: boolean
}

export interface HstsGroup {
  /** Null for backends that do not send the header. */
  policy: HstsPolicy | null
  backends: HeaderBackend[]
}

/** Browsers only accept a site for their preload list with this. */
export const canPreload = (policy: HstsPolicy) => policy.max_age >= AGES.year && policy.include_subdomains

export const hstsValue = ({ max_age, include_subdomains, preload }: HstsPolicy) =>
  [`max-age=${max_age}`, include_subdomains && 'includeSubDomains', preload && 'preload'].filter(Boolean).join('; ')

/** One entry for each policy, however many backends there are. The most common one is first, and "off" last. */
export function hstsGroups(backends: HeaderBackend[]): HstsGroup[] {
  const groups = new Map<string, HstsGroup>()
  for (const backend of backends.filter(isHttp)) {
    const policy = backend.hsts_enabled
      ? { max_age: backend.hsts_max_age ?? AGES.year, include_subdomains: backend.hsts_include_subdomains, preload: backend.hsts_preload }
      : null
    const key = policy ? hstsValue(policy) : ''
    const group = groups.get(key)
    if (group) group.backends.push(backend)
    else groups.set(key, { policy, backends: [backend] })
  }
  return [...groups.values()].sort((a, b) =>
    Number(!a.policy) - Number(!b.policy) || b.backends.length - a.backends.length)
}

// -- Common headers -----------------------------------------------------------

export interface Preset {
  header: string
  action: 'override' | 'del'
  value: string
  /** Others that make sense. */
  values?: string[]
}

export const PRESETS: Preset[] = [
  { header: 'X-Frame-Options', action: 'override', value: 'SAMEORIGIN', values: ['SAMEORIGIN', 'DENY'] },
  { header: 'X-Content-Type-Options', action: 'override', value: 'nosniff', values: ['nosniff'] },
  {
    header: 'Referrer-Policy', action: 'override', value: 'strict-origin-when-cross-origin',
    values: ['strict-origin-when-cross-origin', 'same-origin', 'no-referrer'],
  },
  { header: 'Permissions-Policy', action: 'override', value: 'camera=(), microphone=(), geolocation=()' },
  { header: 'Content-Security-Policy', action: 'override', value: "frame-ancestors 'self'" },
  { header: 'Server', action: 'del', value: '' },
  { header: 'X-Powered-By', action: 'del', value: '' },
]

export const presetFor = (header: string) =>
  PRESETS.find((preset) => preset.header.toLowerCase() === header.trim().toLowerCase())

/** Whether another rule always takes the place of this one. The rules are in the order of the gateway, where the last one wins. */
export function isReplaced(rule: HeaderRule, rules: HeaderRule[]): boolean {
  const mine = backendIds(rule)
  return rules.slice(rules.indexOf(rule) + 1).some((other) => {
    const theirs = backendIds(other)
    return other.header.toLowerCase() === rule.header.toLowerCase() && other.action !== 'add' && !other.problem
      && !other.condition?.trim() && listenerIds(other).length === 0
      && (theirs.length === 0 || (mine.length > 0 && mine.every((id) => theirs.includes(id))))
  })
}
