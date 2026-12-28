import { isHttp } from './apiArmor'
import type { ArmorListener } from './apiArmor'
import { isVpatchRuleId } from './vpatch'

export type Engine = 'On' | 'DetectionOnly' | 'Off'
export type HitAction = 'block' | 'allow' | 'log' | 'redirect' | 'challenge'

/** "WAF rules" in the API. Each is a set of signatures with settings, for some listeners. */
export interface WafPolicy {
  id: number
  name: string
  enabled: boolean
  priority: number
  listener_id: number | null
  backend_id: number | null
  rule_set: string
  rule_set_url: string | null
  rule_set_sha256: string | null
  rule_set_auto_update: boolean
  rule_set_update_interval_hours: number
  rule_set_last_updated_at: string | null
  rule_set_last_error: string | null
  /** Why one of its signatures does nothing. */
  signature_problem?: string | null
  engine: Engine
  paranoia_level: number
  inbound_anomaly_threshold: number
  outbound_anomaly_threshold: number
  sec_rules: string | null
  action: HitAction
  redirect_url: string | null
  status_code: number | null
  path_pattern: string | null
  http_methods: string | null
  content_types: string | null
  rate_enabled: boolean
  rate_events: number
  rate_window_seconds: number
  rate_key: string
  rate_header: string | null
  rate_action: string
  rate_duration_seconds: number
  rate_consistency: 'strict' | 'local'
  rate_algorithm: 'sliding' | 'gcra'
  fail_open: boolean
  allow_large_bodies: boolean
  updated_at: string | null
}

export interface WafListener extends ArmorListener {
  default_backend_id?: number | null
}

export interface WafException {
  id: number
  name: string
  description: string | null
  waf_rule_id: number | null
  action: 'remove' | 'allow' | 'comment' | 'update'
  rule_id: string | null
  rule_tag: string | null
  rule_msg: string | null
  zone: string | null
  variable: string | null
  matcher: string | null
  value: string | null
  update_action: string | null
  update_target: string | null
  condition_variable: string | null
  condition_operator: string | null
  condition_value: string | null
  updated_at: string | null
  /** Why it does nothing, or not what it says. */
  problem?: string | null
}

export type ExceptionFields = Omit<WafException, 'id' | 'updated_at' | 'problem'>

export interface EventSignature {
  rule_id: string | null
  severity: string | null
  msg: string | null
  /** The first part of the request that matched. Null if no exception can leave out just that. */
  target?: string | null
}

export interface WafEvent {
  /** Which protection it is from. Older agents were only a WAF, and do not say. */
  module?: string | null
  time?: string | null
  unique_id?: string | null
  action?: string | null
  rule_id?: string | null
  severity?: string | null
  msg?: string | null
  client?: string | null
  uri?: string | null
  host?: string | null
  /** The TLS fingerprint of the client. */
  ja4?: string | null
  listener_id?: number
  rules?: EventSignature[]
  score?: number
  threshold?: number
  /** It matched signatures, but too little to block it. */
  noticed?: boolean
  raw?: string
}

export interface CrsStatus {
  mode: 'filesystem' | 'none'
  active_version: string | null
  pinned_version: string | null
  files_present: boolean
  path: string | null
}

export interface WafData {
  /** In the order in which they are asked. */
  policies: WafPolicy[]
  exceptions: WafException[]
  listeners: WafListener[]
  backends: { id: number; name: string }[]
  /** Null if it is not known. */
  crs: CrsStatus | null
}

export interface SignatureOptions {
  rules: { id: string; msg: string | null; tags: string[]; hits: number }[]
  tags: string[]
  variables: { zone: string; key: string }[]
}

export const splitList = (text: string | null | undefined, by: RegExp = /[,\s]+/) =>
  [...new Set((text ?? '').split(by).map((one) => one.trim()).filter(Boolean))]

// ── Policies ────────────────────────────────────────────────────────────────

/** What a policy does with an attack. "detect" is also one that is told to let everything through. */
export type Mode = 'block' | 'detect' | 'off'
export const modeOf = ({ engine, action }: Pick<WafPolicy, 'engine' | 'action'>): Mode =>
  engine === 'Off' ? 'off' : engine === 'DetectionOnly' || action === 'allow' || action === 'log' ? 'detect' : 'block'

/** Those that cover a listener. The first one decides what happens, the others only add signatures and exceptions. */
export function policiesFor(listener: WafListener, policies: WafPolicy[]): WafPolicy[] {
  const covering = policies.filter((p) => p.enabled && (p.backend_id === null || p.backend_id === (listener.default_backend_id ?? null)))
  return [...covering.filter((p) => p.listener_id === listener.id), ...covering.filter((p) => p.listener_id === null)]
}

export const wafListeners = (listeners: WafListener[]) => listeners.filter(isHttp)

export interface Coverage { listener: WafListener; decides: WafPolicy | null; adds: WafPolicy[] }
export const coverageOf = ({ listeners, policies }: Pick<WafData, 'listeners' | 'policies'>): Coverage[] =>
  wafListeners(listeners).map((listener) => {
    const [decides = null, ...adds] = policiesFor(listener, policies)
    return { listener, decides, adds }
  })

/** Whether the client limit of a policy applies somewhere that another one decides: the first that has one counts. */
export const limitsBeside = (policy: WafPolicy, orders: WafPolicy[][]) =>
  orders.some((order) => order[0] !== policy && order.find((one) => one === policy || one.rate_enabled) === policy)

/** What the start of a path has to look like for the backend, which else checks every path. */
export const isPathStart = (text: string) =>
  /^\/[^\s*^$()[\]{}|\\'?#%"]*\**$/.test(text) && !text.includes('//') && !text.split('/').some((part) => /^\.\.?$/.test(part))

/** Which bodies are checked. A list with one that is no type would check them all. */
export const isTypeList = (text: string) => splitList(text, /,/).every((type) => /^[a-z\d.+-]+(\/[a-z\d.+-]*)?\**$/i.test(type))

export type PolicyProblem = 'crsMissing' | 'noSignatures' | 'remoteFailed' | 'remoteMissing' | 'badSignature' | 'noRedirect' | 'badPath' | 'badTypes' | 'noListener'
export function problemsOf(policy: WafPolicy, data: WafData): PolicyProblem[] {
  const problems: PolicyProblem[] = []
  if (policy.rule_set === 'crs' && data.crs && !data.crs.files_present) problems.push('crsMissing')
  if (policy.rule_set === 'custom' && !policy.sec_rules?.trim()) problems.push('noSignatures')
  if (policy.rule_set === 'remote') {
    if (policy.rule_set_last_error) problems.push('remoteFailed')
    else if (!policy.rule_set_last_updated_at) problems.push('remoteMissing')
  }
  if (policy.signature_problem) problems.push('badSignature')
  if (modeOf(policy) === 'block' && policy.action === 'redirect' && !policy.redirect_url) problems.push('noRedirect')
  if (policy.path_pattern && !isPathStart(policy.path_pattern.trim())) problems.push('badPath')
  if (policy.content_types && !isTypeList(policy.content_types)) problems.push('badTypes')
  if (policy.enabled && !coverageOf(data).some(({ decides, adds }) => decides === policy || adds.includes(policy))) problems.push('noListener')
  return problems
}

// ── Exceptions ──────────────────────────────────────────────────────────────

/** Zones of the engine that have a name in the UI. */
export const PARTS = [
  'ARGS', 'ARGS_GET', 'ARGS_POST', 'ARGS_NAMES', 'REQUEST_COOKIES', 'REQUEST_COOKIES_NAMES', 'REQUEST_HEADERS', 'REQUEST_HEADERS_NAMES',
  'FILES', 'FILES_NAMES', 'REQUEST_BODY', 'REQUEST_FILENAME', 'REQUEST_BASENAME', 'REQUEST_URI', 'QUERY_STRING', 'XML',
] as const
/** Parts of which a request has many, each with a name. */
const NAMED = new Set([
  'ARGS', 'ARGS_GET', 'ARGS_POST', 'ARGS_NAMES', 'ARGS_GET_NAMES', 'ARGS_POST_NAMES', 'REQUEST_COOKIES', 'REQUEST_COOKIES_NAMES',
  'REQUEST_HEADERS', 'REQUEST_HEADERS_NAMES', 'FILES', 'FILES_NAMES', 'XML', 'RESPONSE_HEADERS',
])
export const hasNames = (zone: string) => NAMED.has(zone.toUpperCase())

export interface Target { zone: string; name: string }
export const targetOf = (text: string): Target => {
  const [zone] = text.split(':', 1)
  return { zone: zone.toUpperCase(), name: text.slice(zone.length + 1) }
}

/** The parts of the request that an exception leaves out. Each zone goes with each name. */
export function targetsOf({ zone, variable }: Pick<WafException, 'zone' | 'variable'>): Target[] {
  const zones = splitList(zone)
  const names = splitList(variable)
  if (zones.length && names.length) return zones.flatMap((z) => names.map((name) => targetOf(`${z}:${name}`)))
  return (zones.length ? zones : names).map(targetOf)
}

export function targetFields(targets: Target[]): Pick<WafException, 'zone' | 'variable'> {
  const zones = [...new Set(targets.map(({ zone }) => zone))]
  if (zones.length === 1) {
    // Without a name it is all of them, whatever names there are beside it.
    // The WAF has the names of headers in lower case.
    const names = targets.some(({ name }) => !name) ? [] : targets.map(({ name }) => (zones[0] === 'REQUEST_HEADERS_NAMES' ? name.toLowerCase() : name))
    return { zone: zones[0], variable: names.join(',') || null }
  }
  return { zone: null, variable: targets.map(({ zone, name }) => (name ? `${zone}:${name}` : zone)).join(',') || null }
}

/** What an exception is about. "comment" is an older word for "remove". */
export type Kind = 'off' | 'field' | 'change'
export const kindOf = ({ action }: Pick<WafException, 'action'>): Kind => (action === 'allow' ? 'field' : action === 'update' ? 'change' : 'off')

/** Every signature of the CRS has it. */
export const CRS_TAG = 'OWASP_CRS'
/** All signatures that fit one of these. An old "comment" without a condition has only ever looked at the IDs. */
export function selectorsOf(ex: Pick<WafException, 'action' | 'rule_id' | 'rule_tag' | 'rule_msg' | 'condition_variable'>) {
  const onlyIds = ex.action === 'comment' && !ex.condition_variable
  return { ids: splitList(ex.rule_id), tags: onlyIds ? [] : splitList(ex.rule_tag), messages: onlyIds ? [] : splitList(ex.rule_msg, /,/) }
}
export type Selected = 'ids' | 'tags' | 'all' | 'messages'
export function selectedBy(ex: Parameters<typeof selectorsOf>[0]): Selected {
  const { ids, tags, messages } = selectorsOf(ex)
  if (tags.includes(CRS_TAG)) return 'all'
  return ids.length ? 'ids' : tags.length ? 'tags' : messages.length ? 'messages' : 'all'
}

/** The first and the last of the CRS that look for attacks. */
const ATTACKS = [911100, 948999]
const rangeOf = (id: string) => {
  const [from, to = from] = id.split('-').map(Number)
  return { from, to }
}
const overlaps = (id: string, first: number, last: number) => {
  const { from, to } = rangeOf(id)
  return from <= last && to >= first
}
/** Signatures that only add up the scores of the others. Without them, the WAF would never block. */
export const onlyScores = (id: string | null | undefined) => /^(949|959|980)\d{3}$/.test(id ?? '')
/** Whether an ID or a range takes one of these along. */
export const takesScores = (id: string) => [949, 959, 980].some((group) => overlaps(id, group * 1000, group * 1000 + 999))

/** Which requests it is for, as far as the UI has words for that. */
export type Where = 'always' | 'path' | 'address' | 'host' | 'method' | 'other'
export function whereOf(ex: Pick<WafException, 'condition_variable' | 'condition_operator' | 'condition_value'>): Where {
  const { condition_operator: operator, condition_value: value } = ex
  const variable = ex.condition_variable?.trim().toUpperCase()
  if (!variable || !value) return 'always'
  const plain = operator === 'equals' || operator === 'startsWith'
  if ((variable === 'REQUEST_FILENAME' || (variable === 'REQUEST_URI' && operator === 'startsWith' && !value.includes('?'))) && plain) return 'path'
  if (variable === 'REMOTE_ADDR' && (operator === 'ipMatch' || operator === 'equals')) return 'address'
  if (variable === 'REQUEST_HEADERS:HOST' && operator === 'equals') return 'host'
  if (variable === 'REQUEST_METHOD' && operator === 'equals') return 'method'
  return 'other'
}

/** Parts that have all fields in them. */
const HOLDS_ALL = new Set(['QUERY_STRING', 'REQUEST_BODY', 'REQUEST_URI', 'REQUEST_URI_RAW', 'REQUEST_LINE'])
/** With a mask like that, it is the whole internet, or half of it. */
const ANY_ADDRESS = /\/(?:[01]|0\.0\.0\.0|128\.0\.0\.0|127\.255\.255\.255)$/

/** Ways in which an exception lets through more than most need. */
export type Risk =
  | 'letsThrough' | 'scores' | 'nothingChecked' | 'allSignatures' | 'category' | 'wholePart' | 'holdsAll' | 'pattern' | 'anyPath' | 'everywhere' | 'forgeable'
export function risksOf(ex: ExceptionFields): Risk[] {
  const risks: Risk[] = []
  const kind = kindOf(ex)
  const { ids, tags, messages } = selectorsOf(ex)
  if (kind === 'change') {
    // An attacker only has to match the signature to get everything else past the WAF.
    if (/(?:^|,)\s*(?:allow|ctl)\b/i.test(ex.update_action ?? '')) risks.push('letsThrough')
    if (ids.some(takesScores)) risks.push('scores')
    return risks
  }
  const targets = kind === 'field' ? targetsOf(ex) : []
  const where = whereOf(ex)
  const all = selectedBy(ex) === 'all' || ids.some((id) => rangeOf(id).from <= ATTACKS[0] && rangeOf(id).to >= ATTACKS[1])
  if (all) risks.push(kind === 'off' ? 'nothingChecked' : 'allSignatures')
  else {
    if (kind === 'off' && (ids.some(takesScores) || tags.includes('anomaly-evaluation'))) risks.push('scores')
    if (tags.length || messages.length || ids.some((id) => id.includes('-'))) risks.push('category')
  }
  if (targets.some(({ zone, name }) => hasNames(zone) && !name)) risks.push('wholePart')
  else if (targets.some(({ zone }) => HOLDS_ALL.has(zone))) risks.push('holdsAll')
  else if (targets.some(({ zone, name }) => zone !== 'XML' && /^\/.+\/$/.test(name))) risks.push('pattern')
  if (where === 'always' || (where === 'address' && splitList(ex.condition_value).some((one) => ANY_ADDRESS.test(one)))) risks.push('everywhere')
  else if (where === 'host' || (where === 'path' && ex.condition_value === '/' && ex.condition_operator === 'startsWith')) risks.push('anyPath')
  // Whoever attacks decides what is in there.
  if (where === 'other' || where === 'method' || (kind === 'field' && ex.value)) risks.push('forgeable')
  return risks
}

export type Width = 'narrow' | 'wide' | 'veryWide'
/** How much an exception lets through: which signatures, of what, and for which requests. */
export function widthOf(ex: ExceptionFields): Width {
  const risks = risksOf(ex)
  const has = (...some: Risk[]) => some.some((risk) => risks.includes(risk))
  if (has('letsThrough', 'scores')) return 'veryWide'
  if (kindOf(ex) === 'change') return 'narrow'
  const signatures = has('nothingChecked', 'allSignatures') ? 2 : has('category') ? 1 : 0
  const parts = kindOf(ex) === 'off' || has('wholePart', 'holdsAll', 'pattern') ? 1 : 0
  const requests = has('everywhere', 'anyPath', 'forgeable') ? 1 : 0
  const sum = signatures + parts + requests
  return sum >= 3 ? 'veryWide' : sum === 2 ? 'wide' : 'narrow'
}

export const BLANK_EXCEPTION: ExceptionFields = {
  name: '', description: null, waf_rule_id: null, action: 'allow', rule_id: null, rule_tag: null, rule_msg: null, zone: null, variable: null,
  matcher: 'equals', value: null, update_action: null, update_target: null, condition_variable: null, condition_operator: 'startsWith', condition_value: null,
}

// ── Events ──────────────────────────────────────────────────────────────────

/** Events as the API sends them. The policy agent writes the time in seconds, others wrote a date. */
export const readEvents = ({ events }: { events?: WafEvent[] }): WafEvent[] =>
  (events ?? []).map((event) => (/^\d+(\.\d+)?$/.test(event.time ?? '') ? { ...event, time: new Date(Number(event.time) * 1000).toISOString() } : event))

/** What writes events in the policy agent. All but the WAF have a page of their own, or none. */
export const PROTECTIONS = ['waf', 'rules', 'ratelimit', 'bans', 'policy', 'armor', 'req_fp', 'logic', 'leak_watch', 'governance'] as const
export type Protection = (typeof PROTECTIONS)[number]
export const protectionOf = ({ module }: WafEvent) => module || 'waf'

/** The signatures behind an event. Older agents name one, and not what it matched. Only the WAF has them. */
export function signaturesOf(event: WafEvent): EventSignature[] {
  if (protectionOf(event) !== 'waf') return []
  if (event.rules?.length) return event.rules
  return event.rule_id ? [{ rule_id: event.rule_id, severity: event.severity ?? null, msg: event.msg ?? null }] : []
}

/** The path as the WAF compares it: readable, without %20 and the like. */
export function pathOf(uri: string | null | undefined): string {
  const path = (uri ?? '').split(/[?#]/)[0]
  try { return decodeURIComponent(path) } catch { return path }
}

export type Outcome = 'blocked' | 'redirected' | 'challenged' | 'wouldBlock' | 'noticed' | 'passed'
/** As _event_result in backend/app/api/v1/waf.py. */
export function outcomeOf(event: WafEvent): Outcome {
  const { action, noticed } = event
  if (action === 'redirect') return 'redirected'
  if (action === 'challenge') return 'challenged'
  if (action === 'deny' || action === 'drop' || action === 'block') return 'blocked'
  // A rule that allows or only logs did what it is for.
  if (protectionOf(event) !== 'waf') return 'passed'
  return noticed ? 'noticed' : 'wouldBlock'
}

/** What the name of a field in an exception can be: the WAF reads some characters as something else. */
export const canName = (name: string) => !name.includes('%{') && (/^\/.*\/$/.test(name) ? !/[\s\p{Cc},;"'#|]/u.test(name) : !/[\s\p{Cc},;"'#|\\]/u.test(name))
/** Whether an exception can be for just the field of an event. */
const namesOne = ({ zone, name }: Target) => (name ? canName(name) && (zone === 'XML' || !/^\/.*\/$/.test(name)) : !hasNames(zone))

/** The exception that lets a request like this through, and as little else as possible. */
export function exceptionFor(event: WafEvent, signature: EventSignature, policies: WafPolicy[], listeners: WafListener[]): ExceptionFields {
  const target = signature.target ? targetOf(signature.target) : null
  const usable = target && namesOne(target) ? target : null
  const listener = listeners.find((one) => one.id === event.listener_id)
  const path = pathOf(event.uri)
  const id = signature.rule_id ?? ''
  return {
    ...BLANK_EXCEPTION,
    name: [id, usable?.name || usable?.zone, path].filter(Boolean).join(' ').slice(0, 100),
    // The policy that decides: one that only adds signatures can go.
    waf_rule_id: listener ? policiesFor(listener, policies)[0]?.id ?? null : null,
    // Without a field, it is the whole signature, but only here.
    action: usable ? 'allow' : 'remove',
    rule_id: id || null,
    ...(usable && targetFields([usable])),
    ...(path.startsWith('/') && { condition_variable: 'REQUEST_FILENAME', condition_operator: 'equals', condition_value: path }),
  }
}

/** Whether the WAF can compare a path, and as this one: it does not see white space at the end, for example. */
export const canCompare = (path: string, operator: string | null) =>
  !/\p{Cc}|\s$/u.test(path) && !(operator === 'equals' ? /%[\da-f]{2}/i.test(path) || climbs(path.replace(/%/g, '')) : climbs(path))

/** Whether a path has "../" in it, in some form. Exceptions for a path are not for these. */
const climbs = (path: string) => /[\\%]|(?:^|\/)\.\.(?:[/;?#\s]|$)/.test(path)

/** 2001:DB8:0::1 is 2001:db8::1. */
const address = (ip: string) => {
  try { return ip.includes(':') ? new URL(`http://[${ip}]/`).hostname.slice(1, -1) : ip } catch { return ip }
}

/** Whether an exception is for the request of an event. Null if the event does not tell. */
function isFor(ex: ExceptionFields, event: WafEvent, policies: WafPolicy[], listeners: WafListener[]): boolean | null {
  if (ex.waf_rule_id !== null) {
    const listener = listeners.find((one) => one.id === event.listener_id)
    if (!listener) return null
    if (!policiesFor(listener, policies).some(({ id }) => id === ex.waf_rule_id)) return false
  }
  const value = ex.condition_value ?? ''
  const path = pathOf(event.uri)
  switch (whereOf(ex)) {
    case 'always': return true
    case 'path': return ex.condition_operator === 'equals' ? path === value && canCompare(path, 'equals') : !climbs(path) && path.startsWith(value)
    case 'address': return splitList(value).map(address).includes(address(event.client ?? '')) || (value.includes('/') ? null : false)
    // The event is without the port, which the WAF compares, too.
    case 'host': return event.host ? event.host === value || (event.host === value.replace(/:\d+$/, '') ? null : false) : null
    default: return null
  }
}

/** With a condition, the WAF compares the names of fields and cookies exactly, and knows no patterns. */
const includes = ({ zone, name }: Target, hit: Target, exact: boolean) => {
  if (zone !== hit.zone) return false
  const pattern = zone === 'XML' ? null : /^\/(.+)\/$/.exec(name)
  if (!pattern) return !name || name === hit.name || ((!exact || zone === 'REQUEST_HEADERS') && name.toLowerCase() === hit.name.toLowerCase())
  if (exact) return false
  try { return new RegExp(pattern[1], 'i').test(hit.name) } catch { return false }
}

/** The recent events with a hit that an exception takes away. Null if they do not tell. */
export function eventsCovered(ex: ExceptionFields, events: WafEvent[], options: SignatureOptions | null, policies: WafPolicy[], listeners: WafListener[]): WafEvent[] | null {
  const { ids, tags, messages } = selectorsOf(ex)
  if (kindOf(ex) === 'change' || (kindOf(ex) === 'field' && ex.value) || messages.length) return null
  const targets = targetsOf(ex)
  const all = ids.length + tags.length === 0
  let unknown = false
  const covered = events.filter((event) => {
    const matches = isFor(ex, event, policies, listeners)
    if (matches === null) unknown = true
    return matches && signaturesOf(event).some(({ rule_id: id, target: hit }) => {
      if (!id) return false
      const chosen = () => {
        if (isVpatchRuleId(id)) return false
        const tagged = options?.rules.find((rule) => rule.id === id)?.tags ?? (/^9\d{5}$/.test(id) ? [CRS_TAG] : [])
        return all || tags.some((tag) => tagged.includes(tag) || (tag === CRS_TAG && /^9\d{5}$/.test(id)))
      }
      if (!ids.some((one) => overlaps(one, Number(id), Number(id))) && !chosen()) return false
      return kindOf(ex) === 'off' || (!!hit && targets.some((target) => includes(target, targetOf(hit), whereOf(ex) !== 'always')))
    })
  })
  return unknown && covered.length === 0 ? null : covered
}
