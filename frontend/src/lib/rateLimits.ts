import type { ArmorListener } from './apiArmor'
import { XdpState, xdpProblem } from './crowdsec'

export interface RateLimit {
  id: number
  name: string
  enabled: boolean
  listener_id: number | null
  limit_type: 'basic' | 'advanced' | 'waf' | 'security_rule' | 'waf_or_security_rule' | 'response_code'
  action: string | null
  events: number | null
  burst: number | null
  window_seconds: number | null
  duration_seconds: number | null
  waf_event_threshold: number | null
  waf_window_seconds: number | null
  waf_block_duration: number | null
  /** The one that visitors get, and the one of the application that counts. */
  response_code: number | null
  match_status_code: number | null
  rate_key: string | null
  rate_header: string | null
  path_pattern: string | null
  method: string | null
  expression: string | null
  /** Only for advanced limits, from before there was a path for all of them. */
  url_path: string | null
  user_agent: string | null
  consistency: 'strict' | 'local'
  algorithm: 'sliding' | 'gcra'
  log: boolean | null
  no_log: boolean | null
  updated_at: string | null
}

export interface LimitsData {
  /** In the order in which they are checked. */
  limits: RateLimit[]
  listeners: ArmorListener[]
  /** What a limit may count by, and is known to be missing. */
  noAsn: boolean
  noLogins: boolean
  /** Some limits read what CrowdSec says, and it says nothing. */
  crowdsecOff: boolean
}

export type Counts = 'requests' | 'responses' | 'waf' | 'rules' | 'hits'
export const COUNTS: Counts[] = ['requests', 'responses', 'waf', 'rules', 'hits']

/** The limit type for what is counted. Requests have two of them. */
export const TYPE_OF: Record<Exclude<Counts, 'requests'>, RateLimit['limit_type']> = {
  responses: 'response_code', waf: 'waf', rules: 'security_rule', hits: 'waf_or_security_rule',
}

export const countsOf = ({ limit_type: type }: Pick<RateLimit, 'limit_type'>): Counts =>
  COUNTS.find((one) => one !== 'requests' && TYPE_OF[one] === type) ?? 'requests'

/** Whether it counts what the WAF or security rules stop. No exemption from limits is one from these. */
export const onHits = (counts: Counts) => ['waf', 'rules', 'hits'].includes(counts)

export interface Numbers {
  /** So many are fine, and the next one is over the limit. */
  limit: number
  window: number
  /** For how long the action goes on after that. */
  lasts: number
}

export const DEFAULTS: Record<Counts, Numbers> = {
  requests: { limit: 100, window: 60, lasts: 300 },
  responses: { limit: 20, window: 60, lasts: 300 },
  waf: { limit: 5, window: 60, lasts: 900 },
  rules: { limit: 5, window: 60, lasts: 900 },
  hits: { limit: 5, window: 60, lasts: 900 },
}
export const DEFAULT_MATCH = 404

/** With what stands for a missing number, as _rate_limits in backend/app/services/policy_agent.py has it. */
export function numbersOf(r: RateLimit): Numbers {
  return countsOf(r) === 'waf'
    ? { limit: r.waf_event_threshold || 1, window: r.waf_window_seconds || 60, lasts: r.waf_block_duration ?? 0 }
    : { limit: r.events ?? 0, window: r.window_seconds || 60, lasts: r.duration_seconds ?? 0 }
}

export const burstOf = (r: RateLimit) => (countsOf(r) === 'waf' ? 0 : r.burst ?? 0)

/** Whether the limits below never apply to what this one is for. */
export const exemptsAll = (r: RateLimit) => r.action === 'allow' && numbersOf(r).limit + burstOf(r) === 0

/** By what they do to a request over the limit. */
export const ACTION_GROUPS = [
  { id: 'stop', actions: ['block', 'challenge', 'tarpit'] },
  { id: 'pass', actions: ['allow'] },
  { id: 'record', actions: ['log'] },
] as const

export const ACTION_VARIANT: Record<string, 'error' | 'warning' | 'info'> = {
  block: 'error', tarpit: 'error', challenge: 'warning', log: 'info',
}

export const refuses = (action: string | null) => !action || action === 'block' || action === 'tarpit'

/** The status that visitors get if the limit names none. */
export const defaultStatus = (counts: Counts) => (onHits(counts) ? 403 : 429)

export const KEY_GROUPS = [
  { id: 'client', keys: ['src', 'asn', 'ja4', 'ja4t'] },
  { id: 'user', keys: ['login', 'principal', 'api_key', 'user_id', 'header'] },
  { id: 'together', keys: ['path', 'graphql_operation'] },
] as const
export const isKnownKey = (key: string) => KEY_GROUPS.some(({ keys }) => (keys as readonly string[]).includes(key))

/** The agent does not know these any more when the response comes. */
const REQUEST_KEYS = ['ja4', 'ja4t', 'api_key', 'graphql_operation']
export const canCount = (key: string, counts: Counts) => counts !== 'responses' || !REQUEST_KEYS.includes(key)

/** Headers that the agent reads if the limit names none. */
export const DEFAULT_HEADER: Record<string, string> = { user_id: 'X-User-ID', header: 'X-API-Key' }

/** The agent takes several names for the address. */
export const keyOf = ({ rate_key: key }: Pick<RateLimit, 'rate_key'>) =>
  !key || ['ip', 'src_ip', 'src-ip'].includes(key) ? 'src' : key

/** How the path of a request has to start. Advanced limits may have it in two fields, and both have to fit. */
export function pathOf(r: RateLimit): string {
  const path = r.path_pattern ?? ''
  const other = r.limit_type === 'advanced' ? r.url_path ?? '' : ''
  return path.startsWith(other) ? path : other
}

/** Why a limit can't count by this, and counts by address. */
export const keyProblem = (key: string, { noAsn, noLogins }: Pick<LimitsData, 'noAsn' | 'noLogins'>) =>
  key === 'asn' && noAsn ? 'noAsn' : key === 'login' && noLogins ? 'noLogins' : null

/** What is wrong with a limit, as the last part of translation keys. */
export function problemsOf(r: RateLimit, data: Pick<LimitsData, 'noAsn' | 'noLogins'>): string[] {
  const { limit } = numbersOf(r)
  const none = limit + burstOf(r) === 0
  return [
    none && refuses(r.action) && !onHits(countsOf(r)) && 'refusesAll',
    !none && r.action === 'allow' && 'exemptsLate',
    keyProblem(keyOf(r), data),
  ].filter((problem): problem is string => !!problem)
}

/** Whether only the settings of Host Defense keep the kernel from dropping who such a limit blocks. */
export const couldDropInKernel = (key: string, xdp: XdpState | null) =>
  key === 'src' && !!xdp?.preflight.ready && !xdp.realip_active
  && !(xdp.settings.enabled && xdp.settings.mode === 'enforce' && xdp.settings.mirror_rate_bans)

/** Whether the kernel drops what comes to the guarded ports from who a limit by this key blocks (mirror_rate_ban and
 * drop_in_kernel in policy-agent/src/agent.rs). The port is that of the only listener the limit is for. */
export function dropsInKernel(action: string, key: string, xdp: XdpState | null, port?: number): boolean {
  if (!['block', 'tarpit'].includes(action)) return false
  if (!xdp?.settings.enabled || !xdp.settings.mirror_rate_bans || !xdp.preflight.ready) return false
  // Who comes to another port still has to wait there. A block is the same everywhere.
  if (action === 'tarpit' && port && xdp.settings.ports?.includes(port) === false) return false
  if (key === 'ja4t') return action === 'block' && xdp.settings.ja4t_mode === 'enforce'
  return key === 'src' && xdp.settings.mode === 'enforce' && !xdpProblem(xdp)
}
