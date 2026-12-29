import { crowdsec } from '../services/api'
import type { RiskRule } from './riskScoring'
import { SecurityRule, withoutTexts } from './securityRules'

export interface CrowdsecSettings {
  enabled: boolean
  lapi_url: string
  api_key_configured: boolean
  tls_verify: boolean
  /** Of "ip" and "range". */
  scopes: string[]
  cti_api_key_configured: boolean
  cti_enabled: boolean
}

/** What the policy agent says about itself. */
export interface CrowdsecStatus {
  enabled: boolean
  lapi_url: string
  cti_enabled: boolean
  /** In seconds. */
  last_success_at: number | null
  last_error: string | null
  cti_last_error: string | null
  cti_cache_size: number
  decision_counts: DecisionCounts
}

interface DecisionCounts {
  total?: number
  /** How many match a search. Not all of them are listed. */
  found?: number
  by_type?: Record<string, number>
  by_origin?: Record<string, number>
}

export interface Decision {
  id: number
  value: string
  type: string
  scenario: string
  origin: string
  ttl_secs: number
}

export interface DecisionPage {
  decisions: Decision[]
  decision_counts: DecisionCounts
}

export interface XdpState {
  settings: {
    enabled: boolean
    mode: 'off' | 'monitor' | 'enforce'
    ja4t_mode?: 'off' | 'monitor' | 'enforce'
    mirror_crowdsec: boolean
    mirror_rate_bans?: boolean
    ports?: number[]
    allow_cidrs?: string[]
  }
  /** The kernel sees a CDN or load balancer instead of visitors. */
  realip_active: boolean
  agent: { mirror_crowdsec?: boolean; mirrored?: { crowdsec?: number; skipped_crowdsec?: number } } | null
  preflight: { ready: boolean }
}

export const DECISION_VARIANT: Record<string, 'error' | 'warning'> = { ban: 'error', captcha: 'warning' }

/** Whether an expression uses what CrowdSec says about an address. */
export const readsCrowdsec = (expression: string | null) => /\bcrowdsec\./i.test(withoutTexts(expression))

/** Whether some of these read what CrowdSec says while it is off. */
export async function missesCrowdsec(rules: { expression: string | null }[]): Promise<boolean> {
  if (!rules.some(({ expression }) => readsCrowdsec(expression))) return false
  return crowdsec.settings.get().then(
    (res) => !res.data.enabled,
    // Its feature flag is off. Of anything else that goes wrong, nothing is known.
    (err) => err?.response?.status === 403,
  )
}

/** As the last part of translation keys. */
export type Connection = 'off' | 'stillOn' | 'noAgent' | 'unapplied' | 'failing' | 'ok' | 'connecting'

/** How the settings and what the agent does with them fit together. */
export function connectionOf(settings: CrowdsecSettings, status: CrowdsecStatus | null): Connection {
  if (!settings.enabled) return status?.enabled ? 'stillOn' : 'off'
  if (!status) return 'noAgent'
  if (!status.enabled || status.lapi_url.replace(/\/+$/, '') !== settings.lapi_url) return 'unapplied'
  if (status.last_error) return 'failing'
  return status.last_success_at ? 'ok' : 'connecting'
}

/** Why the kernel drops no address that CrowdSec bans, whatever the switch says. */
export function xdpProblem(xdp: XdpState | null) {
  if (!xdp) return 'unknown'
  if (xdp.realip_active) return 'realip'
  if (!xdp.settings.enabled) return 'off'
  if (xdp.settings.mode === 'off') return 'modeOff'
  return xdp.preflight.ready ? null : 'notReady'
}

/** Who made a decision, as the last part of a translation key. Null for one that is not known here. */
export function originKey(origin: string) {
  const name = origin.toLowerCase()
  if (name === 'capi') return 'community'
  if (name.startsWith('lists')) return 'list'
  if (name.startsWith('cscli')) return 'manual'
  if (name === 'console') return 'console'
  return ['crowdsec', 'appsec'].includes(name) ? 'own' : null
}

/** How many decisions come from lists that everybody gets, and not from what happened here. */
export const sharedCount = (byOrigin: Record<string, number> = {}) =>
  Object.entries(byOrigin).reduce((sum, [origin, count]) => (['community', 'list'].includes(originKey(origin) ?? '') ? sum + count : sum), 0)

const MINUTE = 60
const HOUR = 60 * MINUTE
const DAY = 24 * HOUR
const steps = (seconds: number) =>
  seconds < 2 * MINUTE ? [seconds, 'second'] as const
    : seconds < 2 * HOUR ? [Math.floor(seconds / MINUTE), 'minute'] as const
      : seconds < 2 * DAY ? [Math.floor(seconds / HOUR), 'hour'] as const
        : [Math.floor(seconds / DAY), 'day'] as const

/** Such as "3 hours", rounded down. */
export function formatLeft(seconds: number, language: string): string {
  const [count, unit] = steps(Math.max(0, Math.floor(seconds)))
  return new Intl.NumberFormat(language, { style: 'unit', unit, unitDisplay: 'long' }).format(count)
}

/** Such as "3 minutes ago". */
export function formatAgo(seconds: number, language: string): string {
  const [count, unit] = steps(Math.max(0, Math.floor(seconds)))
  return new Intl.RelativeTimeFormat(language, { numeric: 'auto' }).format(-count, unit)
}

/** What a new security rule starts with. The dialog asks for the rest. */
export const securityPreset = (kind: 'block' | 'challenge'): SecurityRule => ({
  id: 0, name: '', enabled: true, priority: 0, listener_ids: [], log: true, no_log: false, updated_at: '',
  expression: `crowdsec.decision = "${kind === 'block' ? 'ban' : 'captcha'}"`,
  action: kind,
  status_code: null, redirect_url: null, redirect_code: null, error_page_id: null,
})

/** The same for a risk rule: enough points to matter, too few to decide alone. */
export const riskPreset = (rulesetId: number): RiskRule => ({
  id: 0, name: '', enabled: true, listener_ids: [], log: true, updated_at: '', ruleset_id: rulesetId,
  expression: 'crowdsec.matched = true', points: 40, category: 'list',
})
