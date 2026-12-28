import type { RateLimit } from './rateLimits'
import type { RiskRule, RiskRuleset } from './riskScoring'
import { SecurityRule, withoutTexts } from './securityRules'

export const CATEGORIES = ['search', 'ai_crawler', 'ai_agent', 'monitoring', 'custom'] as const
export type Category = (typeof CATEGORIES)[number]

export interface VerifiedBot {
  id: number
  /** Its name in rules. */
  slug: string
  name: string
  category: Category
  enabled: boolean
  user_agent_patterns: string[]
  rdns_suffixes: string[]
  feed_catalog_ids: string[]
  signature_agents: string[]
  source: 'core' | 'custom'
  notes: string | null
}

/** A published list of IP ranges, from the catalog of the security lists. */
export interface IpList {
  id: string
  name: string
  list_type: string
  category: string
  subscription: {
    enabled: boolean
    last_updated_at: string | null
    last_entry_count: number | null
    last_error: string | null
  } | null
}

/** A rule that reads what the check of a bot has found. */
export interface BotRule {
  kind: 'security' | 'risk' | 'limit'
  id: number
  name: string
  enabled: boolean
  expression: string
  action?: string | null
  points?: number
}

export interface BotsData {
  bots: VerifiedBot[]
  /** Null if they could not be loaded. */
  lists: IpList[] | null
  rules: BotRule[] | null
  /** Nothing is scored without request fingerprinting. */
  scoringOff: boolean
}

export interface CheckResult {
  verdict: 'verified' | 'failed' | 'unknown' | null
  name: string | null
  enabled: boolean | null
  checks: {
    ip_feed?: { matched_list: string | null; lists: string[]; loaded: boolean }
    rdns?: { suffixes: string[]; host: string | null; confirmed: boolean; answered: boolean }
    web_bot_auth?: { signature_present: boolean }
  }
}

export type Method = 'list' | 'dns' | 'signature'

/** How a visit can prove that it comes from the bot, in the order in which the agent tries it. */
export const methodsOf = (bot: VerifiedBot): Method[] => [
  ...(bot.feed_catalog_ids.length ? ['list' as const] : []),
  ...(bot.rdns_suffixes.length ? ['dns' as const] : []),
  ...(bot.signature_agents.length ? ['signature' as const] : []),
]

/** Whether the IP lists of a bot can be used. */
export function listState(bot: VerifiedBot, lists: IpList[]) {
  const own = bot.feed_catalog_ids.map((id) => lists.find((one) => one.id === id)?.subscription ?? null)
  const loaded = own.filter((one) => !!one?.enabled && !!one.last_entry_count)
  return {
    missing: own.length > loaded.length,
    ranges: loaded.reduce((sum, one) => sum + one!.last_entry_count!, 0),
    /** The oldest, if there are several. */
    updated: loaded.map((one) => one!.last_updated_at).filter((one): one is string => !!one).sort()[0] ?? null,
    error: own.find((one) => one?.last_error)?.last_error ?? null,
  }
}

export const usesBots = (expression: string | null) => /\bbot\./i.test(withoutTexts(expression))

const namesBot = ({ expression }: BotRule, slug: string) => expression.includes(`"${slug}"`) || expression.includes(`'${slug}'`)

/** The rules that no longer match without the bot. */
export const rulesNaming = (rules: BotRule[] | null, slug: string) => (rules ?? []).filter((rule) => namesBot(rule, slug))

export function botRules(security: SecurityRule[], risk: RiskRule[], rulesets: RiskRuleset[], limits: RateLimit[]): BotRule[] {
  const isOn = (rule: RiskRule) => rule.enabled && rulesets.find(({ id }) => id === rule.ruleset_id)?.enabled !== false
  const all: BotRule[] = [
    ...security.map(({ id, name, enabled, expression, action }) => ({ kind: 'security' as const, id, name, enabled, expression, action })),
    ...limits.map(({ id, name, enabled, expression, action }) => ({ kind: 'limit' as const, id, name, enabled, expression: expression ?? '', action })),
    ...risk.map((rule) => ({ kind: 'risk' as const, id: rule.id, name: rule.name, enabled: isOn(rule), expression: rule.expression, points: rule.points })),
  ]
  return all.filter(({ expression }) => usesBots(expression)).sort((a, b) => Number(b.enabled) - Number(a.enabled))
}

/** What rules call a new bot: made of its name, with a number if that is in use. */
export function freeSlug(name: string, taken: string[]): string {
  const slug = name.normalize('NFKD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').slice(0, 60).replace(/^-|-$/g, '') || 'bot'
  let free = slug
  for (let n = 2; taken.includes(free); n++) free = `${slug}-${n}`
  return free
}

/** The lines of a text field, without empty ones. */
export const linesOf = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)

/** Something to start with when checking a visit of the bot. */
export function sampleVisit(bot?: VerifiedBot): { userAgent: string; headers: string } {
  const plain = bot?.user_agent_patterns.find((pattern) => /^[\w -]+$/.test(pattern))
  const [agent] = bot && !bot.user_agent_patterns.length ? bot.signature_agents : []
  return { userAgent: plain ?? '', headers: agent ? `Signature-Agent: "${agent}"` : '' }
}

export function headersOf(text: string): Record<string, string> {
  const pairs = linesOf(text).map((line) => [line, line.indexOf(':')] as const).filter(([, colon]) => colon > 0)
  return Object.fromEntries(pairs.map(([line, colon]) => [line.slice(0, colon).trim(), line.slice(colon + 1).trim()]))
}
