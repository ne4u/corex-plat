import type { ArmorListener } from './apiArmor'
import { withoutTexts } from './securityRules'

export interface RiskRule {
  id: number
  name: string
  enabled: boolean
  /** Empty for all listeners. */
  listener_ids: number[] | null
  expression: string
  points: number
  category: string | null
  /** Whether its name is listed when it matches. */
  log: boolean
  ruleset_id: number
  updated_at: string
}

export interface RiskRuleset {
  id: number
  name: string
  slug: string
  description: string | null
  enabled: boolean
}

/** A security rule or rate limit that may use a score. */
export interface ScoreUser {
  name: string
  enabled: boolean
  expression: string | null
}

export interface RiskData {
  rules: RiskRule[]
  rulesets: RiskRuleset[]
  listeners: ArmorListener[]
  /** Null if they could not be loaded. */
  users: ScoreUser[] | null
  /** Null if it is not known. Nothing is scored without it. */
  fingerprinting: boolean | null
}

export const MAX_POINTS = 99

export const CATEGORIES = ['protocol', 'headers', 'geo', 'behavioral', 'list', 'trust', 'custom'] as const
export type Category = (typeof CATEGORIES)[number]

export const categoryOf = ({ category }: RiskRule): Category => CATEGORIES.find((one) => one === category) ?? 'custom'

/** What a security rule can read of a ruleset. */
export const OUTPUTS = ['score', 'rules_hit', 'rules_hit_count', 'hit_density'] as const
export type Output = (typeof OUTPUTS)[number]

export const isDefault = ({ slug }: { slug: string }) => slug === 'default'

/** The name of a field in expressions. The Default ruleset has the short ones. */
export const fieldName = (slug: string, output: Output = 'score') => (slug === 'default' ? `risk.${output}` : `risk.${slug}.${output}`)

/** Suggested levels, each up to its last score. The colors are those of the risk score in the logs. */
export const LEVELS = [
  { id: 'low', to: 15, color: 'text-green-400' },
  { id: 'medium', to: 35, color: 'text-amber-400' },
  { id: 'high', to: 60, color: 'text-orange-400' },
  { id: 'veryHigh', to: MAX_POINTS, color: 'text-red-400' },
] as const

/** The name that the server makes for a ruleset in expressions. */
export function slugOf(name: string): string {
  const slug = name.replace(/[^a-zA-Z0-9]+/g, '_').replace(/^_+|_+$/g, '').toLowerCase()
  if (!slug) return 'ruleset'
  return /^\d/.test(slug) ? `rs_${slug}` : slug
}

/** The same for a new ruleset, which gets a number if the name is in use. */
export function freeSlug(name: string, taken: string[]): string {
  const slug = slugOf(name)
  let free = slug
  for (let n = 2; taken.includes(free); n++) free = `${slug}_${n}`
  return free
}

/** Whether an expression reads the score of a ruleset, or something else that comes with it. */
export function readsScore(expression: string | null, slug: string): boolean {
  const names = slug === 'default' ? '(default\\.)?' : `${slug}\\.`
  return new RegExp(`(?<![\\w.])risk\\.${names}(${OUTPUTS.join('|')})(?![\\w.])`).test(withoutTexts(expression))
}

/** The rules that say the most about a request come first. Their order makes no difference to the score. */
export const byPoints = (a: RiskRule, b: RiskRule) => b.points - a.points || a.name.localeCompare(b.name, undefined, { numeric: true })
