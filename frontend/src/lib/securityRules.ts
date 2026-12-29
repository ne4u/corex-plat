import type { ArmorListener } from './apiArmor'

export interface SecurityRule {
  id: number
  name: string
  enabled: boolean
  priority: number
  listener_ids: number[] | null
  expression: string
  action: string
  log: boolean
  no_log: boolean
  status_code: number | null
  /** Where to redirect to, or a challenge page other than the built-in one. */
  redirect_url: string | null
  redirect_code: number | null
  error_page_id: number | null
  challenge_mode?: 'captcha' | 'pow'
  updated_at: string
}

export interface ResponsePage {
  id: number
  code: number
  content_type: string
  content?: string
  listener_ids?: number[] | null
}

export interface RulesData {
  /** In the order in which they are checked. */
  rules: SecurityRule[]
  listeners: ArmorListener[]
  /** null if they cannot be loaded. */
  pages: ResponsePage[] | null
  /** Some rules read what CrowdSec says, and it says nothing. */
  crowdsecOff?: boolean
}

/** By what they do to a request that matches. */
export const ACTION_GROUPS = [
  { id: 'stop', actions: ['block', 'challenge', 'redirect', 'custom_response'] },
  { id: 'pass', actions: ['allow', 'skip_rules', 'skip_rules_ratelimit', 'skip_rules_waf'] },
  { id: 'record', actions: ['log'] },
] as const

/** Does the same as "allow", so only rules that already have it still offer it. */
export const SKIP_ALL = 'skip_all'

export const ACTION_VARIANT: Record<string, 'error' | 'warning' | 'default' | 'info'> = {
  block: 'error', challenge: 'warning', redirect: 'default', custom_response: 'default', log: 'info',
}

/** Last part of the translation keys of an action. */
export const actionKey = (action: string) => action.replace(/_(\w)/g, (_, letter: string) => letter.toUpperCase())

/** The agent writes no event for these, whatever the rule says, and always one for "log". */
export const hasLogSwitch = (action: string) => !['log', 'skip_rules', 'skip_rules_ratelimit', 'skip_rules_waf'].includes(action)

/** An expression without the texts in it, to look for the names of fields. */
export const withoutTexts = (expression: string | null) =>
  (expression ?? '').replace(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'/g, '""')

/**
 * Whether the rule runs when the application answers. The agent checks all of these after all of the others
 * (ast_is_response in policy-agent/src/modules/rules.rs).
 */
export const readsResponse = (expression: string) => /\bhttp\.response\./i.test(withoutTexts(expression))

/** The ids with one of them moved to the place of another, which makes room for it. */
export function moveRule(ids: number[], moved: number, target: number): number[] {
  const to = ids.indexOf(target)
  if (to < 0 || !ids.includes(moved)) return ids
  const rest = ids.filter((id) => id !== moved)
  rest.splice(to, 0, moved)
  return rest
}

/** Why visitors would get an empty page, as the last part of a translation key. */
export function pageProblem({ action, error_page_id: page }: Pick<SecurityRule, 'action' | 'error_page_id'>, pages: ResponsePage[] | null) {
  if (action !== 'custom_response') return null
  if (!page) return 'noPage'
  return pages && !pages.some(({ id }) => id === page) ? 'pageGone' : null
}
