/**
 * Security rule wizard: a template plus a few values becomes a named security
 * list (or a threat-feed subscription) and a first-match security rule on it.
 */
import { securityLists, securityRules } from '../services/api'
import {
  chooseAction, fillTemplate, findByName, listSlug, PATH_RE, presets, wizardName,
} from './common'
import type { WizardStep } from './common'

export type RuleTemplate = keyof typeof presets.securityRule.templates
export const RULE_TEMPLATES = Object.keys(presets.securityRule.templates) as RuleTemplate[]
export type ListType = 'network' | 'asn' | 'geo' | 'ja4'
export type FeedId = keyof typeof presets.securityRule.templates.threatFeed.feeds
export const FEED_IDS = Object.keys(presets.securityRule.templates.threatFeed.feeds) as FeedId[]
export type RuleEnforceAction = 'block' | 'challenge'

export interface SecurityRuleInput {
  template: RuleTemplate
  /** Short label; becomes part of the list and rule names. Unused for feeds. */
  label: string
  /** Raw entries (countries, IPs/CIDRs, ASNs, JA4 fingerprints). */
  values: string[]
  path?: string
  feed?: FeedId
  listenerIds: number[]
  enforce: boolean
  action?: RuleEnforceAction
}

export interface SecurityRuleExisting {
  rules: any[]
  lists: Partial<Record<ListType, any[]>>
  /** Entries from `securityLists.catalog.list()`. */
  catalog: any[]
}

type ListTemplate = Exclude<RuleTemplate, 'threatFeed'>

const COUNTRY_RE = /^[A-Za-z]{2}$/
const ASN_RE = /^(AS)?\d{1,10}$/i

function listTypeFor(input: SecurityRuleInput): ListType {
  if (input.template === 'threatFeed') {
    return presets.securityRule.templates.threatFeed.feeds[input.feed as FeedId].list_type as ListType
  }
  return presets.securityRule.templates[input.template as ListTemplate].list_type as ListType
}

export function normalizeValue(type: ListType, value: string): string {
  const v = value.trim()
  if (type === 'geo') return v.toUpperCase()
  if (type === 'asn') return `AS${v.replace(/^AS/i, '')}`
  if (type === 'ja4') return v.toLowerCase()
  return v
}

export function ruleListName(input: SecurityRuleInput): string {
  if (input.template === 'threatFeed') return `corex_${input.feed}`
  return listSlug(`wizard_${input.template}_${input.label}`)
}

export function ruleName(input: SecurityRuleInput): string {
  const words = presets.securityRule.templates[input.template].name
  if (input.template === 'threatFeed') return wizardName(`${words} ${input.feed}`)
  return wizardName(`${words} ${input.label.trim()}`)
}

/** Preset enforce action for a template; threat feeds carry their own. */
export function presetAction(template: RuleTemplate, feed: FeedId = 'feodo_c2'): RuleEnforceAction {
  if (template === 'threatFeed') {
    return presets.securityRule.templates.threatFeed.feeds[feed].enforce_action as RuleEnforceAction
  }
  return presets.securityRule.templates[template as ListTemplate].enforce_action as RuleEnforceAction
}

function enforceActionFor(input: SecurityRuleInput): string {
  return presetAction(input.template, input.feed as FeedId)
}

export function ruleExpression(input: SecurityRuleInput): string {
  const list = ruleListName(input)
  if (input.template === 'threatFeed') {
    const type = listTypeFor(input) as keyof typeof presets.securityRule.fields
    return fillTemplate(presets.securityRule.templates.threatFeed.expression, {
      field: presets.securityRule.fields[type], list_type: type, list,
    })
  }
  const tpl = presets.securityRule.templates[input.template as ListTemplate]
  const path = input.path?.trim() || presets.securityRule.templates.allowOnlyIps.default_path
  return fillTemplate(tpl.expression, { list, path })
}

/** Returns an error key (under wizards.securityRule.errors) per invalid field. */
export function validateSecurityRuleInput(input: SecurityRuleInput): Record<string, string> {
  const errors: Record<string, string> = {}
  if (input.template === 'threatFeed') {
    if (!input.feed || !FEED_IDS.includes(input.feed)) errors.feed = 'feedRequired'
    return errors
  }
  if (!listSlug(input.label)) errors.label = 'labelRequired'
  const type = listTypeFor(input)
  if (input.values.length === 0) errors.values = 'valuesRequired'
  else if (type === 'geo' && input.values.some((v) => !COUNTRY_RE.test(v.trim()))) errors.values = 'countryInvalid'
  else if (type === 'asn' && input.values.some((v) => !ASN_RE.test(v.trim()))) errors.values = 'asnInvalid'
  if (input.template === 'allowOnlyIps' && input.path && !PATH_RE.test(input.path.trim())) errors.path = 'pathInvalid'
  return errors
}

/** The list is created by an earlier step, so a pre-flight check can't find it yet. */
export function isMissingListError(error: string | null | undefined): boolean {
  return /Security list not found/i.test(error || '')
}

export function rulePayload(input: SecurityRuleInput): Record<string, unknown> {
  const action = chooseAction(input.enforce, input.action ?? enforceActionFor(input))
  return {
    name: ruleName(input),
    enabled: true,
    listener_ids: input.listenerIds,
    expression: ruleExpression(input),
    action,
    log: true,
    ...(action === 'challenge' ? { challenge_mode: presets.securityRule.challenge_mode } : {}),
  }
}

function listStep(input: SecurityRuleInput, existing: SecurityRuleExisting): WizardStep {
  const type = listTypeFor(input)
  const name = ruleListName(input)
  const values = Array.from(new Set(input.values.map((v) => normalizeValue(type, v)).filter(Boolean)))
  const current = findByName(existing.lists[type], name)
  const api = securityLists[type]
  return {
    key: `list:${type}:${name}`,
    label: current ? 'listUpdate' : 'listCreate',
    values: { type, name, count: values.length },
    run: async (ctx) => {
      const id = current?.id ?? ctx.ids[`list:${type}:${name}`]
      if (!id) {
        const res = await api.create({
          name,
          description: 'Created by the security rule wizard',
          entries: values.map((value) => ({ value })),
        })
        ctx.ids[`list:${type}:${name}`] = res.data?.id
      } else {
        const have = new Set(((await api.entries.list(id)).data || []).map((e: any) => normalizeValue(type, String(e.value))))
        for (const value of values) {
          if (!have.has(value)) await api.entries.create(id, { value })
        }
      }
      ctx.dirtyConfig = true
    },
  }
}

function feedStep(input: SecurityRuleInput, existing: SecurityRuleExisting): WizardStep | null {
  const entry = existing.catalog.find((e) => e.id === input.feed)
  if (entry?.subscription) return null
  return {
    key: `feed:${input.feed}`,
    label: 'feedSubscribe',
    values: { feed: entry?.name ?? String(input.feed) },
    run: async (ctx) => {
      await securityLists.catalog.subscribe(String(input.feed), { auto_apply: true, starter_rule: 'none' })
      ctx.dirtyConfig = true
    },
  }
}

export function securityRuleSteps(input: SecurityRuleInput, existing: SecurityRuleExisting): WizardStep[] {
  const steps: WizardStep[] = []
  if (input.template === 'threatFeed') {
    const sub = feedStep(input, existing)
    if (sub) steps.push(sub)
  } else {
    steps.push(listStep(input, existing))
  }
  steps.push(ruleStep(rulePayload(input), existing.rules))
  return steps
}

/** Validates the expression, then creates the rule or updates the one with the same name. */
export function ruleStep(payload: Record<string, unknown>, rules: any[]): WizardStep {
  const name = payload.name as string
  const current = findByName(rules, name)
  return {
    key: `rule:${name}`,
    label: current ? 'ruleUpdate' : 'ruleCreate',
    values: { name, action: payload.action as string },
    run: async (ctx) => {
      const check = (await securityRules.validate(payload.expression as string)).data
      if (check && check.ok === false) throw new Error(check.error || 'Invalid expression')
      const id = current?.id ?? ctx.ids[`rule:${name}`]
      if (id) {
        await securityRules.update(id, payload)
      } else {
        const res = await securityRules.create(payload)
        ctx.ids[`rule:${name}`] = res.data?.id
      }
      ctx.dirtyConfig = true
    },
  }
}

/** Loads everything `securityRuleSteps` needs to detect objects it can reuse. */
export async function loadSecurityRuleExisting(): Promise<SecurityRuleExisting> {
  const [rules, network, asn, geo, ja4, catalog] = await Promise.all([
    securityRules.list(),
    securityLists.network.list(),
    securityLists.asn.list(),
    securityLists.geo.list(),
    securityLists.ja4.list(),
    securityLists.catalog.list(),
  ])
  return {
    rules: rules.data || [],
    lists: { network: network.data || [], asn: asn.data || [], geo: geo.data || [], ja4: ja4.data || [] },
    catalog: catalog.data?.entries || [],
  }
}
