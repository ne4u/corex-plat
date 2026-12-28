/**
 * Protect this site: one security baseline for a listener, composed from the
 * other wizard builders. Everything starts in monitor mode (WAF detection
 * only, virtual patches in detect, rules on log) unless the operator enforces.
 */
import { listeners, rateLimits, verifiedBots, waf, wafRules } from '../services/api'
import { modeOf } from '../lib/waf'
import { findByName, presets, wizardName } from './common'
import type { Strictness, WizardStep } from './common'
import { apiArmorSteps, loadApiArmorExisting } from './apiArmor'
import type { ApiArmorExisting } from './apiArmor'
import { botSteps, defaultVerifySlugs, SPOOFER_RULE } from './bots'
import { buildRateLimitSteps } from './rateLimit'
import type { RateTarget } from './rateLimit'
import { loadSecurityRuleExisting, ruleName, securityRuleSteps } from './securityRule'
import type { FeedId, SecurityRuleExisting, SecurityRuleInput } from './securityRule'

export type SiteType = keyof typeof presets.protectSite.siteTypes
export const SITE_TYPES = Object.keys(presets.protectSite.siteTypes) as SiteType[]

export interface ProtectSiteInput {
  siteType: SiteType
  strictness: Strictness
  listenerId: number
  enforce: boolean
}

export interface ProtectSiteExisting {
  listeners: any[]
  crsInstalled: boolean
  wafRules: any[]
  rateLimits: any[]
  security: SecurityRuleExisting
  bots: any[]
  apiArmor?: ApiArmorExisting
}

export function wafRuleName(listenerName: string): string {
  return wizardName(`WAF ${listenerName}`)
}

/** A WAF rule on the listener the operator made by hand is left alone. So is one
 *  for all listeners that blocks: a rule on the listener itself would replace it,
 *  and in monitor mode nothing would be blocked any more. */
export function manualWafRule(
  input: Pick<ProtectSiteInput, 'listenerId'>,
  existing: Pick<ProtectSiteExisting, 'listeners' | 'wafRules'>,
): any | undefined {
  const listener = existing.listeners.find((l) => l.id === input.listenerId)
  const name = wafRuleName(listener?.name ?? String(input.listenerId))
  const rules = existing.wafRules.filter((r) => r.enabled !== false)
  const own = rules.find((r) => r.listener_id === input.listenerId)
  if (own) return rules.find((r) => r.listener_id === input.listenerId && r.name !== name)
  return rules.find((r) => !r.listener_id && !r.backend_id && modeOf(r) === 'block')
}

export function wafPayload(input: ProtectSiteInput, listenerName: string): Record<string, unknown> {
  const cfg = presets.protectSite
  return {
    name: wafRuleName(listenerName),
    listener_id: input.listenerId,
    enabled: true,
    rule_set: cfg.waf.rule_set,
    engine: input.enforce ? 'On' : 'DetectionOnly',
    paranoia_level: cfg.paranoia_level[input.strictness],
    inbound_anomaly_threshold: cfg.waf.inbound_anomaly_threshold,
    outbound_anomaly_threshold: cfg.waf.outbound_anomaly_threshold,
    action: 'block',
  }
}

/** Shared rules keep the listeners they already cover; an empty list already means all. */
export function mergedListenerIds(rules: any[], name: string, listenerId: number): number[] {
  const current = findByName(rules, name)
  if (!current) return [listenerId]
  const ids: number[] = current.listener_ids || []
  if (ids.length === 0) return []
  return Array.from(new Set([...ids, listenerId]))
}

export function protectSiteSteps(input: ProtectSiteInput, existing: ProtectSiteExisting): WizardStep[] {
  const cfg = presets.protectSite
  const site = cfg.siteTypes[input.siteType]
  const listener = existing.listeners.find((l) => l.id === input.listenerId)
  const listenerName = listener?.name ?? String(input.listenerId)
  const steps: WizardStep[] = []

  if (!existing.crsInstalled) {
    steps.push({
      key: 'crs',
      label: 'crsDownload',
      run: async () => {
        await waf.crs.download()
      },
    })
  }

  if (!manualWafRule(input, existing)) {
    const payload = wafPayload(input, listenerName)
    const current = findByName(existing.wafRules, payload.name as string)
    steps.push({
      key: `waf:${payload.name}`,
      label: current ? 'wafUpdate' : 'wafCreate',
      values: { name: payload.name as string, engine: payload.engine as string, paranoia: payload.paranoia_level as number },
      run: async (ctx) => {
        const id = current?.id ?? ctx.ids[`waf:${payload.name}`]
        if (id) {
          await wafRules.update(id, payload)
        } else {
          const res = await wafRules.create(payload)
          ctx.ids[`waf:${payload.name}`] = res.data?.id
        }
        ctx.dirtyConfig = true
      },
    })
  }

  // For all listeners. Monitor mode leaves those alone that block already.
  const vpMode = input.enforce ? 'block' : 'detect'
  steps.push({
    key: 'vpatches',
    label: 'vpatches',
    values: { severities: cfg.vpatch_severities.join(', '), mode: vpMode },
    run: async (ctx) => {
      await waf.vpatches.bulk({ severities: cfg.vpatch_severities, enabled: true, mode: vpMode, only_off: !input.enforce })
      ctx.dirtyConfig = true
    },
  })

  for (const target of site.rate_limits as RateTarget[]) {
    const path = target === 'login' ? site.login_path : undefined
    steps.push(...buildRateLimitSteps(
      { target, strictness: input.strictness, listenerId: input.listenerId, enforce: input.enforce, path, listenerName },
      { rateLimits: existing.rateLimits },
    ))
  }

  for (const feed of cfg.feeds as FeedId[]) {
    const ruleInput: SecurityRuleInput = {
      template: 'threatFeed', label: '', values: [], feed, listenerIds: [], enforce: input.enforce,
    }
    ruleInput.listenerIds = mergedListenerIds(existing.security.rules, ruleName(ruleInput), input.listenerId)
    steps.push(...securityRuleSteps(ruleInput, existing.security))
  }

  steps.push(...botSteps({
    verifySlugs: defaultVerifySlugs(existing.bots, cfg.verify_bot_categories),
    spooferAction: input.enforce ? (presets.bots.spoofer_enforce_action as 'challenge') : 'log',
    aiCrawlerAction: 'off',
    listenerIds: mergedListenerIds(existing.security.rules, SPOOFER_RULE, input.listenerId),
  }, { bots: existing.bots, rules: existing.security.rules }))

  if (site.api_armor && existing.apiArmor) {
    steps.push(...apiArmorSteps(
      { listenerIds: [input.listenerId], learnSchemas: true, enforce: input.enforce, enableReqFp: true },
      existing.apiArmor,
    ))
  }
  return steps
}

export async function loadProtectSiteExisting(siteType: SiteType): Promise<ProtectSiteExisting> {
  const [list, crs, wafList, limits, security, bots, armor] = await Promise.all([
    listeners.list(),
    waf.crs.status(),
    wafRules.list(),
    rateLimits.list(),
    loadSecurityRuleExisting(),
    verifiedBots.list(),
    presets.protectSite.siteTypes[siteType].api_armor ? loadApiArmorExisting() : Promise.resolve(undefined),
  ])
  return {
    listeners: list.data || [],
    crsInstalled: !!crs.data?.files_present,
    wafRules: wafList.data || [],
    rateLimits: limits.data || [],
    security,
    bots: bots.data || [],
    apiArmor: armor,
  }
}
