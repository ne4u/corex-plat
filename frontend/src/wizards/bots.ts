/**
 * Bot management wizard: turn on verification for chosen core-pack bots, then
 * add rules for clients that claim to be a bot but fail verification, and
 * optionally for AI crawlers. Verification alone never allows traffic.
 */
import { verifiedBots } from '../services/api'
import { presets, wizardName } from './common'
import type { WizardStep } from './common'
import { ruleStep } from './securityRule'

export type SpooferAction = 'off' | 'log' | 'challenge' | 'block'
export type AiCrawlerAction = 'off' | 'log' | 'block'
export const SPOOFER_ACTIONS: SpooferAction[] = ['off', 'log', 'challenge', 'block']
export const AI_CRAWLER_ACTIONS: AiCrawlerAction[] = ['off', 'log', 'block']

export interface BotInput {
  verifySlugs: string[]
  spooferAction: SpooferAction
  aiCrawlerAction: AiCrawlerAction
  listenerIds: number[]
}

export interface BotExisting {
  bots: any[]
  rules: any[]
}

export const SPOOFER_RULE = wizardName('bot spoofers')
export const AI_CRAWLER_RULE = wizardName('AI crawlers')

export function defaultVerifySlugs(bots: any[], categories: string[] = presets.bots.default_verify_categories): string[] {
  return bots.filter((b) => b.enabled || categories.includes(b.category)).map((b) => b.slug)
}

/** The AI-crawler rule only sees crawlers whose verification is on. */
export function slugsToEnable(input: BotInput, bots: any[]): string[] {
  const wanted = new Set(input.verifySlugs)
  if (input.aiCrawlerAction !== 'off') {
    for (const b of bots) if (b.category === 'ai_crawler') wanted.add(b.slug)
  }
  return bots.filter((b) => wanted.has(b.slug) && !b.enabled).map((b) => b.slug)
}

function rulePayload(name: string, expression: string, action: string, listenerIds: number[]) {
  return {
    name,
    enabled: true,
    listener_ids: listenerIds,
    expression,
    action,
    log: true,
    ...(action === 'challenge' ? { challenge_mode: presets.securityRule.challenge_mode } : {}),
  }
}

export function spooferRulePayload(input: BotInput) {
  return rulePayload(SPOOFER_RULE, presets.bots.spoofer_expression, input.spooferAction, input.listenerIds)
}

export function aiCrawlerRulePayload(input: BotInput) {
  return rulePayload(AI_CRAWLER_RULE, presets.bots.ai_crawler_expression, input.aiCrawlerAction, input.listenerIds)
}

export function botSteps(input: BotInput, existing: BotExisting): WizardStep[] {
  const steps: WizardStep[] = []
  for (const slug of slugsToEnable(input, existing.bots)) {
    const bot = existing.bots.find((b) => b.slug === slug)
    steps.push({
      key: `bot:${slug}`,
      label: 'botEnable',
      values: { name: bot.name, category: bot.category },
      run: async (ctx) => {
        await verifiedBots.update(bot.id, { enabled: true })
        ctx.dirtyConfig = true
      },
    })
  }
  if (input.spooferAction !== 'off') steps.push(ruleStep(spooferRulePayload(input), existing.rules))
  if (input.aiCrawlerAction !== 'off') steps.push(ruleStep(aiCrawlerRulePayload(input), existing.rules))
  return steps
}
