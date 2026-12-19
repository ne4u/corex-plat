import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  verifiedBots: { update: vi.fn() },
  securityRules: { validate: vi.fn(), create: vi.fn(), update: vi.fn() },
}))
vi.mock('../../services/api', () => api)

import { AI_CRAWLER_RULE, botSteps, defaultVerifySlugs, slugsToEnable, SPOOFER_RULE } from '../bots'
import type { BotInput } from '../bots'
import { newWizardContext, presets } from '../common'

const bots = [
  { id: 1, slug: 'googlebot', name: 'Googlebot', category: 'search', enabled: false },
  { id: 2, slug: 'bingbot', name: 'Bingbot', category: 'search', enabled: true },
  { id: 3, slug: 'gptbot', name: 'GPTBot', category: 'ai_crawler', enabled: false },
  { id: 4, slug: 'claudebot', name: 'ClaudeBot', category: 'ai_crawler', enabled: false },
  { id: 5, slug: 'chatgpt-user', name: 'ChatGPT-User', category: 'ai_agent', enabled: false },
]

const input = (over: Partial<BotInput> = {}): BotInput => ({
  verifySlugs: ['googlebot', 'bingbot'],
  spooferAction: 'log',
  aiCrawlerAction: 'off',
  listenerIds: [],
  ...over,
})

describe('bot wizard builder', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.securityRules.validate.mockResolvedValue({ data: { ok: true } })
    api.securityRules.create.mockResolvedValue({ data: { id: 50 } })
  })

  it('defaults to search engines plus bots already on', () => {
    expect(defaultVerifySlugs(bots)).toEqual(['googlebot', 'bingbot'])
  })

  it('enables only bots that are off, and adds AI crawlers when that policy is on', () => {
    expect(slugsToEnable(input(), bots)).toEqual(['googlebot'])
    expect(slugsToEnable(input({ aiCrawlerAction: 'block' }), bots)).toEqual(['googlebot', 'gptbot', 'claudebot'])
  })

  it('builds enable steps and the spoofer rule in log mode', async () => {
    const steps = botSteps(input(), { bots, rules: [] })
    expect(steps.map((s) => s.key)).toEqual(['bot:googlebot', `rule:${SPOOFER_RULE}`])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.verifiedBots.update).toHaveBeenCalledWith(1, { enabled: true })
    expect(api.securityRules.create).toHaveBeenCalledWith(expect.objectContaining({
      name: SPOOFER_RULE,
      expression: presets.bots.spoofer_expression,
      action: 'log',
    }))
  })

  it('updates existing rules by name and adds pow for challenge', async () => {
    const rules = [{ id: 7, name: SPOOFER_RULE }, { id: 8, name: AI_CRAWLER_RULE }]
    const steps = botSteps(input({ spooferAction: 'challenge', aiCrawlerAction: 'block' }), { bots, rules })
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.securityRules.update).toHaveBeenCalledWith(7, expect.objectContaining({ action: 'challenge', challenge_mode: 'pow' }))
    expect(api.securityRules.update).toHaveBeenCalledWith(8, expect.objectContaining({
      action: 'block',
      expression: presets.bots.ai_crawler_expression,
    }))
    expect(api.securityRules.create).not.toHaveBeenCalled()
  })

  it('skips rules that are off', () => {
    const steps = botSteps(input({ spooferAction: 'off', verifySlugs: ['bingbot'] }), { bots, rules: [] })
    expect(steps).toEqual([])
  })
})
