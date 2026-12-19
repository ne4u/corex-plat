import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  waf: { crs: { download: vi.fn() }, vpatches: { bulk: vi.fn() } },
  wafRules: { create: vi.fn(), update: vi.fn() },
  rateLimits: { create: vi.fn(), update: vi.fn() },
  securityRules: { validate: vi.fn(), create: vi.fn(), update: vi.fn() },
  securityLists: { catalog: { subscribe: vi.fn() } },
  verifiedBots: { update: vi.fn() },
  listeners: { get: vi.fn(), update: vi.fn() },
  apiArmor: {
    settings: { get: vi.fn(), update: vi.fn() },
    discovery: { updateSettings: vi.fn(), analyze: vi.fn() },
    presets: { apply: vi.fn() },
  },
  settings: { update: vi.fn() },
}))
vi.mock('../../services/api', () => api)

import { newWizardContext } from '../common'
import { SPOOFER_RULE } from '../bots'
import { mergedListenerIds, protectSiteSteps, wafPayload, wafRuleName } from '../protectSite'
import type { ProtectSiteExisting, ProtectSiteInput } from '../protectSite'

const existing = (over: Partial<ProtectSiteExisting> = {}): ProtectSiteExisting => ({
  listeners: [{ id: 3, name: 'https-443' }],
  crsInstalled: false,
  wafRules: [],
  rateLimits: [],
  security: { rules: [], lists: {}, catalog: [{ id: 'feodo_c2', subscription: null }, { id: 'spamhaus_drop', subscription: { id: 1 } }] },
  bots: [{ id: 1, slug: 'googlebot', name: 'Googlebot', category: 'search', enabled: false }],
  ...over,
})

const input = (over: Partial<ProtectSiteInput> = {}): ProtectSiteInput => ({
  siteType: 'wordpress', strictness: 'balanced', listenerId: 3, enforce: false, ...over,
})

describe('protect this site builder', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.securityRules.validate.mockResolvedValue({ data: { ok: true } })
    api.securityRules.create.mockResolvedValue({ data: { id: 70 } })
    api.wafRules.create.mockResolvedValue({ data: { id: 80 } })
    api.rateLimits.create.mockResolvedValue({ data: { id: 90 } })
  })

  it('maps strictness to paranoia and keeps the WAF in detection mode by default', () => {
    expect(wafPayload(input(), 'https-443')).toMatchObject({ engine: 'DetectionOnly', paranoia_level: 1, listener_id: 3 })
    expect(wafPayload(input({ strictness: 'strict', enforce: true }), 'https-443')).toMatchObject({ engine: 'On', paranoia_level: 2 })
  })

  it('builds the full monitor-mode baseline for WordPress', async () => {
    const steps = protectSiteSteps(input(), existing())
    expect(steps.map((s) => s.label)).toEqual([
      'crsDownload', 'wafCreate', 'vpatches', 'rateLimitCreate', 'rateLimitCreate',
      'feedSubscribe', 'ruleCreate', 'ruleCreate', 'botEnable', 'ruleCreate',
    ])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.waf.vpatches.bulk).toHaveBeenCalledWith({ severities: ['critical', 'high'], enabled: true, mode: 'detect' })
    expect(api.rateLimits.create).toHaveBeenCalledWith(expect.objectContaining({
      path_pattern: '/wp-login.php', listener_id: 3, action: 'log', name: 'Wizard: rate limit login /wp-login.php (balanced) on https-443',
    }))
    expect(api.securityRules.create).toHaveBeenCalledWith(expect.objectContaining({ name: SPOOFER_RULE, action: 'log', listener_ids: [3] }))
  })

  it('leaves a hand-made WAF rule alone and skips CRS when installed', () => {
    const steps = protectSiteSteps(input({ siteType: 'static' }), existing({
      crsInstalled: true,
      wafRules: [{ id: 1, name: 'my waf', listener_id: 3 }],
    }))
    expect(steps.map((s) => s.label).slice(0, 2)).toEqual(['vpatches', 'rateLimitCreate'])
  })

  it('updates its own WAF rule on re-run', () => {
    const steps = protectSiteSteps(input({ enforce: true }), existing({
      crsInstalled: true,
      wafRules: [{ id: 5, name: wafRuleName('https-443'), listener_id: 3 }],
    }))
    expect(steps[0].label).toBe('wafUpdate')
  })

  it('adds the listener to shared rules instead of replacing their scope', () => {
    expect(mergedListenerIds([], SPOOFER_RULE, 3)).toEqual([3])
    expect(mergedListenerIds([{ name: SPOOFER_RULE, listener_ids: [1] }], SPOOFER_RULE, 3)).toEqual([1, 3])
    expect(mergedListenerIds([{ name: SPOOFER_RULE, listener_ids: [] }], SPOOFER_RULE, 3)).toEqual([])
  })

  it('adds API Armor for API sites', () => {
    const steps = protectSiteSteps(input({ siteType: 'api' }), existing({
      crsInstalled: true,
      apiArmor: {
        settings: { api_armor_enabled: true, api_armor_schema_learning_enabled: true },
        reqFpEnabled: true,
        listeners: [{ id: 3, name: 'https-443', options: {} }],
        discovery: { enabled: true, scope: 'armor' },
        rules: [],
        presetRules: [{ name: 'API Armor: Block invalid auth tokens', action: 'block' }],
      },
    }))
    expect(steps.map((s) => s.label)).toEqual(expect.arrayContaining(['apiArmorListener', 'apiArmorPresets', 'apiArmorReportOnly']))
  })
})
