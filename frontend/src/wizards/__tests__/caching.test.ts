import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  backends: { list: vi.fn() },
  cache: {
    listConfigs: vi.fn(),
    status: vi.fn(),
    createConfig: vi.fn(),
    updateConfig: vi.fn(),
    listRules: vi.fn(),
    createRule: vi.fn(),
  },
}))
vi.mock('../../services/api', () => api)

import { cachingRules, cachingSteps, missingRules, validateCachingInput } from '../caching'
import { newWizardContext } from '../common'

const backends = [{ id: 1, name: 'web', protocol: 'http' }, { id: 2, name: 'db', protocol: 'tcp' }]

describe('caching wizard builder', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.cache.listRules.mockResolvedValue({ data: [] })
  })

  it('puts bypass rules before the profile rules, all on the profile tier', () => {
    const rules = cachingRules({ profile: 'static', bypass: true })
    expect(rules.slice(0, 3).map((r) => r.action)).toEqual(['bypass', 'bypass', 'bypass'])
    expect(rules.every((r) => r.tier === 'memory')).toBe(true)
    expect(cachingRules({ profile: 'downloads', bypass: false })[0]).toEqual({
      match_type: 'path', pattern: '/downloads/', action: 'cache', tier: 'disk',
    })
  })

  it('rejects TCP backends and disk profiles when disk caching is off', () => {
    expect(validateCachingInput({ backendId: 2, profile: 'static', bypass: true }, { backends, diskGloballyEnabled: true })).toBe('backendTcp')
    expect(validateCachingInput({ backendId: 1, profile: 'downloads', bypass: true }, { backends, diskGloballyEnabled: false })).toBe('diskDisabled')
    expect(validateCachingInput({ backendId: 1, profile: 'downloads', bypass: true }, { backends, diskGloballyEnabled: true })).toBeNull()
  })

  it('creates the config and every rule for a new backend', async () => {
    const steps = cachingSteps({ backendId: 1, profile: 'api', bypass: true }, { backends, configs: [], rules: [], diskGloballyEnabled: false })
    expect(steps.map((s) => s.label)).toEqual(['cacheConfigCreate', 'cacheRules'])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.cache.createConfig).toHaveBeenCalledWith(expect.objectContaining({ backend_id: 1, haproxy_enabled: true, haproxy_max_age: 30 }))
    expect(api.cache.createRule).toHaveBeenCalledTimes(4)
    expect(api.cache.createRule).toHaveBeenLastCalledWith(1, expect.objectContaining({ match_type: 'content_type', pattern: 'application/json' }))
  })

  it('updates an existing config and skips rules already present', async () => {
    const existingRules = [{ match_type: 'method', pattern: 'POST', action: 'bypass', tier: 'memory' }]
    expect(missingRules(cachingRules({ profile: 'api', bypass: true }), existingRules)).toHaveLength(3)
    const steps = cachingSteps(
      { backendId: 1, profile: 'api', bypass: true },
      { backends, configs: [{ backend_id: 1 }], rules: existingRules, diskGloballyEnabled: false },
    )
    api.cache.listRules.mockResolvedValue({ data: existingRules })
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.cache.updateConfig).toHaveBeenCalledWith(1, expect.objectContaining({ haproxy_max_age: 30 }))
    expect(api.cache.createConfig).not.toHaveBeenCalled()
    expect(api.cache.createRule).toHaveBeenCalledTimes(3)
  })
})
