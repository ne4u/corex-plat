import { beforeEach, describe, expect, it, vi } from 'vitest'

const api = vi.hoisted(() => ({
  apiArmor: {
    settings: { get: vi.fn(), update: vi.fn() },
    discovery: { updateSettings: vi.fn(), analyze: vi.fn() },
    presets: { apply: vi.fn() },
  },
  listeners: { get: vi.fn(), update: vi.fn() },
  securityRules: { list: vi.fn(), update: vi.fn() },
  settings: { update: vi.fn() },
}))
vi.mock('../../services/api', () => api)

import { apiArmorSettingsPayload, apiArmorSteps, validateApiArmorInput } from '../apiArmor'
import type { ApiArmorExisting, ApiArmorInput } from '../apiArmor'
import { newWizardContext } from '../common'

const presetRules = [
  { name: 'API Armor: Block GraphQL query depth > 10', action: 'block' },
  { name: 'API Armor: Flag profile anomalies', action: 'log' },
]

const existing = (over: Partial<ApiArmorExisting> = {}): ApiArmorExisting => ({
  settings: { api_armor_enabled: false, api_armor_scope: 'listener', api_armor_max_body_bytes: 1048576, warnings: ['x'] },
  reqFpEnabled: false,
  listeners: [{ id: 1, name: 'api', options: { http2: true } }, { id: 2, name: 'web', options: { api_armor: true } }],
  discovery: { enabled: false, scope: 'armor' },
  rules: [],
  presetRules,
  ...over,
})

const input = (over: Partial<ApiArmorInput> = {}): ApiArmorInput => ({
  listenerIds: [1, 2], learnSchemas: true, enforce: false, enableReqFp: true, ...over,
})

describe('API Armor onboarding builder', () => {
  beforeEach(() => {
    vi.clearAllMocks()
    api.apiArmor.settings.get.mockResolvedValue({ data: existing().settings })
    api.listeners.get.mockResolvedValue({ data: { id: 1, options: { http2: true } } })
  })

  it('requires a listener and request fingerprinting', () => {
    expect(validateApiArmorInput(input({ listenerIds: [] }), existing())).toBe('listenerRequired')
    expect(validateApiArmorInput(input({ enableReqFp: false }), existing())).toBe('reqFpRequired')
    expect(validateApiArmorInput(input(), existing())).toBeNull()
  })

  it('merges settings and drops warnings for the full PUT', () => {
    expect(apiArmorSettingsPayload(existing().settings, { learnSchemas: true })).toEqual({
      api_armor_enabled: true,
      api_armor_scope: 'listener',
      api_armor_max_body_bytes: 1048576,
      api_armor_schema_learning_enabled: true,
    })
  })

  it('runs the full onboarding in report-only mode', async () => {
    api.securityRules.list.mockResolvedValue({
      data: [{ id: 5, name: presetRules[0].name, action: 'block' }, { id: 6, name: presetRules[1].name, action: 'log' }],
    })
    const steps = apiArmorSteps(input(), existing())
    expect(steps.map((s) => s.label)).toEqual([
      'reqFpEnable', 'apiArmorEnable', 'apiArmorListener', 'discoveryEnable', 'discoveryAnalyze',
      'apiArmorPresets', 'apiArmorReportOnly',
    ])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.settings.update).toHaveBeenCalledWith('req_fp_enabled', { value: 'true' })
    expect(api.listeners.update).toHaveBeenCalledWith(1, { options: { http2: true, api_armor: true } })
    expect(api.apiArmor.discovery.updateSettings).toHaveBeenCalledWith({ enabled: true, scope: 'armor' })
    expect(api.apiArmor.presets.apply).toHaveBeenCalledWith({ listener_ids: [1, 2] })
    expect(api.securityRules.update).toHaveBeenCalledTimes(1)
    expect(api.securityRules.update).toHaveBeenCalledWith(5, { action: 'log' })
  })

  it('restores preset actions when re-run in enforce mode', async () => {
    const rules = [{ id: 5, name: presetRules[0].name, action: 'log' }, { id: 6, name: presetRules[1].name, action: 'log' }]
    api.securityRules.list.mockResolvedValue({ data: rules })
    const steps = apiArmorSteps(input({ enforce: true }), existing({
      reqFpEnabled: true,
      settings: { api_armor_enabled: true, api_armor_schema_learning_enabled: true },
      listeners: [{ id: 1, name: 'api', options: { api_armor: true } }, { id: 2, name: 'web', options: { api_armor: true } }],
      discovery: { enabled: true, scope: 'armor' },
      rules,
    }))
    expect(steps.map((s) => s.label)).toEqual(['discoveryAnalyze', 'apiArmorEnforce'])
    const ctx = newWizardContext()
    for (const s of steps) await s.run(ctx)
    expect(api.securityRules.update).toHaveBeenCalledWith(5, { action: 'block' })
    expect(api.securityRules.update).toHaveBeenCalledTimes(1)
  })
})
