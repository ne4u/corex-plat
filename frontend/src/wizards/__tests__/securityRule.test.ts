/// <reference types="vitest/globals" />
import { vi } from 'vitest'
import * as api from '../../services/api'
import { newWizardContext } from '../common'
import { runSteps } from '../../lib/stepRunner'
import {
  isMissingListError, presetAction, ruleExpression, ruleListName, rulePayload, securityRuleSteps,
  validateSecurityRuleInput,
} from '../securityRule'
import type { SecurityRuleExisting, SecurityRuleInput } from '../securityRule'

const { listApi } = vi.hoisted(() => ({
  listApi: () => ({
    create: vi.fn(() => Promise.resolve({ data: { id: 11 } })),
    entries: {
      list: vi.fn(() => Promise.resolve({ data: [{ id: 1, value: 'RU' }] })),
      create: vi.fn(() => Promise.resolve({ data: {} })),
    },
  }),
}))

vi.mock('../../services/api', () => ({
  securityLists: {
    network: listApi(),
    asn: listApi(),
    geo: listApi(),
    ja4: listApi(),
    catalog: { subscribe: vi.fn(() => Promise.resolve({ data: {} })) },
  },
  securityRules: {
    validate: vi.fn(() => Promise.resolve({ data: { ok: true } })),
    create: vi.fn(() => Promise.resolve({ data: { id: 21 } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
  },
}))

const empty: SecurityRuleExisting = { rules: [], lists: {}, catalog: [] }
const countries: SecurityRuleInput = {
  template: 'blockCountries', label: 'High risk', values: ['ru', 'kp'], listenerIds: [2], enforce: false,
}

beforeEach(() => {
  vi.clearAllMocks()
})

describe('security rule wizard', () => {
  test('preset action follows the selected threat feed', () => {
    expect(presetAction('blockCountries')).toBe('block')
    expect(presetAction('threatFeed', 'feodo_c2')).toBe('block')
    expect(presetAction('threatFeed', 'tor_exits')).toBe('challenge')
  })

  test('country template creates a geo list and a log-only rule on it', async () => {
    expect(ruleListName(countries)).toBe('wizard_blockcountries_high_risk')
    expect(ruleExpression(countries)).toBe('ip.geoip.country in $geo:wizard_blockcountries_high_risk')
    const steps = securityRuleSteps(countries, empty)
    expect(steps.map((s) => s.label)).toEqual(['listCreate', 'ruleCreate'])
    expect(await runSteps(steps, newWizardContext())).toEqual({ ok: true })
    expect(api.securityLists.geo.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'wizard_blockcountries_high_risk',
      entries: [{ value: 'RU' }, { value: 'KP' }],
    }))
    expect(api.securityRules.create).toHaveBeenCalledWith(expect.objectContaining({
      name: 'Wizard: block countries High risk',
      listener_ids: [2],
      action: 'log',
      expression: 'ip.geoip.country in $geo:wizard_blockcountries_high_risk',
    }))
  })

  test('allow-only template negates the list on the chosen path and enforces with block', () => {
    const input: SecurityRuleInput = {
      template: 'allowOnlyIps', label: 'office', values: ['203.0.113.10'], path: '/wp-admin', listenerIds: [], enforce: true,
    }
    expect(rulePayload(input)).toMatchObject({
      action: 'block',
      expression: 'http.request.uri.path starts_with "/wp-admin" and ip.src not in $network:wizard_allowonlyips_office',
    })
  })

  test('challenge uses invisible proof-of-work', () => {
    expect(rulePayload({ ...countries, enforce: true, action: 'challenge' })).toMatchObject({
      action: 'challenge', challenge_mode: 'pow',
    })
  })

  test('threat feed subscribes once and rules reference the corex_ list', async () => {
    const input: SecurityRuleInput = {
      template: 'threatFeed', label: '', values: [], feed: 'tor_exits', listenerIds: [], enforce: true,
    }
    expect(rulePayload(input)).toMatchObject({
      name: 'Wizard: threat feed tor_exits',
      expression: 'ip.src in $network:corex_tor_exits',
      action: 'challenge',
    })
    const fresh = securityRuleSteps(input, empty)
    expect(fresh.map((s) => s.label)).toEqual(['feedSubscribe', 'ruleCreate'])
    await runSteps(fresh, newWizardContext())
    expect(api.securityLists.catalog.subscribe).toHaveBeenCalledWith('tor_exits', { auto_apply: true, starter_rule: 'none' })

    const subscribed = securityRuleSteps(input, { ...empty, catalog: [{ id: 'tor_exits', subscription: { feed_id: 1 } }] })
    expect(subscribed.map((s) => s.label)).toEqual(['ruleCreate'])
  })

  test('re-running adds only missing entries and updates the rule', async () => {
    const existing: SecurityRuleExisting = {
      rules: [{ id: 5, name: 'Wizard: block countries High risk' }],
      lists: { geo: [{ id: 9, name: 'wizard_blockcountries_high_risk' }] },
      catalog: [],
    }
    const steps = securityRuleSteps(countries, existing)
    expect(steps.map((s) => s.label)).toEqual(['listUpdate', 'ruleUpdate'])
    await runSteps(steps, newWizardContext())
    expect(api.securityLists.geo.create).not.toHaveBeenCalled()
    expect(api.securityLists.geo.entries.create).toHaveBeenCalledTimes(1)
    expect(api.securityLists.geo.entries.create).toHaveBeenCalledWith(9, { value: 'KP' })
    expect(api.securityRules.update).toHaveBeenCalledWith(5, expect.any(Object))
  })

  test('an invalid expression fails the rule step', async () => {
    vi.mocked(api.securityRules.validate).mockResolvedValueOnce({ data: { ok: false, error: 'GeoIP database not found' } } as any)
    const result = await runSteps(securityRuleSteps(countries, empty), newWizardContext())
    expect(result.ok).toBe(false)
    expect(api.securityRules.create).not.toHaveBeenCalled()
  })

  test('validation', () => {
    expect(validateSecurityRuleInput({ ...countries, label: '  ' })).toEqual({ label: 'labelRequired' })
    expect(validateSecurityRuleInput({ ...countries, values: [] })).toEqual({ values: 'valuesRequired' })
    expect(validateSecurityRuleInput({ ...countries, values: ['USA'] })).toEqual({ values: 'countryInvalid' })
    expect(validateSecurityRuleInput({ ...countries, template: 'blockAsns', values: ['AS14061', '16509'] })).toEqual({})
    expect(validateSecurityRuleInput({ ...countries, template: 'blockAsns', values: ['ASX'] })).toEqual({ values: 'asnInvalid' })
    expect(validateSecurityRuleInput({ ...countries, template: 'allowOnlyIps', values: ['10.0.0.1'], path: 'admin' })).toEqual({ path: 'pathInvalid' })
    expect(isMissingListError('Security list not found: $geo:x')).toBe(true)
    expect(isMissingListError('GeoIP database not found')).toBe(false)
  })
})
