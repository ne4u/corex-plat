/// <reference types="vitest/globals" />
import { vi } from 'vitest'
import * as api from '../../services/api'
import { newWizardContext, presets } from '../common'
import { runSteps } from '../../lib/stepRunner'
import {
  buildRateLimitSteps, rateLimitName, rateLimitPayload, validateRateLimitInput,
} from '../rateLimit'
import type { RateLimitInput } from '../rateLimit'

vi.mock('../../services/api', () => ({
  rateLimits: {
    create: vi.fn(() => Promise.resolve({ data: { id: 7 } })),
    update: vi.fn(() => Promise.resolve({ data: {} })),
  },
}))

const base: RateLimitInput = { target: 'login', strictness: 'balanced', listenerId: 3, enforce: false }

beforeEach(() => {
  vi.clearAllMocks()
})

describe('rate limit wizard', () => {
  test('login preset scopes to POST /login and only logs until enforced', () => {
    const payload = rateLimitPayload(base)
    const tier = presets.rateLimit.targets.login.tiers.balanced
    expect(payload).toMatchObject({
      name: 'Wizard: rate limit login /login',
      listener_id: 3,
      limit_type: 'basic',
      path_pattern: '/login',
      method: 'POST',
      events: tier.events,
      window_seconds: tier.window_seconds,
      burst: tier.burst,
      duration_seconds: tier.duration_seconds,
      action: 'log',
      rate_key: 'src',
      algorithm: 'sliding',
    })
    expect(rateLimitPayload({ ...base, enforce: true }).action).toBe('challenge')
    expect(rateLimitPayload({ ...base, enforce: true, action: 'block' }).action).toBe('block')
  })

  test('strictness tiers tighten the limit', () => {
    const events = (['relaxed', 'balanced', 'strict'] as const).map(
      (strictness) => rateLimitPayload({ ...base, target: 'api', strictness }).events as number,
    )
    expect(events[0]).toBeGreaterThan(events[1])
    expect(events[1]).toBeGreaterThan(events[2])
  })

  test('site target covers every path; path overrides are trimmed and blank means all', () => {
    expect(rateLimitPayload({ ...base, target: 'site' })).toMatchObject({ path_pattern: null, method: null })
    expect(rateLimitPayload({ ...base, path: ' /wp-login.php ', method: 'post' })).toMatchObject({
      path_pattern: '/wp-login.php', method: 'POST',
    })
    expect(rateLimitPayload({ ...base, target: 'api', path: '' }).path_pattern).toBeNull()
  })

  test('validation requires a clean path for custom targets', () => {
    expect(validateRateLimitInput({ ...base, target: 'custom' })).toEqual({ path: 'pathRequired' })
    expect(validateRateLimitInput({ ...base, path: 'login' })).toEqual({ path: 'pathInvalid' })
    expect(validateRateLimitInput({ ...base, path: '/a"b' })).toEqual({ path: 'pathInvalid' })
    expect(validateRateLimitInput({ ...base, method: 'GE T' })).toEqual({ method: 'methodInvalid' })
    expect(validateRateLimitInput({ ...base, target: 'custom', path: '/checkout' })).toEqual({})
  })

  test('creates once, and a retry does not create a duplicate', async () => {
    const steps = buildRateLimitSteps(base, { rateLimits: [] })
    expect(steps.map((s) => s.label)).toEqual(['rateLimitCreate'])
    const ctx = newWizardContext()
    expect(await runSteps(steps, ctx)).toEqual({ ok: true })
    expect(await runSteps(steps, ctx)).toEqual({ ok: true })
    expect(api.rateLimits.create).toHaveBeenCalledTimes(1)
    expect(ctx.dirtyConfig).toBe(true)
  })

  test('re-running the wizard updates the existing rate limit with the same name', async () => {
    const existing = [{ id: 42, name: rateLimitName(base) }]
    const steps = buildRateLimitSteps({ ...base, strictness: 'balanced' }, { rateLimits: existing })
    expect(steps[0].label).toBe('rateLimitUpdate')
    await runSteps(steps, newWizardContext())
    expect(api.rateLimits.update).toHaveBeenCalledWith(42, expect.objectContaining({ action: 'log' }))
    expect(api.rateLimits.create).not.toHaveBeenCalled()
  })

  test('changing strictness updates the same rate limit instead of adding another', async () => {
    const existing = [{ id: 42, name: rateLimitName(base) }]
    const steps = buildRateLimitSteps({ ...base, strictness: 'strict' }, { rateLimits: existing })
    expect(steps[0].label).toBe('rateLimitUpdate')
    await runSteps(steps, newWizardContext())
    expect(api.rateLimits.update).toHaveBeenCalledWith(42, expect.objectContaining({
      events: rateLimitPayload({ ...base, strictness: 'strict' }).events,
    }))
    expect(api.rateLimits.create).not.toHaveBeenCalled()
  })
})
