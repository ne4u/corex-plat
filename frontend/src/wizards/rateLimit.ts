/** Rate limit wizard: a target and a strictness tier become one scoped rate limit. */
import { rateLimits } from '../services/api'
import { chooseAction, findByName, PATH_RE, presets, wizardName } from './common'
import type { Strictness, WizardStep } from './common'

export type RateTarget = keyof typeof presets.rateLimit.targets
export const RATE_TARGETS = Object.keys(presets.rateLimit.targets) as RateTarget[]
export type RateEnforceAction = 'challenge' | 'block'

export interface RateLimitInput {
  target: RateTarget
  strictness: Strictness
  listenerId: number | null
  enforce: boolean
  /** Used when enforcing; defaults to the target's preset action. */
  action?: RateEnforceAction
  /** Overrides the preset path. Empty string means the whole listener. */
  path?: string | null
  method?: string | null
  /** Part of the name, so the same target on two listeners stays two rate limits. */
  listenerName?: string | null
}

export interface RateLimitExisting {
  rateLimits: any[]
}

const METHOD_RE = /^[A-Z]+$/

function scope(input: RateLimitInput): { path: string | null; method: string | null } {
  const preset = presets.rateLimit.targets[input.target]
  const rawPath = input.path === undefined ? preset.path_pattern : input.path
  const rawMethod = input.method === undefined ? preset.method : input.method
  const path = rawPath ? rawPath.trim() : null
  const method = rawMethod ? rawMethod.trim().toUpperCase() : null
  return { path: path || null, method: method || null }
}

export function rateLimitName(input: RateLimitInput): string {
  const { path } = scope(input)
  const where = path ? ` ${path}` : ''
  const on = input.listenerName ? ` on ${input.listenerName}` : ''
  return wizardName(`rate limit ${input.target}${where} (${input.strictness})${on}`)
}

/** Returns an error key (under wizards.rateLimit.errors) per invalid field. */
export function validateRateLimitInput(input: RateLimitInput): Record<string, string> {
  const errors: Record<string, string> = {}
  const { path, method } = scope(input)
  if (input.target === 'custom' && !path) errors.path = 'pathRequired'
  if (path && !PATH_RE.test(path)) errors.path = 'pathInvalid'
  if (method && !METHOD_RE.test(method)) errors.method = 'methodInvalid'
  return errors
}

export function rateLimitPayload(input: RateLimitInput): Record<string, unknown> {
  const preset = presets.rateLimit.targets[input.target]
  const tier = preset.tiers[input.strictness]
  const { path, method } = scope(input)
  return {
    name: rateLimitName(input),
    enabled: true,
    listener_id: input.listenerId,
    limit_type: 'basic',
    events: tier.events,
    window_seconds: tier.window_seconds,
    burst: tier.burst,
    duration_seconds: tier.duration_seconds,
    action: chooseAction(input.enforce, input.action ?? preset.enforce_action),
    algorithm: presets.rateLimit.algorithm,
    rate_key: presets.rateLimit.rate_key,
    consistency: 'strict',
    path_pattern: path,
    method,
    log: true,
  }
}

export function buildRateLimitSteps(input: RateLimitInput, existing: RateLimitExisting): WizardStep[] {
  const payload = rateLimitPayload(input)
  const name = payload.name as string
  const current = findByName(existing.rateLimits, name)
  return [{
    key: `rateLimit:${name}`,
    label: current ? 'rateLimitUpdate' : 'rateLimitCreate',
    values: {
      name,
      events: payload.events as number,
      window: payload.window_seconds as number,
      action: payload.action as string,
    },
    run: async (ctx) => {
      const id = current?.id ?? ctx.ids[`rateLimit:${name}`]
      if (id) {
        await rateLimits.update(id, payload)
      } else {
        const res = await rateLimits.create(payload)
        ctx.ids[`rateLimit:${name}`] = res.data?.id
      }
      ctx.dirtyConfig = true
    },
  }]
}
