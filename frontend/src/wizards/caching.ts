/**
 * Caching wizard: turn a content profile into a backend cache config plus
 * ordered, first-match-wins rules. Bypass rules go first so writes and admin
 * pages are never served from cache.
 */
import { backends, cache } from '../services/api'
import { presets } from './common'
import type { WizardStep } from './common'

export type CacheProfile = keyof typeof presets.caching.profiles
export const CACHE_PROFILES = Object.keys(presets.caching.profiles) as CacheProfile[]

export interface CacheRuleSpec {
  match_type: string
  pattern: string
  action: string
  tier: string
}

export interface CachingInput {
  backendId: number
  profile: CacheProfile
  bypass: boolean
}

export interface CachingExisting {
  backends: any[]
  configs: any[]
  rules: any[]
  diskGloballyEnabled: boolean
}

export function profileAvailable(profile: CacheProfile, diskGloballyEnabled: boolean): boolean {
  const p: any = presets.caching.profiles[profile]
  return !p.requires_disk || diskGloballyEnabled
}

export function cacheableBackends(backends: any[]): any[] {
  return backends.filter((b) => b.protocol !== 'tcp')
}

export function cachingRules(input: Pick<CachingInput, 'profile' | 'bypass'>): CacheRuleSpec[] {
  const profile = presets.caching.profiles[input.profile]
  const base = input.bypass ? presets.caching.bypass_rules : []
  return [...base, ...profile.rules].map((r) => ({ ...r, tier: profile.tier }))
}

export function cachingConfig(input: Pick<CachingInput, 'profile'>): Record<string, unknown> {
  return { ...presets.caching.profiles[input.profile].config }
}

const ruleKey = (r: { match_type: string; pattern: string; action: string; tier: string }) =>
  `${r.match_type}|${r.pattern.toLowerCase()}|${r.action}|${r.tier}`

/** Rules already on the backend are kept; only missing ones are appended, in order. */
export function missingRules(wanted: CacheRuleSpec[], existing: any[]): CacheRuleSpec[] {
  const have = new Set(existing.map(ruleKey))
  return wanted.filter((r) => !have.has(ruleKey(r)))
}

/**
 * Rule order with the wizard's bypass rules first and everything else in its
 * current order, or null when that is already the order.
 */
export function bypassFirstOrder(rules: any[], bypass: CacheRuleSpec[]): number[] | null {
  const keys = new Set(bypass.map(ruleKey))
  const first = rules.filter((r) => keys.has(ruleKey(r)))
  const rest = rules.filter((r) => !keys.has(ruleKey(r)))
  const order = [...first, ...rest].map((r) => r.id as number)
  return order.every((id, i) => id === rules[i].id) ? null : order
}

export function validateCachingInput(input: CachingInput, existing: Pick<CachingExisting, 'backends' | 'diskGloballyEnabled'>): string | null {
  const backend = existing.backends.find((b) => b.id === input.backendId)
  if (!backend) return 'backendRequired'
  if (backend.protocol === 'tcp') return 'backendTcp'
  if (!profileAvailable(input.profile, existing.diskGloballyEnabled)) return 'diskDisabled'
  return null
}

export function cachingSteps(input: CachingInput, existing: CachingExisting): WizardStep[] {
  const backend = existing.backends.find((b) => b.id === input.backendId)
  const backendName = backend?.name ?? String(input.backendId)
  const profile = presets.caching.profiles[input.profile]
  const hasConfig = existing.configs.some((c) => c.backend_id === input.backendId)
  const config = cachingConfig(input)
  const wanted = cachingRules(input)
  const current = hasConfig ? existing.rules : []
  const rules = missingRules(wanted, current)
  const bypass = wanted.filter((r) => r.action === 'bypass')
  const reorder = bypass.length > 0 && current.length > 0 && (
    rules.some((r) => r.action === 'bypass') || bypassFirstOrder(current, bypass) !== null
  )

  const steps: WizardStep[] = [{
    key: `cacheConfig:${input.backendId}`,
    label: hasConfig ? 'cacheConfigUpdate' : 'cacheConfigCreate',
    values: { tier: profile.tier, backend: backendName },
    run: async (ctx) => {
      if (hasConfig || ctx.ids[`cacheConfig:${input.backendId}`]) {
        await cache.updateConfig(input.backendId, config)
      } else {
        await cache.createConfig({ backend_id: input.backendId, ...config })
        ctx.ids[`cacheConfig:${input.backendId}`] = input.backendId
      }
      ctx.dirtyConfig = true
    },
  }]
  if (rules.length || reorder) {
    steps.push({
      key: `cacheRules:${input.backendId}`,
      label: rules.length ? 'cacheRules' : 'cacheRulesReorder',
      values: { count: rules.length, backend: backendName },
      run: async (ctx) => {
        const before = (await cache.listRules(input.backendId)).data || []
        for (const rule of missingRules(rules, before)) {
          await cache.createRule(input.backendId, rule as unknown as Record<string, unknown>)
        }
        if (reorder) {
          const after = (await cache.listRules(input.backendId)).data || []
          const order = bypassFirstOrder(after, bypass)
          if (order) await cache.reorderRules(input.backendId, order)
        }
        ctx.dirtyConfig = true
      },
    })
  }
  return steps
}

export async function loadCachingExisting(backendId?: number): Promise<CachingExisting> {
  const [be, cfg, st] = await Promise.all([backends.list(), cache.listConfigs(), cache.status()])
  const configs = cfg.data || []
  const rules = backendId && configs.some((c: any) => c.backend_id === backendId)
    ? (await cache.listRules(backendId)).data || []
    : []
  return {
    backends: be.data || [],
    configs,
    rules,
    diskGloballyEnabled: !!st.data?.disk_cache_globally_enabled,
  }
}
