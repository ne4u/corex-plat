/**
 * API Armor onboarding: turn API Armor on, opt listeners in, start endpoint
 * discovery, and add the preset rules. Report-only keeps every preset rule on
 * "log" until the operator re-runs in enforce mode.
 */
import { apiArmor, listeners, securityRules, settings } from '../services/api'
import { chooseAction, presets } from './common'
import type { WizardStep } from './common'

export interface ApiArmorInput {
  listenerIds: number[]
  learnSchemas: boolean
  enforce: boolean
  enableReqFp: boolean
}

export interface ApiArmorExisting {
  settings: Record<string, any>
  reqFpEnabled: boolean
  listeners: any[]
  discovery: Record<string, any>
  rules: any[]
  presetRules: { name: string; action: string }[]
}

export function isPresetRule(name: string): boolean {
  return name.startsWith(presets.apiArmor.preset_prefix)
}

export function optedIn(listener: any): boolean {
  return Boolean((listener?.options || {}).api_armor)
}

/** The settings PUT replaces every field, so start from the current values. */
export function apiArmorSettingsPayload(current: Record<string, any>, input: Pick<ApiArmorInput, 'learnSchemas'>) {
  const rest = { ...current }
  delete rest.warnings
  return {
    ...rest,
    api_armor_enabled: true,
    ...(input.learnSchemas ? { api_armor_schema_learning_enabled: true } : {}),
  }
}

export function validateApiArmorInput(input: ApiArmorInput, existing: Pick<ApiArmorExisting, 'reqFpEnabled'>): string | null {
  if (input.listenerIds.length === 0) return 'listenerRequired'
  if (!existing.reqFpEnabled && !input.enableReqFp) return 'reqFpRequired'
  return null
}

export function presetAction(preset: { action: string }, enforce: boolean): string {
  return chooseAction(enforce, preset.action)
}

export function apiArmorSteps(input: ApiArmorInput, existing: ApiArmorExisting): WizardStep[] {
  const steps: WizardStep[] = []
  if (!existing.reqFpEnabled) {
    steps.push({
      key: 'reqFp',
      label: 'reqFpEnable',
      run: async (ctx) => {
        await settings.update('req_fp_enabled', { value: 'true' })
        ctx.dirtyConfig = true
      },
    })
  }

  const wantSchemas = input.learnSchemas && !existing.settings.api_armor_schema_learning_enabled
  if (!existing.settings.api_armor_enabled || wantSchemas) {
    steps.push({
      key: 'apiArmorSettings',
      label: 'apiArmorEnable',
      run: async (ctx) => {
        const current = (await apiArmor.settings.get()).data || existing.settings
        await apiArmor.settings.update(apiArmorSettingsPayload(current, input))
        ctx.dirtyConfig = true
      },
    })
  }

  for (const id of input.listenerIds) {
    const listener = existing.listeners.find((l) => l.id === id)
    if (!listener || optedIn(listener)) continue
    steps.push({
      key: `apiArmorListener:${id}`,
      label: 'apiArmorListener',
      values: { listener: listener.name },
      run: async (ctx) => {
        const fresh = (await listeners.get(id)).data || listener
        await listeners.update(id, { options: { ...(fresh.options || {}), api_armor: true } })
        ctx.dirtyConfig = true
      },
    })
  }

  const disc = presets.apiArmor.discovery
  if (!existing.discovery.enabled || existing.discovery.scope !== disc.scope) {
    steps.push({
      key: 'discovery',
      label: 'discoveryEnable',
      run: async (ctx) => {
        await apiArmor.discovery.updateSettings({ enabled: disc.enabled, scope: disc.scope })
        ctx.dirtyConfig = true
      },
    })
  }
  steps.push({
    key: 'discoveryAnalyze',
    label: 'discoveryAnalyze',
    run: async () => {
      await apiArmor.discovery.analyze()
    },
  })

  const missing = existing.presetRules.filter((p) => !existing.rules.some((r) => r.name === p.name))
  if (missing.length) {
    steps.push({
      key: 'apiArmorPresets',
      label: 'apiArmorPresets',
      values: { count: missing.length },
      run: async (ctx) => {
        await apiArmor.presets.apply({ listener_ids: input.listenerIds })
        ctx.dirtyConfig = true
      },
    })
  }

  const needsAction = existing.presetRules.some((p) => {
    const rule = existing.rules.find((r) => r.name === p.name)
    return !rule || rule.action !== presetAction(p, input.enforce)
  })
  if (needsAction) {
    steps.push({
      key: 'apiArmorActions',
      label: input.enforce ? 'apiArmorEnforce' : 'apiArmorReportOnly',
      run: async (ctx) => {
        const rules = (await securityRules.list()).data || []
        for (const preset of existing.presetRules) {
          const rule = rules.find((r: any) => r.name === preset.name)
          const action = presetAction(preset, input.enforce)
          if (rule && rule.action !== action) await securityRules.update(rule.id, { action })
        }
        ctx.dirtyConfig = true
      },
    })
  }
  return steps
}

export async function loadApiArmorExisting(): Promise<ApiArmorExisting> {
  const [s, fp, list, disc, rules, presetList] = await Promise.all([
    apiArmor.settings.get(),
    settings.get('req_fp_enabled').catch(() => ({ data: { value: 'false' } })),
    listeners.list(),
    apiArmor.discovery.settings(),
    securityRules.list(),
    apiArmor.presets.list(),
  ])
  return {
    settings: s.data || {},
    reqFpEnabled: String(fp.data?.value || 'false').toLowerCase() === 'true',
    listeners: list.data || [],
    discovery: disc.data || {},
    rules: rules.data || [],
    presetRules: (presetList.data || []).filter((p: any) => isPresetRule(p.name)),
  }
}
