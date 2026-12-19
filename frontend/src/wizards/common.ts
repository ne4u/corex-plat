/**
 * Shared pieces for the setup wizards: the preset catalog, the run context,
 * step labels, and small helpers every builder uses. Builders stay pure: they
 * turn wizard input plus the current objects into ordered, resumable steps.
 */
import { applyConfig } from '../services/api'
import { APPLY_TIMEOUT_MS, waitForTask } from '../lib/stepRunner'
import type { RunnableStep, StepContextBase, WaitOptions } from '../lib/stepRunner'
import presetsJson from './presets.json'

export const presets = presetsJson

export type Strictness = 'relaxed' | 'balanced' | 'strict'
export const STRICTNESS: Strictness[] = ['relaxed', 'balanced', 'strict']

export interface WizardContext extends StepContextBase<string> {
  /** IDs of objects this run created or reused, keyed by step-defined names. */
  ids: Record<string, number>
  /** List names resolved by earlier steps (e.g. feed subscriptions). */
  names: Record<string, string>
  dirtyConfig?: boolean
}

export interface WizardStep extends RunnableStep<string, WizardContext> {
  /** Translation key under `pages:wizards.steps`. */
  label: string
  values?: Record<string, string | number>
}

export function newWizardContext(): WizardContext {
  return { done: new Set(), ids: {}, names: {} }
}

export function wizardName(name: string): string {
  return `${presets.namePrefix}${name}`
}

export function findByName<T extends { name?: string }>(list: T[] | undefined, name: string): T | undefined {
  return (list || []).find((item) => item?.name === name)
}

/** Monitor-first: wizards only enforce when the user opts in. */
export function chooseAction(enforce: boolean, enforceAction: string): string {
  return enforce ? enforceAction : 'log'
}

export function fillTemplate(template: string, values: Record<string, string>): string {
  return template.replace(/\{(\w+)\}/g, (_, key: string) => {
    if (!(key in values)) throw new Error(`Missing template value: ${key}`)
    return values[key]
  })
}

/** Security-list names are referenced as `$type:name`, so keep them to word characters. */
export function listSlug(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9_]+/g, '_').replace(/^_+|_+$/g, '')
}

export const PATH_RE = /^\/[A-Za-z0-9._~/-]*$/

export function applyStep(comment: string, wait: WaitOptions = {}): WizardStep {
  return {
    key: 'apply',
    label: 'apply',
    run: async (ctx) => {
      const res = await applyConfig(comment)
      const taskId = res.data?.task_id
      if (taskId) await waitForTask(taskId, { timeoutMs: APPLY_TIMEOUT_MS, ...wait })
      ctx.dirtyConfig = false
    },
  }
}

/** Splits free text (newlines, commas, spaces) into unique trimmed values. */
export function splitValues(text: string): string[] {
  return Array.from(new Set(text.split(/[\s,]+/).map((v) => v.trim()).filter(Boolean)))
}
