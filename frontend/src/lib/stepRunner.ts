/**
 * Resumable step runner shared by the setup wizards. A context records which
 * steps finished (and whatever IDs they created), so Retry continues from the
 * failed step instead of creating duplicates.
 */
import { getTask } from '../services/api'

export interface StepContextBase<K extends string = string> {
  done: Set<K>
}

export interface RunnableStep<K extends string, C extends StepContextBase<K>> {
  key: K
  run: (ctx: C) => Promise<void>
}

export interface RunHooks<K extends string = string> {
  onStart?: (key: K) => void
  onDone?: (key: K) => void
  onError?: (key: K, error: unknown) => void
}

export type RunResult<K extends string = string> =
  | { ok: true }
  | { ok: false; failedKey: K; error: unknown }

export interface WaitOptions {
  timeoutMs?: number
  intervalMs?: number
}

export const APPLY_TIMEOUT_MS = 2 * 60 * 1000
export const ISSUE_TIMEOUT_MS = 5 * 60 * 1000

/** Runs the steps that are not yet done. Stops at the first failure. */
export async function runSteps<K extends string, C extends StepContextBase<K>>(
  steps: RunnableStep<K, C>[],
  ctx: C,
  hooks: RunHooks<K> = {},
): Promise<RunResult<K>> {
  for (const step of steps) {
    if (ctx.done.has(step.key)) continue
    hooks.onStart?.(step.key)
    try {
      await step.run(ctx)
    } catch (error) {
      hooks.onError?.(step.key, error)
      return { ok: false, failedKey: step.key, error }
    }
    ctx.done.add(step.key)
    hooks.onDone?.(step.key)
  }
  return { ok: true }
}

export async function waitForTask(taskId: number, opts: WaitOptions = {}): Promise<any> {
  const { timeoutMs = APPLY_TIMEOUT_MS, intervalMs = 1500 } = opts
  const started = Date.now()
  for (;;) {
    const task = (await getTask(taskId)).data
    if (task?.status === 'success') return task
    if (task && task.status !== 'pending' && task.status !== 'running') {
      const detail = task.error || task.result?.message || task.result
      throw new Error(typeof detail === 'string' ? detail : JSON.stringify(detail ?? task.status))
    }
    if (Date.now() - started > timeoutMs) throw new Error('Timed out waiting for the task to finish')
    await new Promise((resolve) => setTimeout(resolve, intervalMs))
  }
}
