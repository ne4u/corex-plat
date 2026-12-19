/**
 * Quick site setup: turns a handful of inputs into the full chain of objects
 * (pool, origin, listeners, certificate) and applies them. The step runner is
 * resumable: a shared context records what was created, so Retry continues from
 * the failed step instead of creating duplicates.
 */
import {
  applyConfig, backendRules, backends, certificates, getTask, listeners,
} from '../services/api'
import { parseAsUtcDate } from '../lib/dateTime'
import { certificateIds, hasHttpChallengeListener } from './firstSite'

export interface QuickSiteInput {
  name: string
  domain: string
  originAddress: string
  originPort: number
  https: boolean
  email: string
}

export interface ExistingState {
  backends: any[]
  listeners: any[]
  certs: any[]
  rules: any[]
  /** Configuration changes saved but not yet applied. */
  unapplied?: boolean
}

export type StepKey =
  | 'pool'
  | 'httpListener'
  | 'httpRule'
  | 'applyHttp'
  | 'certificate'
  | 'issue'
  | 'httpsListener'
  | 'httpsAttach'
  | 'httpsRule'
  | 'applyFinal'

export interface QuickSiteContext {
  done: Set<StepKey>
  backendId?: number
  certId?: number
  ruleIds?: Partial<Record<'http' | 'https', number>>
}

export interface QuickSiteStep {
  key: StepKey
  run: (ctx: QuickSiteContext) => Promise<void>
}

export interface WaitOptions {
  timeoutMs?: number
  intervalMs?: number
}

const ISSUE_TIMEOUT_MS = 5 * 60 * 1000
const APPLY_TIMEOUT_MS = 2 * 60 * 1000
const DOMAIN_RE = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/
const ORIGIN_RE = /^[A-Za-z0-9._:-]+$/

export function newContext(): QuickSiteContext {
  return { done: new Set() }
}

export function slugify(value: string): string {
  return value.trim().toLowerCase().replace(/[^a-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '')
}

function enabled(listener: any): boolean {
  return listener?.enabled !== false
}

function isHttpMode(listener: any): boolean {
  return (listener?.mode ?? 'http') === 'http'
}

/** Plaintext Force HTTPS rows only redirect; they never evaluate routing rules. */
function isRedirectOnly(listener: any): boolean {
  return Boolean(listener?.force_https) && !listener?.ssl_enabled
}

export function findListener(list: any[], port: number, tls: boolean): any | undefined {
  return list.find((l) => (
    enabled(l) && isHttpMode(l) && !isRedirectOnly(l)
    && Number(l.bind_port) === port && Boolean(l.ssl_enabled) === tls
  ))
}

/** Clients validate hostnames against the signed DNS SANs only. */
function certNames(cert: any): string[] {
  return String(cert?.sans || '').split(',')
    .map((n) => n.trim().toLowerCase().replace(/\.$/, ''))
    .filter(Boolean)
}

export function certCoversDomain(cert: any, domain: string): boolean {
  return certNames(cert).some((name) => (
    name === domain
    || (name.startsWith('*.') && domain.endsWith(name.slice(1)) && !domain.slice(0, -(name.length - 1)).includes('.'))
  ))
}

function certTimestamp(value: unknown): number {
  if (value == null || value === '') return NaN
  return parseAsUtcDate(value as string | number | Date).getTime()
}

function isCurrentlyValid(cert: any, now = Date.now()): boolean {
  const notAfter = certTimestamp(cert?.not_after)
  const notBefore = certTimestamp(cert?.not_before)
  return Number.isFinite(notAfter) && notAfter > now && (!Number.isFinite(notBefore) || notBefore <= now)
}

function attachedCerts(listener: any, certs: any[]): any[] {
  const ids = new Set(certificateIds(listener))
  return certs.filter((c) => ids.has(c.id))
}

/** Attached certificates browsers accept today. */
function servedCerts(listener: any, certs: any[]): any[] {
  return attachedCerts(listener, certs).filter((c) => isCurrentlyValid(c))
}

/** An attached certificate covers the domain but has expired (or is not yet valid). */
function hasStaleCoveringCert(listener: any, certs: any[], domain: string): boolean {
  const covering = attachedCerts(listener, certs).filter((c) => c.not_after && certCoversDomain(c, domain))
  return covering.length > 0 && !covering.some((c) => isCurrentlyValid(c))
}

function ruleHostValues(rule: any): string[] {
  const conds = [rule, ...(Array.isArray(rule.conditions) ? rule.conditions : [])]
  return conds
    .filter((c) => c?.condition_type === 'host' && c?.operator === 'eq' && c?.value)
    .map((c) => String(c.value).trim().toLowerCase())
}

function listenerRules(listener: any, rules: any[]): any[] {
  return rules.filter((r) => r.listener_id === listener.id && r.enabled !== false)
}

function sortedAllListenerRules(listener: any, rules: any[]): any[] {
  return rules
    .filter((r) => r.listener_id === listener.id)
    .slice()
    .sort((a, b) => ((a.priority ?? 0) - (b.priority ?? 0)) || ((a.id ?? 0) - (b.id ?? 0)))
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
}

/** Mirrors the generator's host comparison (case-insensitive, on $http_host). */
function hostConditionMatches(cond: any, host: string): boolean {
  const raw = String(cond?.value ?? '')
  const value = raw.toLowerCase()
  switch (cond?.operator || 'beg') {
    case 'eq': return host === value
    case 'beg': return host.startsWith(value)
    case 'end': return host.endsWith(value)
    case 'sub': return host.includes(value)
    case 'found': return true
    case 'len': return host.length === Number(raw)
    case 'dir': {
      const component = raw.replace(/^\/+|\/+$/g, '')
      return Boolean(component) && new RegExp(`(^|/)${escapeRegex(component)}(/|$)`, 'i').test(host)
    }
    case 'reg':
      // Angie evaluates host regexes with PCRE. JavaScript accepts some PCRE
      // constructs with a different meaning (\\A is start-of-subject in PCRE,
      // literal A in JS), so a failed JS match is not a safe negative.
      return true
    default: return true
  }
}

/**
 * Whether the rule could route a request for *host*. Conditions combine with
 * AND binding tighter than OR; non-host conditions are assumed to match.
 */
function mayMatchHost(rule: any, host: string): boolean {
  const extra = Array.isArray(rule.conditions) ? rule.conditions : []
  const conds = [rule, ...extra]
  let term = true
  for (let i = 0; i < conds.length; i += 1) {
    if (i > 0 && conds[i]?.join === 'or') {
      if (term) return true
      term = true
    }
    if (conds[i]?.condition_type === 'host' && !hostConditionMatches(conds[i], host)) term = false
  }
  return term
}

function hasCleanPriorities(ordered: any[]): boolean {
  return ordered.every((r, idx) => {
    const p = Number(r.priority)
    return Number.isInteger(p) && p >= 1 && (idx === 0 || p > Number(ordered[idx - 1].priority))
  })
}

function routesDomain(listener: any, rules: any[], domain: string): boolean {
  return listenerRules(listener, rules).some((r) => ruleHostValues(r).includes(domain))
}

function routesDomainToBackend(listener: any, rules: any[], domain: string, backendId: number): boolean {
  return listenerRules(listener, rules).some((r) => (
    Number(r.backend_id) === Number(backendId) && ruleHostValues(r).includes(domain)
  ))
}

/** Resume a half-finished wizard run that already created this pool. */
export function resumePool(existing: ExistingState, slug: string, domain: string): any | undefined {
  const pool = existing.backends.find((b) => b.name === slug)
  if (!pool || !domain) return undefined
  const routedHere = existing.listeners.some((listener) => (
    routesDomainToBackend(listener, existing.rules, domain, pool.id)
  ))
  const certHere = existing.certs.some((c) => (
    (c.domain === domain || c.name === domain) && (!c.sans || certCoversDomain(c, domain))
  ))
  const poolUnused = !existing.rules.some((r) => Number(r.backend_id) === Number(pool.id))
  return (routedHere || certHere || poolUnused) ? pool : undefined
}

function reusableCertificate(existing: ExistingState, domain: string): any | undefined {
  return existing.certs.find((c) => (
    c.domain === domain && c.not_after && certCoversDomain(c, domain) && isCurrentlyValid(c)
  )) || existing.certs.find((c) => c.name === domain || c.domain === domain)
}

/** Returns an error key (under dashboard.quickSite.errors) per invalid field. */
export function validateInput(input: QuickSiteInput, existing: ExistingState): Record<string, string> {
  const errors: Record<string, string> = {}
  const slug = slugify(input.name)
  const domain = input.domain.trim().toLowerCase()
  const resumed = slug && domain ? resumePool(existing, slug, domain) : undefined
  if (!input.name.trim()) errors.name = 'nameRequired'
  else if (!slug) errors.name = 'nameInvalid'
  else if (existing.backends.some((b) => b.name === slug) && !resumed) errors.name = 'nameTaken'

  if (!domain) errors.domain = 'domainRequired'
  else if (!DOMAIN_RE.test(domain)) errors.domain = 'domainInvalid'

  const address = input.originAddress.trim()
  if (!address) errors.originAddress = 'originRequired'
  else if (!ORIGIN_RE.test(address)) errors.originAddress = 'originInvalid'

  const port = Number(input.originPort)
  if (!Number.isInteger(port) || port < 1 || port > 65535) errors.originPort = 'portInvalid'

  if (input.https && input.email.trim() && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(input.email.trim())) {
    errors.email = 'emailInvalid'
  }

  // Port 80 is only served by a TLS listener's Force HTTPS companion, so a
  // plain HTTP site cannot be added without clashing with it.
  if (
    !input.https
    && !findListener(existing.listeners, 80, false)
    && hasHttpChallengeListener(existing.listeners)
  ) {
    errors.https = 'httpsRequired'
  }

  if (!errors.domain && domain) {
    const plain = findListener(existing.listeners, 80, false)
    const tls = input.https ? findListener(existing.listeners, 443, true) : undefined
    const routed = (plain && routesDomain(plain, existing.rules, domain))
      || (tls && routesDomain(tls, existing.rules, domain))
    const routedHere = resumed && (
      (plain && routesDomainToBackend(plain, existing.rules, domain, resumed.id))
      || (tls && routesDomainToBackend(tls, existing.rules, domain, resumed.id))
    )
    if (routed && !routedHere) {
      errors.domain = 'domainRouted'
    } else if (
      tls
      && !servedCerts(tls, existing.certs).some((c) => certCoversDomain(c, domain))
      && hasStaleCoveringCert(tls, existing.certs, domain)
    ) {
      errors.domain = 'certExpired'
    }
  }

  if (existing.unapplied) errors.form = 'pendingChanges'
  return errors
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

export function buildSteps(
  input: QuickSiteInput,
  existing: ExistingState,
  wait: WaitOptions = {},
): QuickSiteStep[] {
  const slug = slugify(input.name)
  const domain = input.domain.trim().toLowerCase()
  const plain = findListener(existing.listeners, 80, false)
  const tls = findListener(existing.listeners, 443, true)
  const port80Covered = hasHttpChallengeListener(existing.listeners)
  const resumed = resumePool(existing, slug, domain)

  const hostRule = async (listener: any, ctx: QuickSiteContext, suffix: 'http' | 'https') => {
    if (ctx.backendId && routesDomainToBackend(listener, existing.rules, domain, ctx.backendId)) return
    const ordered = sortedAllListenerRules(listener, existing.rules)
    const splitAt = ordered.findIndex((r) => r.enabled !== false && mayMatchHost(r, domain))
    const needsReorder = splitAt >= 0 || !hasCleanPriorities(ordered)
    const initialPriority = !needsReorder && ordered.length > 0
      ? Number(ordered[ordered.length - 1].priority) + 1
      : (splitAt >= 0 ? splitAt + 1 : ordered.length + 1)

    ctx.ruleIds ??= {}
    if (!ctx.ruleIds[suffix]) {
      const res = await backendRules.create({
        listener_id: listener.id,
        backend_id: ctx.backendId,
        name: `${slug}-${suffix}`,
        priority: initialPriority,
        condition_type: 'host',
        operator: 'eq',
        value: domain,
        enabled: true,
      })
      ctx.ruleIds[suffix] = res.data?.id
    }
    if (needsReorder && ctx.ruleIds[suffix]) {
      const ids = ordered.map((r) => r.id)
      const insertIdx = splitAt >= 0 ? splitAt : ids.length
      ids.splice(insertIdx, 0, ctx.ruleIds[suffix] as number)
      await backendRules.reorder(ids)
    }
  }

  const apply = async () => {
    const res = await applyConfig('Quick site setup')
    const taskId = res.data?.task_id
    if (taskId) await waitForTask(taskId, { timeoutMs: APPLY_TIMEOUT_MS, ...wait })
  }

  const steps: QuickSiteStep[] = [
    {
      key: 'pool',
      run: async (ctx) => {
        if (resumed) {
          ctx.backendId = resumed.id
          return
        }
        const res = await backends.create({
          name: slug,
          servers: [{ name: `${slug}-origin`, address: input.originAddress.trim(), port: Number(input.originPort) }],
        })
        ctx.backendId = res.data.id
      },
    },
  ]

  if (plain) {
    steps.push({ key: 'httpRule', run: async (ctx) => { await hostRule(plain, ctx, 'http') } })
  } else if (!port80Covered) {
    steps.push({
      key: 'httpListener',
      run: async (ctx) => {
        await listeners.create({
          name: 'http-80',
          bind_port: 80,
          mode: 'http',
          protocol: 'http',
          ssl_enabled: false,
          default_backend_id: ctx.backendId,
        })
      },
    })
  }

  if (!input.https) {
    steps.push({ key: 'applyFinal', run: apply })
    return steps
  }

  const reusableCert = reusableCertificate(existing, domain)

  if (tls && servedCerts(tls, existing.certs).some((c) => certCoversDomain(c, domain))) {
    steps.push({ key: 'httpsRule', run: async (ctx) => { await hostRule(tls, ctx, 'https') } })
    steps.push({ key: 'applyFinal', run: apply })
    return steps
  }

  steps.push({ key: 'applyHttp', run: apply })
  steps.push({
    key: 'certificate',
    run: async (ctx) => {
      if (reusableCert) {
        ctx.certId = reusableCert.id
        return
      }
      const taken = existing.certs.some((c) => c.name === domain)
      const email = input.email.trim()
      const res = await certificates.create({
        name: taken ? `${domain}-${Date.now()}` : domain,
        domain,
        kind: 'server',
        provider: 'letsencrypt',
        acme_challenge: 'http',
        auto_renew: true,
        ...(email ? { email } : {}),
      })
      ctx.certId = res.data.id
    },
  })
  steps.push({
    key: 'issue',
    run: async (ctx) => {
      if (reusableCert?.not_after) return
      const res = await certificates.issue(ctx.certId as number)
      const taskId = res.data?.task_id
      if (taskId) await waitForTask(taskId, { timeoutMs: ISSUE_TIMEOUT_MS, ...wait })
      const list = (await certificates.list()).data || []
      const cert = list.find((c: any) => c.id === ctx.certId)
      if (!cert?.not_after) throw new Error('Certificate was not issued')
    },
  })

  if (tls) {
    steps.push({
      key: 'httpsAttach',
      run: async (ctx) => {
        const ids = Array.from(new Set([...certificateIds(tls), ctx.certId as number]))
        if (certificateIds(tls).includes(ctx.certId as number)) return
        await listeners.update(tls.id, {
          certificate_ids: ids,
          ...(!tls.certificate_id ? { certificate_id: ids[0] } : {}),
        })
      },
    })
    steps.push({ key: 'httpsRule', run: async (ctx) => { await hostRule(tls, ctx, 'https') } })
  } else {
    steps.push({
      key: 'httpsListener',
      run: async (ctx) => {
        await listeners.create({
          name: 'https-443',
          bind_port: 443,
          mode: 'http',
          protocol: 'http',
          ssl_enabled: true,
          certificate_id: ctx.certId,
          certificate_ids: [ctx.certId],
          http2: true,
          default_backend_id: ctx.backendId,
        })
      },
    })
  }
  steps.push({ key: 'applyFinal', run: apply })
  return steps
}

export interface RunHooks {
  onStart?: (key: StepKey) => void
  onDone?: (key: StepKey) => void
  onError?: (key: StepKey, error: unknown) => void
}

/** Runs the steps that are not yet done. Stops at the first failure. */
export async function runSteps(
  steps: QuickSiteStep[],
  ctx: QuickSiteContext,
  hooks: RunHooks = {},
): Promise<{ ok: true } | { ok: false; failedKey: StepKey; error: unknown }> {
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
