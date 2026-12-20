/**
 * Quick site setup: turns a handful of inputs into the full chain of objects
 * (pool, origin, listeners, certificate) and applies them. The step runner is
 * resumable: a shared context records what was created, so Retry continues from
 * the failed step instead of creating duplicates.
 */
import {
  applyConfig, backendRules, backends, certificates, listeners,
} from '../services/api'
import { parseAsUtcDate } from '../lib/dateTime'
import {
  APPLY_TIMEOUT_MS, ISSUE_TIMEOUT_MS, runSteps as runGenericSteps, waitForTask,
} from '../lib/stepRunner'
import type { RunHooks as GenericRunHooks, RunResult, WaitOptions } from '../lib/stepRunner'
import { certificateIds, hasHttpChallengeListener } from './firstSite'

export { waitForTask }
export type { WaitOptions }

export interface QuickSiteInput {
  name: string
  domain: string
  originAddress: string
  originPort: number
  https: boolean
  email: string
  /** When true (default), also serve the www/apex counterpart of `domain`. */
  pairWwwApex?: boolean
  /** When true (default) and HTTPS is on, redirect HTTP to HTTPS. */
  forceHttpsRedirect?: boolean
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
  | 'forceHttps'
  | 'applyFinal'

export interface QuickSiteContext {
  done: Set<StepKey>
  backendId?: number
  httpListenerId?: number
  httpsListenerId?: number
  certId?: number
  ruleIds?: Partial<Record<'http' | 'https', number[]>>
  /** True while this run has saved proxy objects not yet published by apply. */
  dirtyConfig?: boolean
}

export interface QuickSiteStep {
  key: StepKey
  run: (ctx: QuickSiteContext) => Promise<void>
}

const DOMAIN_RE = /^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$/
const ORIGIN_RE = /^[A-Za-z0-9._:-]+$/

/** Hostnames this site should answer for: the entered name, plus www/apex when paired. */
export function siteHostnames(domain: string, pairWwwApex = true): string[] {
  const host = domain.trim().toLowerCase().replace(/\.$/, '')
  if (!host) return []
  if (!pairWwwApex || !DOMAIN_RE.test(host)) return [host]
  const apex = host.startsWith('www.') ? host.slice(4) : host
  if (!DOMAIN_RE.test(apex)) return [host]
  const www = `www.${apex}`
  if (www.length > 253 || !DOMAIN_RE.test(www)) return [host]
  return host === www ? [www, apex] : [host, www]
}

function pairEnabled(input: QuickSiteInput): boolean {
  return input.pairWwwApex !== false
}

function forceRedirectEnabled(input: QuickSiteInput): boolean {
  return Boolean(input.https) && input.forceHttpsRedirect !== false
}

function ownedHttpListener(plain: any, resumeCtx?: QuickSiteContext): boolean {
  if (!plain || !resumeCtx) return false
  return resumeCtx.httpListenerId === plain.id || resumeCtx.done.has('httpListener')
}

export type QuickSitePhase = 'idle' | 'running' | 'failed'
export type StepStatus = 'pending' | 'running' | 'done' | 'failed'

export interface PartialQuickSiteRun {
  slug: string
  domain: string
  pairWwwApex: boolean
  https: boolean
  forceHttpsRedirect: boolean
  ctx: QuickSiteContext
}

export interface QuickSiteSession {
  name: string
  domain: string
  originAddress: string
  originPort: string
  https: boolean
  pairWwwApex: boolean
  forceHttpsRedirect: boolean
  email: string
  phase: QuickSitePhase
  surface: 'inline' | 'modal'
  stepList: StepKey[]
  statuses: Partial<Record<StepKey, StepStatus>>
  failure: string
  steps: QuickSiteStep[]
  ctx: QuickSiteContext
  partial: PartialQuickSiteRun | null
}

export function newContext(): QuickSiteContext {
  return { done: new Set() }
}

export function initialQuickSiteSession(): QuickSiteSession {
  return {
    name: '',
    domain: '',
    originAddress: '',
    originPort: '80',
    https: true,
    pairWwwApex: true,
    forceHttpsRedirect: true,
    email: '',
    phase: 'idle',
    surface: 'inline',
    stepList: [],
    statuses: {},
    failure: '',
    steps: [],
    ctx: newContext(),
    partial: null,
  }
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

function servedCertsCover(listener: any, certs: any[], hosts: string[]): boolean {
  const served = servedCerts(listener, certs)
  return hosts.every((host) => served.some((c) => certCoversDomain(c, host)))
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

function routesDomain(listener: any, rules: any[], hosts: string[], ignoreRuleIds?: Set<number>): boolean {
  return listenerRules(listener, rules).some(
    (r) => !ignoreRuleIds?.has(r.id) && ruleHostValues(r).some((value) => hosts.includes(value)),
  )
}

function resumeRuleIds(resumeCtx?: QuickSiteContext): number[] {
  return [...(resumeCtx?.ruleIds?.http ?? []), ...(resumeCtx?.ruleIds?.https ?? [])]
}

/** Returns an error key (under dashboard.quickSite.errors) per invalid field. */
export function validateInput(
  input: QuickSiteInput,
  existing: ExistingState,
  resumeCtx?: QuickSiteContext,
): Record<string, string> {
  const errors: Record<string, string> = {}
  const slug = slugify(input.name)
  if (!input.name.trim()) errors.name = 'nameRequired'
  else if (!slug) errors.name = 'nameInvalid'
  else if (existing.backends.some((b) => b.name === slug && b.id !== resumeCtx?.backendId)) errors.name = 'nameTaken'

  const domain = input.domain.trim().toLowerCase()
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
    const hosts = siteHostnames(domain, pairEnabled(input))
    const ownRules = new Set(resumeRuleIds(resumeCtx))
    const plain = findListener(existing.listeners, 80, false)
    const tls = input.https ? findListener(existing.listeners, 443, true) : undefined
    if (
      (plain && routesDomain(plain, existing.rules, hosts, ownRules))
      || (tls && routesDomain(tls, existing.rules, hosts, ownRules))
    ) {
      errors.domain = 'domainRouted'
    } else if (
      tls
      && !servedCertsCover(tls, existing.certs, hosts)
      && hosts.some((host) => hasStaleCoveringCert(tls, existing.certs, host))
    ) {
      errors.domain = 'certExpired'
    }
  }

  if (forceRedirectEnabled(input)) {
    const plain = findListener(existing.listeners, 80, false)
    if (plain && !ownedHttpListener(plain, resumeCtx)) errors.forceHttpsRedirect = 'forceHttpsConflict'
  }

  if (existing.unapplied && !resumeCtx?.dirtyConfig) errors.form = 'pendingChanges'
  return errors
}

export function buildSteps(
  input: QuickSiteInput,
  existing: ExistingState,
  wait: WaitOptions = {},
  resumeCtx?: QuickSiteContext,
): QuickSiteStep[] {
  const slug = slugify(input.name)
  const domain = input.domain.trim().toLowerCase()
  const hosts = siteHostnames(domain, pairEnabled(input))
  const extraDomains = hosts.filter((host) => host !== domain)
  const plain = findListener(existing.listeners, 80, false)
  const tls = findListener(existing.listeners, 443, true)
  const port80Covered = hasHttpChallengeListener(existing.listeners)
  const forceRedirect = forceRedirectEnabled(input)

  const hostRule = async (listener: any, ctx: QuickSiteContext, suffix: 'http' | 'https') => {
    ctx.ruleIds ??= {}
    const created = [...(ctx.ruleIds[suffix] ?? [])]
    const ordered = sortedAllListenerRules(listener, existing.rules)
      .filter((r) => !created.includes(r.id))
    const splitAt = ordered.findIndex((r) => r.enabled !== false && hosts.some((host) => mayMatchHost(r, host)))
    const needsReorder = splitAt >= 0 || !hasCleanPriorities(ordered)
    const initialPriority = !needsReorder && ordered.length > 0
      ? Number(ordered[ordered.length - 1].priority) + 1
      : (splitAt >= 0 ? splitAt + 1 : ordered.length + 1)

    for (let i = 0; i < hosts.length; i += 1) {
      if (created[i]) continue
      const res = await backendRules.create({
        listener_id: listener.id,
        backend_id: ctx.backendId,
        name: i === 0 ? `${slug}-${suffix}` : `${slug}-${suffix}-${i + 1}`,
        priority: initialPriority + i,
        condition_type: 'host',
        operator: 'eq',
        value: hosts[i],
        enabled: true,
      })
      created[i] = res.data?.id
      ctx.ruleIds[suffix] = created
      ctx.dirtyConfig = true
    }
    if (needsReorder && created.length > 0) {
      const ids = ordered.map((r) => r.id)
      const insertIdx = splitAt >= 0 ? splitAt : ids.length
      ids.splice(insertIdx, 0, ...created)
      await backendRules.reorder(ids)
      ctx.dirtyConfig = true
    }
  }

  const apply = async (ctx: QuickSiteContext) => {
    const res = await applyConfig('Quick site setup')
    const taskId = res.data?.task_id
    if (taskId) await waitForTask(taskId, { timeoutMs: APPLY_TIMEOUT_MS, ...wait })
    ctx.dirtyConfig = false
  }

  const steps: QuickSiteStep[] = [
    {
      key: 'pool',
      run: async (ctx) => {
        const res = await backends.create({
          name: slug,
          servers: [{ name: `${slug}-origin`, address: input.originAddress.trim(), port: Number(input.originPort) }],
        })
        ctx.backendId = res.data.id
        ctx.dirtyConfig = true
      },
    },
  ]

  const createdPlainInRun = Boolean(
    resumeCtx?.done.has('httpListener')
    || (plain && resumeCtx?.httpListenerId != null && plain.id === resumeCtx.httpListenerId),
  )
  if (plain && !createdPlainInRun && !forceRedirect) {
    steps.push({ key: 'httpRule', run: async (ctx) => { await hostRule(plain, ctx, 'http') } })
  } else if (
    (!port80Covered || createdPlainInRun)
    && (!forceRedirect || !resumeCtx?.done.has('forceHttps'))
  ) {
    // Force HTTPS still needs a temporary port-80 listener so HTTP-01 can run.
    steps.push({
      key: 'httpListener',
      run: async (ctx) => {
        const res = await listeners.create({
          name: 'http-80',
          bind_port: 80,
          mode: 'http',
          protocol: 'http',
          ssl_enabled: false,
          default_backend_id: ctx.backendId,
        })
        ctx.httpListenerId = res.data?.id
        ctx.dirtyConfig = true
      },
    })
  }

  if (!input.https) {
    steps.push({ key: 'applyFinal', run: apply })
    return steps
  }

  const createdTlsInRun = Boolean(
    resumeCtx?.done.has('httpsListener')
    || (tls && resumeCtx?.httpsListenerId != null && tls.id === resumeCtx.httpsListenerId),
  )
  const enableForceHttps = async (ctx: QuickSiteContext) => {
    const current = (await listeners.list()).data || []
    const http = current.find((listener: any) => listener.id === ctx.httpListenerId)
      || current.find((listener: any) => (
        listener.enabled !== false
        && !listener.ssl_enabled
        && Number(listener.bind_port) === 80
      ))
    if (http && !http.force_https) {
      await listeners.update(http.id, { force_https: true })
      ctx.dirtyConfig = true
      return
    }
    if (http?.force_https) return
    if (tls && !createdTlsInRun && !tls.force_https) {
      await listeners.update(tls.id, { force_https: true })
      ctx.dirtyConfig = true
    }
  }

  if (tls && !createdTlsInRun && servedCertsCover(tls, existing.certs, hosts)) {
    steps.push({ key: 'httpsRule', run: async (ctx) => { await hostRule(tls, ctx, 'https') } })
    if (forceRedirect && (createdPlainInRun || !tls.force_https)) {
      steps.push({ key: 'forceHttps', run: enableForceHttps })
    }
    steps.push({ key: 'applyFinal', run: apply })
    return steps
  }

  steps.push({ key: 'applyHttp', run: apply })
  steps.push({
    key: 'certificate',
    run: async (ctx) => {
      const taken = existing.certs.some((c) => c.name === domain)
      const email = input.email.trim()
      const res = await certificates.create({
        name: taken ? `${domain}-${Date.now()}` : domain,
        domain,
        kind: 'server',
        provider: 'letsencrypt',
        acme_challenge: 'http',
        auto_renew: true,
        ...(extraDomains.length ? { extra_domains: extraDomains.join(', ') } : {}),
        ...(email ? { email } : {}),
      })
      ctx.certId = res.data.id
    },
  })
  steps.push({
    key: 'issue',
    run: async (ctx) => {
      const res = await certificates.issue(ctx.certId as number)
      const taskId = res.data?.task_id
      if (taskId) await waitForTask(taskId, { timeoutMs: ISSUE_TIMEOUT_MS, ...wait })
      const list = (await certificates.list()).data || []
      const cert = list.find((c: any) => c.id === ctx.certId)
      if (!cert?.not_after) throw new Error('Certificate was not issued')
    },
  })

  if (tls && !createdTlsInRun) {
    steps.push({
      key: 'httpsAttach',
      run: async (ctx) => {
        const ids = Array.from(new Set([...certificateIds(tls), ctx.certId as number]))
        await listeners.update(tls.id, {
          certificate_ids: ids,
          ...(!tls.certificate_id ? { certificate_id: ids[0] } : {}),
        })
        ctx.dirtyConfig = true
      },
    })
    steps.push({ key: 'httpsRule', run: async (ctx) => { await hostRule(tls, ctx, 'https') } })
    if (forceRedirect && (createdPlainInRun || !tls.force_https)) {
      steps.push({ key: 'forceHttps', run: enableForceHttps })
    }
  } else {
    if (forceRedirect) {
      steps.push({ key: 'forceHttps', run: enableForceHttps })
    }
    steps.push({
      key: 'httpsListener',
      run: async (ctx) => {
        const res = await listeners.create({
          name: 'https-443',
          bind_port: 443,
          mode: 'http',
          protocol: 'http',
          ssl_enabled: true,
          certificate_id: ctx.certId,
          certificate_ids: [ctx.certId],
          http2: true,
          force_https: false,
          default_backend_id: ctx.backendId,
        })
        ctx.httpsListenerId = res.data?.id
        ctx.dirtyConfig = true
      },
    })
  }
  steps.push({ key: 'applyFinal', run: apply })
  return steps
}

export type RunHooks = GenericRunHooks<StepKey>

/** Runs the steps that are not yet done. Stops at the first failure. */
export function runSteps(
  steps: QuickSiteStep[],
  ctx: QuickSiteContext,
  hooks: RunHooks = {},
): Promise<RunResult<StepKey>> {
  return runGenericSteps(steps, ctx, hooks)
}
