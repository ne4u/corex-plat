/** Routing rules as the API has them, and as hostnames where that is all they are about. */

export interface RuleCondition {
  condition_type: string
  condition_name?: string | null
  operator: string
  value?: string | null
  /** Joins this condition to the one before it. "and" binds tighter than "or". */
  join?: string
}

export interface RoutingRule extends RuleCondition {
  id: number
  listener_id: number
  backend_id: number
  name?: string | null
  priority?: number
  enabled: boolean
  conditions?: RuleCondition[] | null
}

/** One hostname of a rule. `www` stands for the same name with www. in front, too. */
export interface HostEntry {
  host: string
  www: boolean
}

/** The API takes one condition and four more. */
export const MAX_CONDITIONS = 5

export const NAMED_TYPES = ['hdr', 'cookie', 'url_param']
export const CONDITION_TYPES = ['host', 'path', 'hdr', 'cookie', 'url_param', 'src']
export const OPERATORS = ['eq', 'beg', 'end', 'sub', 'dir', 'reg', 'found', 'len']

const HOST_RE = /^(?=.{1,253}$)(\*\.)?([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/

/** A hostname from what was typed or pasted (also a URL, or with a port), null if it is none. */
export function normalizeHost(text: string): string | null {
  const wildcard = /^([a-z][a-z0-9+.-]*:\/\/)?\*\./i.test(text)
  const rest = text.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/^\*\./, '')
  // The URL parser would turn a number into an IPv4 address: 10.1 into 10.0.0.1.
  if (!rest || /[@\s[\]*%\\]/.test(rest)) return null
  let host: string
  try {
    host = new URL(`http://${rest}`).hostname.replace(/\.$/, '')
  } catch {
    return null
  }
  if (/^[\d.]+$/.test(host) && host !== rest.replace(/[:/?#].*$/, '')) return null
  const name = (wildcard ? '*.' : '') + host
  return HOST_RE.test(name) ? name : null
}

/** Hostnames from a pasted list, and the parts that are none. */
export function parseHosts(text: string): { hosts: string[]; invalid: string[] } {
  const hosts: string[] = []
  const invalid: string[] = []
  for (const part of text.split(/[\s,;]+/).filter(Boolean)) {
    const host = normalizeHost(part)
    if (host) hosts.push(host)
    else invalid.push(part)
  }
  return { hosts: [...new Set(hosts)], invalid }
}

export function canHaveWww(host: string): boolean {
  return !host.startsWith('www.') && !host.startsWith('*.') && host.includes('.') && !/^[\d.]+$/.test(host)
}

/**
 * Adds hostnames. A new one like example.com gets its www. name as well, one like git.example.com does
 * not. Without `autoWww` none does.
 */
export function addHosts(entries: HostEntry[], hosts: string[], autoWww = true): HostEntry[] {
  const next = [...entries]
  for (const host of hosts) {
    if (expandHosts(next).includes(host)) continue
    const apex = host.startsWith('www.') ? next.find((e) => `www.${e.host}` === host) : undefined
    if (apex) next.splice(next.indexOf(apex), 1, { ...apex, www: true })
    else next.push({ host, www: autoWww && canHaveWww(host) && host.split('.').length === 2 })
  }
  // "www.example.com example.com" is one entry, whatever the order.
  return next.filter((e) => !next.some((other) => other !== e && other.www && `www.${other.host}` === e.host))
}

export function expandHosts(entries: HostEntry[]): string[] {
  return [...new Set(entries.flatMap((e) => (e.www ? [e.host, `www.${e.host}`] : [e.host])))]
}

/** The other way round: www.example.com next to example.com becomes a mark on that. */
export function collapseHosts(hosts: string[]): HostEntry[] {
  return hosts
    .filter((h) => !(h.startsWith('www.') && hosts.includes(h.slice(4)) && canHaveWww(h.slice(4))))
    .map((host) => ({ host, www: canHaveWww(host) && hosts.includes(`www.${host}`) }))
}

/** Splits entries so that each part fits in one rule. */
export function chunkHosts(entries: HostEntry[]): HostEntry[][] {
  const chunks: HostEntry[][] = []
  for (const entry of entries) {
    const last = chunks[chunks.length - 1]
    if (last && expandHosts([...last, entry]).length <= MAX_CONDITIONS) last.push(entry)
    else chunks.push([entry])
  }
  return chunks
}

export function conditionsOf(rule: RuleCondition & { conditions?: RuleCondition[] | null }): RuleCondition[] {
  const { condition_type, condition_name, operator, value } = rule
  return [{ condition_type, condition_name, operator, value }, ...(rule.conditions || [])]
}

/** The rule fields for a list of conditions. */
export function toRuleFields(conditions: RuleCondition[]) {
  const [first, ...rest] = conditions.map((c) => ({
    condition_type: c.condition_type,
    condition_name: NAMED_TYPES.includes(c.condition_type) ? (c.condition_name || '').trim() : '',
    operator: c.operator,
    value: c.operator === 'found' ? '' : (c.value ?? ''),
    join: c.join || 'and',
  }))
  return {
    condition_type: first.condition_type,
    condition_name: first.condition_name,
    operator: first.operator,
    value: first.value,
    conditions: rest,
  }
}

export function hostConditions(hosts: string[]): RuleCondition[] {
  return hosts.map((host) => ({
    condition_type: 'host',
    condition_name: '',
    join: 'or',
    ...(host.startsWith('*.') ? { operator: 'end', value: host.slice(1) } : { operator: 'eq', value: host }),
  }))
}

/** The hostname that a condition stands for, null if it is about anything else. */
function conditionHost(condition: RuleCondition): string | null {
  const value = (condition.value || '').toLowerCase()
  if (condition.condition_type !== 'host') return null
  // A value with a port only matches requests to that port, so it is not just a hostname.
  if (condition.operator === 'eq') return HOST_RE.test(value) && !value.startsWith('*') ? value : null
  if (condition.operator === 'end') return value.startsWith('.') && HOST_RE.test(`*${value}`) ? `*${value}` : null
  return null
}

function hostsOf(conditions: RuleCondition[], one: (c: RuleCondition) => string[] | null): string[] | null {
  const hosts: string[] = []
  for (const [i, condition] of conditions.entries()) {
    const found = i > 0 && condition.join !== 'or' ? null : one(condition)
    if (!found) return null
    hosts.push(...found)
  }
  return [...new Set(hosts)]
}

/** The hostnames of a rule that is about nothing else, otherwise null. */
export function ruleHosts(conditions: RuleCondition[]): string[] | null {
  return hostsOf(conditions, (c) => {
    const host = conditionHost(c)
    return host ? [host] : null
  })
}

// ^(www\.)?example\.com(:\d+)?$ in the ways people write it. Nothing looser: an unescaped dot or a
// missing anchor also matches other hosts, and then an exact name would not be the same rule.
const REGEX_HOST = /^\^(\((?:\?:)?www\\\.\)\?)?((?:[a-z0-9_-]+(?:\\\.|\[\.\]))*[a-z0-9_-]+)(\((?:\?:)?:(?:\\d|\[0-9\])\+\)\?)?\$$/i

/** The hostnames that a regular expression stands for, null if it can match any others. */
export function regexHosts(pattern: string): string[] | null {
  const match = REGEX_HOST.exec(pattern)
  if (!match) return null
  const host = match[2].replace(/\\\.|\[\.\]/g, '.').toLowerCase()
  if (!HOST_RE.test(host)) return null
  return match[1] ? [host, `www.${host}`] : [host]
}

function exactHosts(rule: RoutingRule): string[] | null {
  return hostsOf(conditionsOf(rule), (c) => {
    if (c.condition_type === 'host' && c.operator === 'reg') return regexHosts(c.value || '')
    const host = conditionHost(c)
    return host ? [host] : null
  })
}

function covers(name: string, other: string): boolean {
  return name === other || (name.startsWith('*.') && other.endsWith(name.slice(1)))
}

function overlap(a: string[], b: string[]): boolean {
  return a.some((x) => b.some((y) => covers(x, y) || covers(y, x)))
}

export interface HostConversion {
  /** Keeps its place and gets all the hostnames. */
  rule: RoutingRule
  hosts: string[]
  /** Rules whose hostnames went into this one; no longer needed. */
  merged: RoutingRule[]
}

/**
 * How the rules of one listener can use exact hostnames instead of regular expressions, without
 * sending any request elsewhere. A rule joins an earlier one for the same backend if no rule in
 * between could take its hosts.
 */
export function planHostConversion(rules: RoutingRule[]): HostConversion[] {
  const ordered = [...rules].sort((a, b) => ((a.priority ?? 0) - (b.priority ?? 0)) || (a.id - b.id))
  const steps: { rule: RoutingRule; hosts: string[] | null; wasRegex: boolean; merged: RoutingRule[] }[] = []
  for (const rule of ordered) {
    const hosts = exactHosts(rule)
    const wasRegex = hosts !== null && conditionsOf(rule).some((c) => c.operator === 'reg')
    if (hosts && wasRegex && rule.enabled) {
      let target = -1
      for (let i = steps.length - 1; i >= 0; i -= 1) {
        const step = steps[i]
        if (!step.rule.enabled) continue
        const same = step.rule.backend_id === rule.backend_id
        if (same && step.hosts && new Set([...step.hosts, ...hosts]).size <= MAX_CONDITIONS) {
          target = i
          break
        }
        if (!same && (!step.hosts || overlap(step.hosts, hosts))) break
      }
      if (target >= 0) {
        const step = steps[target]
        step.hosts = [...new Set([...step.hosts!, ...hosts])]
        step.merged.push(rule)
        continue
      }
    }
    steps.push({ rule, hosts, wasRegex, merged: [] })
  }
  return steps
    .filter((s) => s.hosts && s.hosts.length <= MAX_CONDITIONS && (s.wasRegex || s.merged.length > 0))
    .map((s) => ({ rule: s.rule, hosts: s.hosts!, merged: s.merged }))
}

/** The name that the API gives a rule without one. */
export function defaultRuleName(rule: RuleCondition): string {
  return `${rule.condition_type}_${rule.condition_name || rule.value || 'rule'}`.trim().slice(0, 80)
}

/** The name to save: null, for a new default one, unless somebody chose a name. */
export function keptRuleName(rule: RoutingRule): string | null {
  return rule.name && rule.name !== defaultRuleName(rule) ? rule.name : null
}

const LAST_KEY = 'corex_last_routing_rule'

export interface LastRuleSettings {
  listenerId: string
  backendId: string
  byHost: boolean
  conditionType: string
  operator: string
}

export function loadLastSettings(): Partial<LastRuleSettings> {
  try {
    const saved = JSON.parse(localStorage.getItem(LAST_KEY) || '{}')
    return saved && typeof saved === 'object' ? saved : {}
  } catch {
    return {}
  }
}

export function saveLastSettings(settings: LastRuleSettings): void {
  try {
    localStorage.setItem(LAST_KEY, JSON.stringify(settings))
  } catch {
    // Private windows can refuse storage; then the dialog just starts empty.
  }
}
