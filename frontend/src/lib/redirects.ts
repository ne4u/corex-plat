/** What redirects and rewrites do in the gateway (`_emit_redirects` and `_emit_rewrites` in angie.py). */

interface Rule {
  id: number
  name: string
  priority: number
  listener_id?: number | null
  listener_ids?: number[] | null
  target: string
  target_error?: string | null
}

export interface Redirect extends Rule {
  source: string
  /** Only "regex" matters to the gateway: it sends `code`, whatever the type says. */
  type: string
  code: number
  preserve_query: boolean
  error_page_id?: number | null
  error_page_query?: string | null
}

export interface Rewrite extends Rule {
  host_match?: string | null
  source_regex: string
  type: string
}

export interface ResponsePage {
  id: number
  code: number
  content_type: string
  content: string
}

/** "below" is a path and everything below it, and keeps the rest of the path. */
export type Match = 'prefix' | 'exact' | 'below' | 'regex'

export interface Described {
  match: Match
  /** The path, or the regular expression. */
  path: string
  target: string
}

export const listenerIds = (rule: Rule): number[] =>
  rule.listener_ids?.length ? rule.listener_ids : rule.listener_id ? [rule.listener_id] : []

// -- Simple rules, stored as a regular expression ----------------------------

const SPECIAL = /[\\^$.*+?()[\]{}|]/

const escapeText = (text: string) => text.replace(new RegExp(SPECIAL, 'g'), '\\$&')

/** The text that an expression stands for, or null if it is more than a text. */
function plainText(pattern: string): string | null {
  let text = ''
  for (let i = 0; i < pattern.length; i++) {
    if (pattern[i] === '\\') {
      i += 1
      if (i === pattern.length || /\w/.test(pattern[i])) return null
    } else if (SPECIAL.test(pattern[i])) {
      return null
    }
    text += pattern[i]
  }
  return text
}

/**
 * The expression for a path and everything below it, and the target with the rest of the path.
 * `^/old(.*)$` would also take /old.evil.com, and send it from https://shop.com$1 to shop.com.evil.com.
 */
export function belowRule(path: string, target: string): { pattern: string; target: string } {
  const folder = escapeText(path.replace(/\/+$/, ''))
  const [, address, rest] = /^([^?#]*)([^]*)$/.exec(target)!
  const base = address.replace(/\/+$/, '')
  return base
    ? { pattern: `^${folder}(/.*)?$`, target: `${base}$1${rest}` }
    : { pattern: `^${folder}(?:/+(.*))?$`, target: `/$1${rest}` }
}

function describePattern(pattern: string, target: string): Described {
  const below = /^\^(.*)(?:\(\/\.\*\)|\(\?:\/\+\(\.\*\)\))\?\$$/.exec(pattern)
  const folder = below && plainText(below[1])
  if (folder !== null) {
    const simple = { path: folder || '/', target: target.replace('$1', '') || '/' }
    const again = belowRule(simple.path, simple.target)
    if (again.pattern === pattern && again.target === target) return { match: 'below', ...simple }
  }
  const exact = /^\^(\/.*)\$$/.exec(pattern)
  const path = exact && plainText(exact[1])
  if (path !== null && !/\$\{?\d/.test(target)) return { match: 'exact', path, target }
  return { match: 'regex', path: pattern, target }
}

export function describeRedirect({ type, source, target }: Pick<Redirect, 'type' | 'source' | 'target'>): Described {
  return type === 'regex' ? describePattern(source, target) : { match: 'prefix', path: source, target }
}

export function describeRewrite({ type, source_regex, target }: Pick<Rewrite, 'type' | 'source_regex' | 'target'>): Described {
  return type === 'path' ? describePattern(source_regex, target) : { match: 'regex', path: source_regex, target }
}

/** The expression and target that are saved for a rule. */
export function toPattern({ match, path, target }: Described): { pattern: string; target: string } {
  if (match === 'below') return belowRule(path, target)
  return { pattern: match === 'exact' ? `^${escapeText(path)}$` : path, target }
}

/** The path that was meant, or the key of an error. The gateway compares it without %20 and query string. */
export function readPath(text: string): { path: string } | { error: string } {
  const path = text.trim()
  if (!path) return { error: 'pathMissing' }
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(path)) return { error: 'pathOnly' }
  if (/[?#]/.test(path)) return { error: 'pathNoQuery' }
  return { path: decode(path.startsWith('/') ? path : `/${path}`) }
}

function decode(text: string): string {
  try {
    return decodeURIComponent(text)
  } catch {
    return text
  }
}

// -- Status ------------------------------------------------------------------

export const CODES = [301, 302, 307, 308]

/** The gateway sends a 302 for what is no redirect. */
export const sentCode = (code: number) => ([...CODES, 303].includes(code) ? code : 302)

export const isPermanent = (code: number) => code === 301 || code === 308

// -- Variables ---------------------------------------------------------------

const VARIABLES = new Set([
  'args', 'document_uri', 'host', 'hostname', 'is_args', 'is_request_port', 'msec', 'query_string', 'remote_addr',
  'remote_port', 'remote_user', 'request_id', 'request_method', 'request_port', 'request_uri', 'scheme', 'server_addr',
  'server_name', 'server_port', 'server_protocol', 'time_iso8601', 'time_local', 'uri',
])
const VARIABLE_FAMILY = /^(arg|cookie|cx|geoip2?|http|ssl|xngin)_/

/** `(?<name>...)` in an expression. */
const groupNames = (pattern: string) => [...pattern.matchAll(/\(\?P?[<'](\w+)[>']/g)].map((m) => m[1])

/** Variables that Angie may not know. With one of those it takes no configuration at all. */
export function unknownVariables(target: string, pattern: string): string[] {
  const names = [...target.matchAll(/\$\{?([A-Za-z_]\w*)/g)].map((m) => m[1])
  const known = groupNames(pattern)
  return [...new Set(names)].filter((name) => !VARIABLES.has(name) && !VARIABLE_FAMILY.test(name) && !known.includes(name))
}

/** The inside of the nth group of an expression. */
function groupText(pattern: string, wanted: number): string | null {
  const open: { start: number; group: number }[] = []
  let count = 0
  let inClass = false
  for (let i = 0; i < pattern.length; i++) {
    const c = pattern[i]
    if (c === '\\') i += 1
    else if (inClass) inClass = c !== ']'
    else if (c === '[') inClass = true
    else if (c === '(') {
      const name = /^\?(?:P?<(?![=!])[^>]*>|'[^']*')/.exec(pattern.slice(i + 1))
      const captures = pattern[i + 1] !== '?' || name !== null
      if (captures) count += 1
      open.push({ start: i + 1 + (name?.[0].length ?? 0), group: captures ? count : 0 })
    } else if (c === ')') {
      const last = open.pop()
      if (last?.group === wanted) return pattern.slice(last.start, i)
    }
  }
  return null
}

/**
 * Whether visitors can choose the host they are sent to: with `^/old(.*)$` and https://shop.com$1, a link to
 * /old.evil.com leads to https://shop.com.evil.com.
 */
export function opensToAnyHost(pattern: string, target: string): boolean {
  const found = /^(?:[a-z][a-z0-9+.-]*:)?\/\/([^/?#$]*(?:\$\{?host\}?)?)\$\{?([1-9])\}?(.?)/i.exec(target)
  const text = found && groupText(pattern, Number(found[2]))
  if (!text) return false
  const endsHost = !found[3] || '/?#$'.includes(found[3])
  const probes = endsHost ? ['.evil.com', '@evil.com', ...(found[1] ? [] : ['evil.com'])] : ['evil.com/']
  const expression = toRegExp(`^(?:${text})$`)
  return expression !== null && probes.some((probe) => expression.test(probe))
}

// -- Trying a rule -----------------------------------------------------------

/** For JavaScript, or null for an expression that only Angie understands, or nobody. */
function toRegExp(pattern: string): RegExp | null {
  if (/\\[hHKQERXGNpP]|\[\[:|\(\?[>|#R&+\d]|[*+?}]\+/.test(pattern)) return null
  const insensitive = /^\(\?i\)/.test(pattern)
  try {
    return new RegExp(
      pattern.replace(/^\(\?i\)/, '').replace(/\(\?P</g, '(?<').replace(/\\A/g, '^').replace(/\\[zZ]/g, '$'),
      insensitive ? 'i' : '',
    )
  } catch {
    return null
  }
}

export interface Visit {
  /** Whether a whole address was entered, not only a path. */
  withHost: boolean
  url: URL
  path: string
  args: string
}

const HOST = 'www.your-site.example'

export function readVisit(text: string): Visit | null {
  const withHost = /^https?:\/\//i.test(text)
  try {
    const url = new URL(withHost ? text : `https://${HOST}/${text.replace(/^\/+/, '')}`)
    return { withHost, url, path: decode(url.pathname).replace(/\/{2,}/g, '/'), args: url.search.slice(1) }
  } catch {
    return null
  }
}

function fillIn(text: string, groups: RegExpExecArray | null, { url, path, args }: Visit): string {
  const values: Record<string, string> = {
    uri: path, document_uri: path, request_uri: url.pathname + url.search, args, query_string: args,
    is_args: args && '?', host: url.hostname, http_host: url.host, scheme: url.protocol.slice(0, -1), request_method: 'GET',
  }
  const expressions: Record<string, string> = {
    path: url.pathname, query: args, url: values.request_uri, pathq: values.request_uri, 'capture.req.uri': values.request_uri,
    'hdr(host)': url.host, 'req.hdr(host)': url.host, method: 'GET',
  }
  return text.replace(/%\[([^\]]*)\]|\$(?:\{(\w+)\}|(\d)|([A-Za-z_]\w*))/g, (whole, expression, inBraces, digit, plain) => {
    if (expression !== undefined) return expressions[expression.trim().toLowerCase()] ?? whole
    const name = inBraces ?? digit ?? plain
    if (/^\d$/.test(name)) return groups?.[Number(name)] ?? ''
    return groups?.groups?.[name] ?? values[name] ?? whole
  })
}

const encodePath = (path: string) => encodeURI(path).replace(/[?#]/g, encodeURIComponent)

/** For a redirect or a query string. Angie encodes `$1` there, if the address of the visitor needed that as well. */
const encodeGroups = (groups: RegExpExecArray, { url }: Visit) => {
  if (!/[%+]/.test(url.pathname)) return groups
  const encoded = groups.map((group) => group && encodePath(group).replace(/[&+;]/g, encodeURIComponent)) as unknown as RegExpExecArray
  encoded.groups = groups.groups
  return encoded
}

/** null: cannot be tried here. */
function matchRedirect(rule: Pick<Redirect, 'type' | 'source'>, path: string): RegExpExecArray | boolean | null {
  if (rule.type !== 'regex') return path.startsWith(rule.source)
  const pattern = toRegExp(rule.source)
  return pattern && (pattern.exec(path) ?? false)
}

export interface RedirectResult {
  /** Not set if the rule does not apply. */
  location?: string
  /** The new address is one for the same rule, again and again. */
  loops: boolean
}

export function tryRedirect(rule: Pick<Redirect, 'type' | 'source' | 'target' | 'preserve_query'>, visit: Visit): RedirectResult | null {
  const match = matchRedirect(rule, visit.path)
  if (match === null) return null
  if (!match) return { loops: false }
  const [address, part] = splitOnce(fillIn(rule.target, match === true ? null : encodeGroups(match, visit), visit), '#')
  const query = rule.preserve_query && visit.args ? (address.includes('?') ? '&' : '?') + visit.args : ''
  const location = address + query + part
  // Of a whole address nobody knows here whether it is the same site.
  const sameSite = /^\/(?!\/)/.test(location) || /^\$\{?scheme/.test(rule.target)
  const next = sameSite ? readVisit(new URL(location, visit.url).href) : null
  return { location, loops: next !== null && next.url.host === visit.url.host && !!matchRedirect(rule, next.path) }
}

/** With the part after it, which starts with the separator. */
function splitOnce(text: string, separator: string): [string, string] {
  const at = text.indexOf(separator)
  return at < 0 ? [text, ''] : [text.slice(0, at), text.slice(at)]
}

/** Whether a rule leads to itself, as far as that is certain without a path to try. */
export function redirectLoops(rule: Pick<Redirect, 'type' | 'source' | 'target' | 'preserve_query'>): boolean {
  const { match, path } = describeRedirect(rule)
  const visit = match === 'regex' ? null : readVisit(encodeURI(path))
  return visit !== null && (tryRedirect(rule, visit)?.loops ?? false)
}

/** What the backend gets: not set if the rule does not apply, null if it cannot be tried here. */
export function tryRewrite(rule: Pick<Rewrite, 'type' | 'source_regex' | 'target' | 'host_match'>, visit: Visit): { address?: string } | null {
  const pattern = toRegExp(rule.source_regex)
  if (!pattern) return null
  const inPath = pattern.exec(visit.path)
  const inArgs = pattern.exec(visit.args)
  const otherHost = visit.withHost && !!rule.host_match && rule.host_match.toLowerCase() !== visit.url.hostname
  if (!inPath || otherHost || (rule.type === 'query' && !inArgs)) return {}

  const target = rule.target.replace(/\\(\d)/g, '$$$1')
  let { path, args } = visit
  if (rule.type !== 'path' && inArgs) args = fillIn(target, inArgs, visit)
  if (rule.type !== 'query') {
    const [newPath, newQuery] = splitOnce(target, '?')
    path = fillIn(newPath, inPath, visit)
    const query = fillIn(newQuery, encodeGroups(inPath, visit), visit)
    // A `?` at the end leaves out the query string of the visitor.
    if (query.endsWith('?')) args = query.slice(1, -1)
    else if (query) args = [query.slice(1), args].filter(Boolean).join('&')
  }
  return { address: encodePath(path) + (args && `?${args}`) }
}

// -- Names and response pages ------------------------------------------------

/** A name for a rule without one, from the start of its path. */
export function nameFor(path: string, isRegex: boolean, taken: string[]): string {
  const start = isRegex ? path.replace(/^\^/, '').replace(/\\([^\w])|[\\^$.*+?()[\]{}|][^]*/g, '$1') : path
  const name = start.replace(/[^\p{L}\p{N}]+/gu, '-').replace(/^-|-$/g, '') || 'all-paths'
  let unique = name
  for (let i = 2; taken.includes(unique); i++) unique = `${name}-${i}`
  return unique
}

/** Placeholders that the gateway fills in itself. */
const FILLED_IN = new Set([
  'backend_name', 'client_ip', 'client_port', 'frontend_ip', 'frontend_name', 'frontend_port', 'haproxy_server', 'host', 'method', 'path',
  'query', 'rate_limit_block_duration', 'rate_limit_duration', 'rate_limit_window', 'referer', 'request_id', 'timeout', 'timestamp',
  'unique_id', 'uri', 'user_agent', 'waf_unique_id',
])

/** The placeholders of a response page that a rule can fill in. */
export const pageParameters = (page?: ResponsePage) =>
  [...new Set([...(page?.content ?? '').matchAll(/\{\{\s*(\w+)\s*\}\}/g)].map((m) => m[1]))].filter((name) => !FILLED_IN.has(name))
