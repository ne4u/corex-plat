import { Directives, originOf } from './policyRecommend'

/** Schemes that can be allowed without opening a way to run foreign code. */
const SCHEME_DIRECTIVES: Record<string, string[]> = {
  data: ['img-src', 'media-src', 'font-src'],
  blob: ['img-src', 'media-src', 'worker-src', 'connect-src'],
}

/** Directives that apply when a more specific one is missing, most specific first. */
const FALLBACK: Record<string, string[]> = {
  'script-src-elem': ['script-src', 'default-src'],
  'script-src-attr': ['script-src', 'default-src'],
  'style-src-elem': ['style-src', 'default-src'],
  'style-src-attr': ['style-src', 'default-src'],
  'worker-src': ['child-src', 'script-src', 'default-src'],
  'frame-src': ['child-src', 'default-src'],
  'base-uri': [],
  'form-action': [],
}

/** What to add to a policy to allow the resource of a report, or null when a source cannot do that. */
export function sourceFor(directive: string, blocked: string): string | null {
  // The report names the page that was embedded, not the one that embeds it.
  if (directive === 'frame-ancestors') return null
  // The browser did not say what kind of resource it is. A source in default-src would be allowed for every kind.
  if (directive === 'default-src') return null
  if (blocked in SCHEME_DIRECTIVES) return SCHEME_DIRECTIVES[blocked].includes(directive) ? `${blocked}:` : null
  return originOf(blocked)
}

export type AllowResult =
  | { kind: 'change'; directives: Directives; directive: string; before: string[] | null; after: string[] }
  | { kind: 'already' | 'unrestricted' | 'strictDynamic' }

/** Does a source of a policy cover `source` already? Only for plain hosts and schemes. */
function covers(existing: string, source: string): boolean {
  if (existing === source) return true
  if (existing === '*') return /^(https?|wss?):/.test(source)
  if (existing === 'https:') return source.startsWith('https://')
  const wanted = /^(https?|wss?):\/\/([^/]+)$/.exec(source)
  const rule = /^(?:(https?|wss?):\/\/)?(\*\.)?([^/*]+)$/.exec(existing)
  if (!wanted || !rule || existing.startsWith("'") || existing.endsWith(':')) return false
  const [, scheme, host] = wanted
  const [, ruleScheme, wildcard, ruleHost] = rule
  if (ruleScheme && ruleScheme !== scheme) return false
  return wildcard ? host.endsWith(`.${ruleHost}`) : host === ruleHost
}

/** Allow `source` for `directive`, changing as little of the policy as possible. */
export function allowSource(directives: Directives, directive: string, source: string): AllowResult {
  const chain = [directive, ...(FALLBACK[directive] ?? ['default-src'])]
  const effective = chain.find(d => d in directives)
  if (!effective) return { kind: 'unrestricted' }
  const current = directives[effective]
  if (current.includes("'strict-dynamic'") && /^(script|default|worker)-src/.test(effective)) return { kind: 'strictDynamic' }
  if (current.some(s => covers(s, source))) return { kind: 'already' }

  // Rather script-src than script-src-elem, and never the fallback itself: that would allow it for other kinds too.
  const base = directive.replace(/-(elem|attr)$/, '')
  const target = effective === directive || effective === base ? effective : base
  const after = [...current.filter(s => s !== "'none'"), source]
  return {
    kind: 'change',
    directives: { ...directives, [target]: after },
    directive: target,
    before: directives[target] ?? null,
    after,
  }
}
