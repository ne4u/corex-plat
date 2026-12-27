export interface RecommendSource {
  origin: string
  occurrence_count: number
  distinct_ips: number
  sample_url: string
  evidence: string[]
  flags: string[]
  category: string | null
  risk_level: string | null
}

export interface RecommendHeldBack {
  directive: string
  origin: string
  reasons: string[]
  occurrence_count: number
  sample_url: string
  category: string | null
  risk_level: string | null
}

export interface RecommendSummary {
  scripts_analyzed: number
  reports_analyzed: number
  baseline_start: string
  baseline_end: string
  directives_count: number
  backend_filter: string[] | null
  held_back_count: number
}

export interface RecommendResponse {
  directives: Record<string, string[]>
  warnings: string[]
  sources: Record<string, RecommendSource[]>
  held_back: RecommendHeldBack[]
  summary: RecommendSummary
}

export type SuggestionKind = 'remove_source' | 'narrow_source' | 'add_source' | 'add_directive' | 'note'

export interface PolicySuggestion {
  id: string
  kind: SuggestionKind
  directive: string | null
  source: string | null
  replacement: string | null
  values: string[]
  reason: string
  severity: 'info' | 'low' | 'medium' | 'high'
  effect: 'tightens' | 'loosens' | 'none'
  observed: boolean | null
  creates_directive: boolean
}

export interface PolicyReview {
  summary: string
  suggestions: PolicySuggestion[]
  rejected: number
  provider: string | null
  model: string | null
}

export type Directives = Record<string, string[]>

/** Apply one validated suggestion to a draft (returns a new object). Notes change nothing. */
export function applySuggestion(draft: Directives, s: PolicySuggestion): Directives {
  const next: Directives = { ...draft }
  const dir = s.directive
  if (!dir) return next
  switch (s.kind) {
    case 'remove_source':
      if (next[dir]) next[dir] = next[dir].filter((x) => x !== s.source)
      break
    case 'narrow_source':
      if (next[dir] && s.replacement) next[dir] = next[dir].map((x) => (x === s.source ? s.replacement! : x))
      break
    case 'add_source': {
      // A new directive replaces default-src for its resource type, so start from what applied before.
      const base = next[dir] ?? [...(next['default-src'] ?? ["'self'"])]
      next[dir] = s.source && !base.includes(s.source) ? [...base, s.source] : [...base]
      break
    }
    case 'add_directive':
      if (!(dir in next)) next[dir] = [...s.values]
      break
  }
  return next
}

/** Add a held-back origin back to its directive. */
export function addOrigin(draft: Directives, directive: string, origin: string): Directives {
  const base = draft[directive] ?? ["'self'"]
  return base.includes(origin) ? draft : { ...draft, [directive]: [...base, origin] }
}

/** Union of the current form directives and a recommendation; current sources keep their order. */
export function mergeDirectives(current: Directives, incoming: Directives): Directives {
  const out: Directives = {}
  for (const [d, sources] of Object.entries(current)) out[d] = [...sources]
  for (const [d, sources] of Object.entries(incoming)) {
    const merged = [...(out[d] ?? [])]
    for (const s of sources) if (!merged.includes(s)) merged.push(s)
    out[d] = merged.length > 1 ? merged.filter((s) => s !== "'none'") : merged
  }
  return out
}

/** Rename a directive in place. A name that is already used is refused, as it would drop the other one's sources. */
export function renameDirective(d: Directives, from: string, to: string): Directives {
  if (from === to || to in d) return d
  return Object.fromEntries(Object.entries(d).map(([name, sources]) => [name === from ? to : name, sources]))
}

export function renderPolicy(d: Directives): string {
  return Object.entries(d)
    .map(([k, v]) => (v.length > 0 ? `${k} ${v.join(' ')}` : k))
    .join('; ')
}

/** CSP source expression for a URL's origin (scheme and non-default port kept), or null. */
export function originOf(url: string): string | null {
  try {
    const u = new URL(url)
    if (!['http:', 'https:', 'ws:', 'wss:'].includes(u.protocol) || !u.host) return null
    return `${u.protocol}//${u.host}`
  } catch {
    return null
  }
}
