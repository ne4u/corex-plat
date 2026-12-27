export interface CspReport {
  id: number
  captured_at: string
  client_ip: string | null
  document_uri: string | null
  violated_directive: string | null
  effective_directive: string | null
  original_policy: string | null
  blocked_uri: string | null
  source_file: string | null
  line_number: number | null
  column_number: number | null
  script_sample: string | null
  backend_name: string | null
  policy_id?: number | null
  /** What the browser did; null when that is not known. */
  disposition?: 'enforce' | 'report' | null
}

/** What happened to the resource: blocked, only reported, or both (by several policies, or before and after a change). */
export type Outcome = 'blocked' | 'reported' | 'both' | 'unknown'
export const OUTCOMES = ['blocked', 'reported'] as const

/** Reports of the same resource breaking the same directive. */
export interface ViolationGroup {
  key: string
  directive: string
  /** Blocked URL without its query, or a CSP keyword such as `inline`. */
  blocked: string
  lastSeen: string
  pages: string[]
  /** Distinct client addresses; 0 when none were recorded. */
  clients: number
  outcome: Outcome
  /** Policies the reports are about, as far as known. */
  policyIds: number[]
  reports: CspReport[]
}

/** What a report can name instead of a URL. */
export const BLOCKED_KEYWORDS = ['inline', 'eval', 'wasm-eval', 'data', 'blob', 'self'] as const

/** Older browsers report the whole directive (`script-src 'self' ...`), newer ones only its name. */
export function directiveName(directive: string | null): string {
  return (directive ?? '').trim().split(/\s+/)[0]
}

function withoutQuery(url: string): string {
  return url.replace(/[?#].*$/, '')
}

/** Page address as people read it: no scheme, no query. */
export function pageLabel(uri: string): string {
  return withoutQuery(uri).replace(/^https?:\/\//i, '')
}

function outcomeOf(reports: CspReport[]): Outcome {
  const blocked = reports.some(r => r.disposition === 'enforce')
  const reported = reports.some(r => r.disposition === 'report')
  if (blocked) return reported ? 'both' : 'blocked'
  return reported ? 'reported' : 'unknown'
}

/** What the resource is, as in "img-src". Older browsers name the fallback that applied (default-src) as violated. */
const directiveOf = (r: CspReport) => directiveName(r.effective_directive || r.violated_directive)

/** Group reports, given newest first. The group with the most recent report comes first. */
export function groupViolations(reports: CspReport[]): ViolationGroup[] {
  const groups = new Map<string, CspReport[]>()
  for (const r of reports) {
    const key = `${directiveOf(r)} ${withoutQuery(r.blocked_uri ?? '')}`
    const list = groups.get(key)
    if (list) list.push(r)
    else groups.set(key, [r])
  }
  return [...groups].map(([key, list]) => {
    const [first] = list
    return {
      key,
      directive: directiveOf(first),
      blocked: withoutQuery(first.blocked_uri ?? ''),
      lastSeen: first.captured_at,
      pages: [...new Set(list.flatMap(r => r.document_uri ? [pageLabel(r.document_uri)] : []))],
      clients: new Set(list.flatMap(r => r.client_ip ? [r.client_ip] : [])).size,
      outcome: outcomeOf(list),
      policyIds: [...new Set(list.flatMap(r => r.policy_id ? [r.policy_id] : []))],
      reports: list,
    }
  })
}

export function matchesSearch(r: CspReport, query: string): boolean {
  const q = query.trim().toLowerCase()
  return !q || [r.blocked_uri, r.document_uri, r.client_ip].some(v => v?.toLowerCase().includes(q))
}

export function matchesOutcome(g: ViolationGroup, wanted: string): boolean {
  return !wanted || g.outcome === wanted || g.outcome === 'both'
}

export const PERIODS = ['24h', '7d'] as const
const PERIOD_HOURS: Record<string, number> = { '24h': 24, '7d': 168 }

/** Start of a period as the API wants it (UTC, no zone suffix), or undefined for all reports. */
export function periodStart(period: string, now = Date.now()): string | undefined {
  const hours = PERIOD_HOURS[period]
  return hours ? new Date(now - hours * 3_600_000).toISOString().slice(0, 19) : undefined
}
