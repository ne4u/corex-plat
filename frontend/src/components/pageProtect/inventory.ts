export interface PageProtectScript {
  id: number
  url: string
  resource_type: string | null
  first_seen: string
  last_seen: string
  occurrence_count: number
  domain: string | null
  backend_names?: string[] | null
  first_hash: string | null
  first_hash_at: string | null
  last_hash: string | null
  last_hash_at: string | null
  hash_checked_at: string | null
  hash_changed: boolean
  ignored: boolean
  has_content: boolean
  notes: string | null
  source: string | null
  fetch_method: string | null
  last_fetch_method: string | null
  analysis_category: string | null
  analysis_risk_score: number | null
  analysis_risk_level: string | null
  analysis_behavior_count: number | null
  analyzed_at: string | null
  url_key: string | null
  variant_count: number
  last_variant_at: string | null
  client_hash: string | null
  client_hash_at: string | null
  client_hash_mismatch: boolean
  /** Null for assets that never had to be reviewed. */
  review_status?: 'new' | 'approved' | null
  reviewed_at?: string | null
  reviewed_by?: string | null
  page_count?: number
  sensitive_page_count?: number
}

/** Nobody has approved this script yet. */
export function isNew(s: PageProtectScript): boolean {
  return s.review_status === 'new' && !s.ignored
}

/** Its content is not the one that was accepted, so somebody has to look at the difference. */
export function hasChange(s: PageProtectScript): boolean {
  return !s.ignored && (s.hash_changed || s.client_hash_mismatch)
}

export function hasHighRisk(s: PageProtectScript): boolean {
  return !s.ignored && ['high', 'critical'].includes(s.analysis_risk_level ?? '')
}

/** Nobody should ignore it without having seen it. */
export function needsLook(s: PageProtectScript): boolean {
  return hasChange(s) || hasHighRisk(s)
}

/** Resource types whose pages are recorded: they run code, or show a page of their own inside yours. */
export const TYPES_WITH_PAGES = ['script', 'frame', 'object']

const RESOURCE_TYPE_KEYS: Record<string, string> = {
  script: 'filterScript',
  connect: 'filterConnect',
  img: 'filterImage',
  style: 'filterStyle',
  font: 'filterFont',
  frame: 'filterFrame',
  object: 'filterObject',
  other: 'filterOther',
}
export const RESOURCE_TYPES = Object.keys(RESOURCE_TYPE_KEYS)

/** Translation key of a resource type's name, or undefined for an unknown type. */
export function resourceTypeKey(type: string | null): string | undefined {
  const key = type ? RESOURCE_TYPE_KEYS[type] : undefined
  return key && `pages:pageProtect.scripts.${key}`
}

export interface InventoryFilters {
  type: string
  /** new | changed | unchanged | ignored */
  status: string
  category: string
  /** A risk level, `elevated` (high or critical) or `unanalyzed`. */
  risk: string
}

export function matchesFilters(s: PageProtectScript, f: InventoryFilters): boolean {
  if (f.type && s.resource_type !== f.type) return false
  // An ignored asset no longer raises alerts, so it is not listed as one either.
  if (f.status === 'new' && !isNew(s)) return false
  if (f.status === 'changed' && (!s.hash_changed || s.ignored)) return false
  if (f.status === 'unchanged' && s.hash_changed) return false
  if (f.status === 'ignored' && !s.ignored) return false
  if (f.category && s.analysis_category !== f.category) return false
  if (f.risk === 'unanalyzed') return !s.analysis_risk_level
  if (f.risk === 'elevated') return hasHighRisk(s)
  return !f.risk || s.analysis_risk_level === f.risk
}

export type HashStatus =
  | 'ignored' | 'mismatch' | 'changedUnverified' | 'unverified' | 'error' | 'changed' | 'ok' | 'unchecked'

export type ScriptSortKey =
  | 'url' | 'resource_type' | 'source' | 'fetch_method' | 'occurrence_count' | 'last_seen' | 'last_hash_at'
  | 'hash_status' | 'category' | 'risk'
export type SortDir = 'asc' | 'desc'

export const GROUP_MODES = ['domain', 'backend', 'none'] as const
export type GroupMode = (typeof GROUP_MODES)[number]

export interface ScriptGroup {
  /** Domain or backend name; null for assets that have none. */
  name: string | null
  scripts: PageProtectScript[]
}

// Server-side hashing succeeded on the most recent check.
function serverFetchOk(s: PageProtectScript): boolean {
  if (!s.last_hash_at) return false
  return !s.hash_checked_at || s.last_hash_at >= s.hash_checked_at
}

// Baseline comes from corroborated browser reports because the server could not fetch the asset.
function clientDrivenBaseline(s: PageProtectScript): boolean {
  return !!s.client_hash && !serverFetchOk(s) && s.last_hash === s.client_hash
}

export function hashStatus(s: PageProtectScript): HashStatus {
  if (s.ignored) return 'ignored'
  if (s.client_hash_mismatch) return 'mismatch'
  if (clientDrivenBaseline(s)) return s.hash_changed ? 'changedUnverified' : 'unverified'
  // A check was attempted but failed if hash_checked_at is set
  // and last_hash_at is None or older than hash_checked_at.
  if (s.hash_checked_at && (!s.last_hash_at || s.hash_checked_at > s.last_hash_at)) return 'error'
  if (s.hash_changed) return 'changed'
  return s.last_hash ? 'ok' : 'unchecked'
}

const HASH_STATUS_RANK: Record<HashStatus, number> = {
  ignored: 0,
  mismatch: 1,
  unverified: 1,
  error: 1,
  changedUnverified: 2,
  changed: 2,
  unchecked: 3,
  ok: 4,
}

function sortValue(s: PageProtectScript, key: ScriptSortKey): string | number {
  switch (key) {
    case 'url': return s.url || ''
    case 'resource_type': return s.resource_type || ''
    case 'source': return s.source || ''
    case 'fetch_method': return s.fetch_method || 'auto'
    case 'occurrence_count': return s.occurrence_count || 0
    case 'last_seen': return s.last_seen || ''
    case 'last_hash_at': return s.last_hash_at || ''
    case 'category': return s.analysis_category || ''
    case 'risk': return s.analysis_risk_score ?? -1
    case 'hash_status': return HASH_STATUS_RANK[hashStatus(s)]
  }
}

export function sortScripts(scripts: PageProtectScript[], key: ScriptSortKey | null, dir: SortDir): PageProtectScript[] {
  if (!key) return scripts
  const sign = dir === 'asc' ? 1 : -1
  return [...scripts].sort((a, b) => {
    const va = sortValue(a, key), vb = sortValue(b, key)
    if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * sign
    return String(va).localeCompare(String(vb)) * sign
  })
}

/** Identifies a group across renders, so folding one survives a reload of the list. */
export function groupKey(mode: GroupMode, name: string | null): string {
  return `${mode}:${name ?? ''}`
}

/**
 * Split sorted assets into groups. An asset seen on several backends is listed under each of them.
 *
 * Groups are alphabetical, or follow the active sort (the group holding the first asset comes first).
 * Assets without a domain or backend always come last.
 */
export function groupScripts(scripts: PageProtectScript[], mode: GroupMode, sorted: boolean): ScriptGroup[] {
  if (mode === 'none') return [{ name: null, scripts }]
  const groups = new Map<string | null, PageProtectScript[]>()
  for (const s of scripts) {
    const names: (string | null)[] = mode === 'domain'
      ? [s.domain || null]
      : s.backend_names?.length ? s.backend_names : [null]
    for (const name of names) {
      const list = groups.get(name)
      if (list) list.push(s)
      else groups.set(name, [s])
    }
  }
  return [...groups]
    .map(([name, list]) => ({ name, scripts: list }))
    .sort((a, b) => {
      if (a.name === null || b.name === null) return Number(a.name === null) - Number(b.name === null)
      return sorted ? 0 : a.name.localeCompare(b.name)
    })
}

/**
 * Split a URL into the part that may be cut off (host, folders) and the part that identifies the
 * asset (file name, query). `https://` is left out as the normal case; other schemes are kept.
 */
export function splitAssetUrl(url: string, withHost: boolean): { dir: string; file: string } {
  const m = /^([a-z][a-z0-9+.-]*:\/\/)([^/?#]+)([^?#]*)(.*)$/i.exec(url)
  if (!m) return { dir: '', file: url }
  const [, scheme, host, path, rest] = m
  const cut = path.replace(/\/+$/, '').lastIndexOf('/') + 1
  const prefix = scheme.toLowerCase() === 'https://' ? '' : scheme
  const dir = (withHost || prefix ? prefix + host : '') + path.slice(0, cut)
  const file = path.slice(cut) + rest
  return file ? { dir, file } : { dir: '', file: dir || host }
}
