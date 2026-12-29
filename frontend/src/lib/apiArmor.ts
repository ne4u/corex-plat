export interface Named {
  id: number
  name: string
}

export interface ArmorListener extends Named {
  bind_port?: number
  mode?: string | null
  protocol?: string | null
  options?: Record<string, unknown> | null
}

export interface ArmorSettings {
  api_armor_enabled: boolean
  api_armor_max_body_bytes: number
  api_armor_schema_learning_enabled: boolean
  api_armor_profiling_learning_enabled: boolean
  api_armor_profile_retention_days: number
  api_armor_scope: 'listener' | 'backend' | 'path'
  api_armor_backend_ids: number[]
  api_armor_path_patterns: string[]
}

export interface DiscoverySettings {
  enabled: boolean
  scope: 'armor' | 'all'
  pii_request: boolean
  pii_response: boolean
  /** From 0 to 1. */
  pii_sample_rate: number
  retention_days: number
  dormant_days: number
}

/** What several tabs need to know. */
export interface ArmorBase {
  settings: ArmorSettings
  discovery: DiscoverySettings
  listeners: ArmorListener[]
  backends: Named[]
  /** Request fingerprinting, which API Armor needs; null if that is not known. */
  fingerprinting: boolean | null
}

export type Counts = Record<string, number>

export interface Endpoint {
  id: number
  host: string
  method: string
  path: string
  request_count: number
  denied_count: number
  status_counts: Counts
  auth_counts: Counts
  content_types: Counts
  pii: { class: string; location: string; n: number; unauth: number }[]
  state: 'active' | 'ignored'
  first_seen: string | null
  last_seen: string | null
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export type Severity = typeof SEVERITIES[number]

export interface Finding {
  id: number
  kind: string
  severity: Severity
  /** "GET api.example.com/users/:id" */
  subject: string
  details: Record<string, unknown>
  status: 'open' | 'ack' | 'resolved'
  last_seen: string | null
  acked_by?: string | null
  ack_note?: string | null
}

export interface DiffRow {
  method: string
  path: string
  host?: string
  spec?: string
  reason?: string
}

export const BUCKETS = ['shadow', 'zombie', 'dormant', 'matched'] as const
export type Bucket = typeof BUCKETS[number]
export type SpecDiff = Record<Bucket, DiffRow[]> & { spec_operations: number; dormant_ready: boolean; dormant_days: number }

export interface Spec extends Named {
  version?: string | null
  listener_ids: number[]
  backend_ids: number[]
  schema_count: number
  created_at?: string | null
}

export interface Schema extends Named {
  method: string
  path: string
  schema_def: Record<string, unknown>
  spec_id?: number | null
  source: 'openapi' | 'learned'
  enabled: boolean
  sample_count: number
}

export type AuthType = 'jwt' | 'api_key' | 'both'
export type OnFailure = 'block' | 'challenge' | 'log_only'

export interface AuthPolicy extends Named {
  listener_ids: number[]
  backend_ids: number[]
  auth_type: AuthType
  jwt_algorithm: string
  jwt_secret_env: string | null
  jwt_jwks_url: string | null
  jwt_cookie: string | null
  jwt_issuer: string | null
  jwt_audience: string | null
  jwt_claim_headers: { claim: string; header: string }[]
  api_key_header: string | null
  api_key_list_id: number | null
  on_failure: OnFailure
  enabled: boolean
}

export interface KeyList extends Named {
  description?: string | null
  /** The values are masked. */
  entries: { id: number; value: string; note?: string | null }[]
}

export interface Profile {
  id: number
  method: string
  path: string
  dimensions: Record<string, unknown>
  sample_count: number
  learned: boolean
  enforcement: 'log_only' | 'enforce'
  status_codes: Counts
  first_seen: string | null
  last_seen: string | null
}

export interface Anomaly {
  id: number
  method: string
  path: string
  dimension: string
  observed_value: string | null
  /** The count is of all of them; the values may be only the first few. */
  expected_values: { values?: unknown[]; count?: number } | null
  request_id: string | null
  client_ip: string | null
  created_at: string | null
}

export interface PresetRule {
  name: string
  description: string
  expression: string
  action: string
  log: boolean
  status_code: number | null
}

export interface LeakWatch {
  enabled: boolean
  phrases: string[]
  phrases_icase: boolean
  detectors: string[]
  listener_ids: number[]
  action: 'log' | 'deny'
  deny_status: number
  max_decoded: number
  context_bytes: number
  available_detectors: string[]
}

export const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE']

/** The API finalizes a profile from this many samples on. */
export const PROFILE_SAMPLES = 100

export const SECRET_ALGORITHMS = ['hs256', 'hs384', 'hs512']
export const KEY_ALGORITHMS = ['rs256', 'rs384', 'rs512', 'ps256', 'ps384', 'ps512', 'es256', 'es384', 'eddsa']
export const usesPublicKeys = (algorithm: string) => KEY_ALGORITHMS.includes(algorithm.toLowerCase())
export const algorithmName = (algorithm: string) => (algorithm.toLowerCase() === 'eddsa' ? 'EdDSA' : algorithm.toUpperCase())

export const isHttp = ({ mode, protocol }: ArmorListener) => (mode || 'http') === 'http' && protocol !== 'tcp'
/** Listeners for MCP have no API Armor of their own. */
export const canOptIn = (listener: ArmorListener) => isHttp(listener) && listener.protocol !== 'mcp'
export const optedIn = (listener: ArmorListener) => !!listener.options?.api_armor

/** Why API Armor sees no traffic at all, as the last part of a translation key. */
export function uncovered({ settings, listeners }: ArmorBase): 'listeners' | 'backends' | 'paths' | null {
  const { api_armor_scope: scope, api_armor_backend_ids: backends, api_armor_path_patterns: patterns } = settings
  if (scope === 'backend') return backends.length > 0 ? null : 'backends'
  if (scope === 'path') return patterns.length > 0 ? null : 'paths'
  return listeners.some((l) => canOptIn(l) && optedIn(l)) ? null : 'listeners'
}

/** Percentages, the largest first. What is there never shows as 0%, and never as 100% beside something else. */
export function shares(counts: Counts): { key: string; count: number; percent: number }[] {
  const rows = Object.entries(counts).filter(([, count]) => count > 0).sort((a, b) => b[1] - a[1])
  const total = rows.reduce((sum, [, count]) => sum + count, 0)
  return rows.map(([key, count]) => ({
    key,
    count,
    percent: rows.length === 1 ? 100 : Math.min(99, Math.max(1, Math.round((count / total) * 100))),
  }))
}

// The parts of "GET api.example.com/users/:id", of "GET */users/:id" for an unknown host, or of "GET /users/:id".
export function splitSubject(subject: string): { method: string; host: string; path: string } {
  const [, method = '', host = '', path = subject] = /^([A-Z]+) ([^/\s]*)(\/.*)$/.exec(subject) ?? []
  return { method, host: host === '*' ? '' : host, path }
}

export const linesOf = (text: string) => text.split('\n').map((line) => line.trim()).filter(Boolean)

/** One key per line; what follows a "#" after a space is its note. */
export function parseKeys(text: string): { value: string; note: string | null }[] {
  const keys = new Map<string, { value: string; note: string | null }>()
  for (const line of linesOf(text)) {
    const [, value, note] = /^(\S+)(?:\s+#\s*(.*))?$/.exec(line) ?? [null, line, '']
    if (!keys.has(value)) keys.set(value, { value, note: note?.trim() || null })
  }
  return [...keys.values()]
}

/** "1 MiB", for a number of bytes. */
export function byteSize(bytes: number): string {
  const units = ['bytes', 'KiB', 'MiB', 'GiB']
  let step = 0
  while (bytes >= 1024 && step < units.length - 1) {
    bytes /= 1024
    step += 1
  }
  return `${Number(bytes.toFixed(1))} ${units[step]}`
}

/** A learned or observed value as text: JSON strings without their quotes, lists without brackets. */
export function plainValue(value: unknown): string {
  let read = value
  if (typeof value === 'string') {
    try {
      read = JSON.parse(value)
    } catch {
      return value
    }
  }
  if (Array.isArray(read)) return read.map((item) => (typeof item === 'string' ? item : JSON.stringify(item))).join(', ')
  if (read !== null && typeof read === 'object') return Object.entries(read).map(([key, item]) => `${key} ${String(item)}`).join(', ')
  return String(read)
}

/** What a profile or an anomaly holds for one dimension. */
export function valuesOf(dimension: unknown): string[] {
  const values = Array.isArray(dimension) ? dimension : (dimension as { values?: unknown } | null)?.values
  return Array.isArray(values) ? values.map(plainValue) : []
}

/** The name in an OpenAPI document, for a new spec. */
export function specTitle(text: string): string {
  try {
    const title: unknown = JSON.parse(text)?.info?.title
    return typeof title === 'string' ? title.trim() : ''
  } catch {
    // The "title" below "info" in YAML.
    return /^info:\s*\n(?:[ \t]+.*\n)*?[ \t]+title:[ \t]*(.+)$/m.exec(text)?.[1].trim().replace(/^(['"])(.*)\1$/, '$2') ?? ''
  }
}

/** A JSON object in a text, or null. */
export function readObject(text: string): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(text)
    return value !== null && typeof value === 'object' && !Array.isArray(value) ? value as Record<string, unknown> : null
  } catch {
    return null
  }
}
