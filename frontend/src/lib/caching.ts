export interface CacheConfig {
  id: number
  backend_id: number
  backend_name: string
  haproxy_enabled: boolean
  haproxy_total_max_size: number
  haproxy_max_age: number
  haproxy_process_vary: boolean
  haproxy_rfc7234_compliance: boolean
  disk_cache_enabled: boolean
  disk_cache_ttl: number
  disk_cache_grace: number
  /** Only the enabled ones. */
  rule_count: number
}

export const MATCH_TYPES = ['path', 'extension', 'filename', 'method', 'query_string', 'content_type', 'status_code'] as const
export type MatchType = (typeof MATCH_TYPES)[number]
export type RuleAction = 'cache' | 'bypass'

export interface CacheRule {
  id: number
  priority: number
  enabled: boolean
  match_type: MatchType
  pattern: string
  action: RuleAction
}

/** How full caches are, in bytes. null: Angie did not say. */
export interface CacheUsage {
  memory_used: number | null
  memory_size: number | null
  disk_used: number | null
  disk_size: number | null
}

export interface CacheSnapshot extends CacheUsage {
  timestamp: string
  cache_hit: number
  cache_miss: number
  /** null: no request that could have come from the cache. */
  hit_rate: number | null
}

export interface CacheMetrics {
  snapshots: CacheSnapshot[]
  summary: CacheUsage & { hit_rate: number | null; total_hits: number; total_misses: number; total_cache_bytes_saved: number }
  backends: (CacheUsage & { backend_id: number; hits: number; misses: number; hit_rate: number | null })[]
}

/** In seconds. */
export const RANGES = { '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800 }
export type Range = keyof typeof RANGES

export const PATTERN_EXAMPLES: Record<MatchType, string> = {
  path: '/downloads/',
  extension: 'png, jpg, css, js',
  filename: 'linux.iso',
  method: 'POST, PUT',
  query_string: 'nocache',
  content_type: 'application/json, image/*',
  status_code: '200,301,404',
}

/** Rules on the response are checked after all others, when the backend has answered. */
export const onResponse = (type: MatchType) => type === 'content_type' || type === 'status_code'

/** Types whose patterns have neither commas nor spaces, so that several can be entered at once. */
export const takesSeveral = (type: MatchType) => type === 'extension' || type === 'method' || type === 'content_type'

export function splitPatterns(type: MatchType, text: string): string[] {
  if (!takesSeveral(type)) return text.trim() ? [text.trim()] : []
  return [...new Set(text.split(/[\s,;]+/).filter(Boolean))]
}

/** With the disk cache on, a backend's cache goes by its times, also for what is in memory. */
export const keptFor = (config: CacheConfig, onDisk: boolean) => (onDisk ? config.disk_cache_ttl : config.haproxy_max_age)

/** What the gateway lets the files of a disk cache grow to, in GB. */
export const diskLimit = (memoryMb: number) => Number((Math.max(memoryMb, 1024) / 1024).toFixed(1))

/** Of memory, in units of 1024 as in the settings: a cache of 100 MB must not show as 104.86 MB. */
export function formatSize(bytes: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = bytes
  let i = 0
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024
    i += 1
  }
  return `${Number(value.toFixed(value < 10 ? 1 : 0))} ${units[i]}`
}

export const formatRate = (rate: number | null) => (rate == null ? '—' : `${rate.toFixed(1)}%`)
