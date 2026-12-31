import { useCallback, useState } from 'react'

export interface LivePeer {
  address: string
  server: string
  service: string
  state: string
  backup: boolean
  weight: number
  max_conns: number | null
  connections: number
  busy: boolean
  selected_total: number
  last_selected: string | null
  fails: number
  unavailable: number
  downtime_ms: number
  downstart: string | null
  header_time_ms: number
  response_time_ms: number
  bytes_in: number
  bytes_out: number
  responses: Record<string, number>
}

export interface LiveUpstream {
  name: string
  status: 'up' | 'degraded' | 'down' | 'empty' | string
  keepalive: number
  zone: string
  peers_up: number
  peers: LivePeer[]
}

export interface LiveServerZone {
  name: string
  processing: number
  requests_total: number
  discarded: number
  responses: Record<string, number>
  bytes_in: number
  bytes_out: number
  ssl: { handshaked: number; reused: number; timedout: number; failed: number }
}

export interface LiveSharedZone {
  name: string
  pages_used: number
  pages_free: number
  pages_total: number
  percent_used: number
  bytes_total: number
  /** Taken as a whole by its owner, so always full. */
  reserved?: boolean
}

export interface LiveCache {
  name: string
  cold: boolean
  size: number
  max_size: number
  percent_used: number
  hits: number
  misses: number
  hit_ratio: number | null
  bytes_served: number
}

export interface LiveAlert {
  severity: 'problem' | 'warning'
  kind: string
  target: string
  value: number | null
}

export interface LiveStatusData {
  available: boolean
  /** HAProxy has neither shared zones nor a count of its reloads. */
  engine?: 'angie' | 'haproxy'
  angie?: { version?: string; generation?: number | null; load_time?: string | null; address?: string | null }
  connections?: { active: number; idle: number; accepted: number; dropped: number; max: number }
  upstreams?: LiveUpstream[]
  server_zones?: LiveServerZone[]
  shared_zones?: LiveSharedZone[]
  caches?: LiveCache[]
  alerts?: { problems: number; warnings: number; items: LiveAlert[] }
}

export type PeerFilter = 'all' | 'problems' | 'busy' | 'draining'

export const PEER_PROBLEM_STATES = ['down', 'unavail']

/** Peers matching the quick filter and the free-text search (server / upstream). */
export function filterPeers(
  upstream: Pick<LiveUpstream, 'name' | 'peers'>,
  filter: PeerFilter,
  search: string,
): LivePeer[] {
  const q = search.trim().toLowerCase()
  return upstream.peers.filter((p) => {
    if (filter === 'problems' && !PEER_PROBLEM_STATES.includes(p.state)) return false
    if (filter === 'busy' && !p.busy) return false
    if (filter === 'draining' && p.state !== 'draining') return false
    if (!q) return true
    return `${upstream.name} ${p.server} ${p.address}`.toLowerCase().includes(q)
  })
}

export interface SortState {
  key: string
  dir: 'asc' | 'desc'
}

/** Stable sort by a per-column accessor; no sort state keeps the original order. */
export function sortRows<T>(
  rows: T[],
  sort: SortState | null,
  accessors: Record<string, (row: T) => string | number>,
): T[] {
  const get = sort ? accessors[sort.key] : undefined
  if (!sort || !get) return rows
  const factor = sort.dir === 'asc' ? 1 : -1
  return rows
    .map((row, index) => ({ row, index }))
    .sort((a, b) => {
      const av = get(a.row)
      const bv = get(b.row)
      const cmp = typeof av === 'number' && typeof bv === 'number' ? av - bv : String(av).localeCompare(String(bv))
      return cmp !== 0 ? cmp * factor : a.index - b.index
    })
    .map((x) => x.row)
}

export function formatBytes(bytes: number): string {
  if (!bytes) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
  let value = bytes
  let i = 0
  while (value >= 1000 && i < units.length - 1) {
    value /= 1000
    i += 1
  }
  return `${i === 0 ? value.toFixed(0) : value.toFixed(2)} ${units[i]}`
}

export function formatDuration(ms: number): string {
  if (!ms || ms < 0) return '—'
  const s = Math.floor(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${s % 60}s`
  const h = Math.floor(m / 60)
  if (h < 24) return `${h}h ${m % 60}m`
  return `${Math.floor(h / 24)}d ${h % 24}h`
}

/** useState mirrored to localStorage (tolerates unavailable/corrupt storage). */
export function usePersistedState<T>(key: string, initial: T): [T, (v: T) => void] {
  const [value, setValue] = useState<T>(() => {
    try {
      const raw = localStorage.getItem(key)
      return raw == null ? initial : (JSON.parse(raw) as T)
    } catch {
      return initial
    }
  })
  const set = useCallback(
    (v: T) => {
      setValue(v)
      try {
        localStorage.setItem(key, JSON.stringify(v))
      } catch {
        /* storage full or blocked: keep in-memory value */
      }
    },
    [key],
  )
  return [value, set]
}
