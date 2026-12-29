export type XdpMode = 'off' | 'monitor' | 'enforce'

export interface XdpSettings {
  enabled: boolean
  mode: XdpMode
  ja4t_mode: XdpMode
  ports: number[]
  max_ttl_secs: number
  sample_rate: number
  mirror_rate_bans: boolean
  mirror_crowdsec?: boolean
  cidr_lists: string[]
  ja4t_lists: string[]
  allow_cidrs?: string[]
}

export interface XdpStatus {
  settings: XdpSettings
  /** False until the settings have been saved once. */
  ports_user_configured?: boolean
  realip_active: boolean
  agent: {
    active?: boolean
    last_error?: string | null
    mirrored?: { ips?: number; ja4t?: number; cidrs?: number; skipped_list_rows?: number; crowdsec?: number }
    queue?: { overflow?: number; errors?: number; reconciles?: number }
    stats?: Record<string, { packets: number; bytes: number }>
    occupancy?: { map: string; used: number; capacity: number }[]
    sidecar?: { last_error?: string | null; ifaces?: { name: string; mode: string; error?: string | null }[] } | null
  } | null
  preflight: { ready: boolean; checks: { id: string; ok: boolean; level: 'error' | 'warn'; message: string }[] }
}

export interface NamedList {
  name: string
  entries?: { value?: string }[]
}

export interface ListenerRow {
  name: string
  bind_port: number
  enabled?: boolean
}

/** SSH has to stay reachable. */
const NEVER_GUARDED = 22
const DEFAULT_PORTS = '80,443'

// Keep in step with validate_ja4t_value of the backend.
const JA4T = /^(\d{1,5})_((?:\d{1,3})(?:-\d{1,3})*)?_(\d{0,5})_(\d{0,3})$/

function isJa4t(value: string): boolean {
  const parts = JA4T.exec(value.trim())
  if (!parts) return false
  const [, window, options = '', mss, scale] = parts
  return Number(window) <= 65535 && options.split('-').every((kind) => Number(kind) <= 255) && Number(mss) <= 65535 && Number(scale) <= 255
}

export const ja4tCount = ({ entries = [] }: NamedList) => entries.filter(({ value }) => typeof value === 'string' && isJa4t(value)).length

/** The ports that can be guarded, with the names of the listeners on them. */
export function listenerPorts(rows: ListenerRow[]): { port: number; names: string[] }[] {
  const names = new Map<number, Set<string>>()
  for (const { name, bind_port, enabled } of rows) {
    const port = Number(bind_port)
    if (enabled === false || !Number.isInteger(port) || port < 1 || port > 65535 || port === NEVER_GUARDED) continue
    names.set(port, (names.get(port) ?? new Set()).add(name))
  }
  return [...names].sort(([a], [b]) => a - b).map(([port, of]) => ({ port, names: [...of] }))
}

/** All ports of listeners are suggested, until somebody has chosen. */
export function initialPorts({ settings, ports_user_configured: chosen }: XdpStatus, rows: ListenerRow[]): number[] {
  const ports = listenerPorts(rows).map(({ port }) => port)
  const untouched = [...settings.ports].sort((a, b) => a - b).join() === DEFAULT_PORTS
  return !chosen && untouched && ports.length ? ports : settings.ports
}
