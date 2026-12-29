// Field definitions + validation for the deployment-wide Angie tuning
// settings (`angie_<directive>` keys). Mirrors backend/app/services/angie_tuning.py —
// keep defaults and accepted formats in sync with it.

export type TuningKind = 'duration' | 'size' | 'nonzeroSize' | 'int' | 'buffers' | 'backlog' | 'workers'

export interface TuningField {
  key: string
  /** i18n key under pages:globalOptions.performance.fields */
  label: string
  kind: TuningKind
  /** Built-in backend default ('' = omitted unless set). The form shows the
   *  deployment default from the API instead; this is only the fallback. */
  defaultValue: string
  /** i18n key under pages:globalOptions.performance.help (optional) */
  help?: string
}

export interface TuningSection {
  id: string
  /** i18n key under pages:globalOptions.performance.sections */
  title: string
  fields: TuningField[]
}

export const NEXT_UPSTREAM_KEY = 'angie_proxy_next_upstream'
export const NEXT_UPSTREAM_DEFAULT = 'error timeout http_502 http_503 http_504'
// Canonical order; the backend accepts exactly these tokens.
export const NEXT_UPSTREAM_CONDITIONS = [
  'error',
  'timeout',
  'invalid_header',
  'http_500',
  'http_502',
  'http_503',
  'http_504',
  'http_403',
  'http_404',
  'http_429',
  'non_idempotent',
] as const

export const TOGGLE_FIELDS = [
  { key: 'angie_quic_bpf', label: 'quicBpf', help: 'quicBpf' },
  { key: 'angie_quic_gso', label: 'quicGso', help: 'quicGso' },
  { key: 'angie_quic_retry', label: 'quicRetry', help: 'quicRetry' },
  { key: 'angie_aio_threads', label: 'aioThreads', help: 'aioThreads' },
] as const

export const TUNING_SECTIONS: TuningSection[] = [
  {
    id: 'upstream',
    title: 'upstream',
    fields: [
      { key: 'angie_proxy_connect_timeout', label: 'proxyConnectTimeout', kind: 'duration', defaultValue: '5s' },
      { key: 'angie_proxy_read_timeout', label: 'proxyReadTimeout', kind: 'duration', defaultValue: '60s' },
      { key: 'angie_proxy_send_timeout', label: 'proxySendTimeout', kind: 'duration', defaultValue: '60s' },
      { key: 'angie_proxy_timeout', label: 'tcpIdleTimeout', kind: 'duration', defaultValue: '1h', help: 'tcpIdleTimeout' },
      {
        key: 'angie_proxy_cache_lock_timeout',
        label: 'cacheLockTimeout',
        kind: 'duration',
        defaultValue: '200ms',
        help: 'cacheLockTimeout',
      },
    ],
  },
  {
    id: 'retries',
    title: 'retries',
    fields: [
      {
        key: 'angie_proxy_next_upstream_timeout',
        label: 'nextUpstreamTimeout',
        kind: 'duration',
        defaultValue: '',
        help: 'nextUpstreamTimeout',
      },
    ],
  },
  {
    id: 'clientLimits',
    title: 'clientLimits',
    fields: [
      { key: 'angie_client_header_timeout', label: 'clientHeaderTimeout', kind: 'duration', defaultValue: '10s' },
      { key: 'angie_client_body_timeout', label: 'clientBodyTimeout', kind: 'duration', defaultValue: '30s' },
      { key: 'angie_send_timeout', label: 'sendTimeout', kind: 'duration', defaultValue: '60s' },
      { key: 'angie_keepalive_requests', label: 'keepaliveRequests', kind: 'int', defaultValue: '1000' },
      {
        key: 'angie_large_client_header_buffers',
        label: 'largeClientHeaderBuffers',
        kind: 'buffers',
        defaultValue: '4 16k',
      },
      {
        key: 'angie_client_body_buffer_size',
        label: 'clientBodyBufferSize',
        kind: 'nonzeroSize',
        defaultValue: '128k',
        help: 'clientBodyBufferSize',
      },
    ],
  },
  {
    id: 'buffers',
    title: 'buffers',
    fields: [
      { key: 'angie_proxy_buffer_size', label: 'proxyBufferSize', kind: 'size', defaultValue: '16k', help: 'proxyBufferSize' },
      { key: 'angie_proxy_buffers', label: 'proxyBuffers', kind: 'buffers', defaultValue: '8 16k' },
      {
        key: 'angie_proxy_busy_buffers_size',
        label: 'proxyBusyBuffersSize',
        kind: 'size',
        defaultValue: '',
        help: 'proxyBusyBuffersSize',
      },
      {
        key: 'angie_proxy_max_temp_file_size',
        label: 'proxyMaxTempFileSize',
        kind: 'size',
        defaultValue: '16m',
        help: 'proxyMaxTempFileSize',
      },
    ],
  },
  {
    id: 'sockets',
    title: 'sockets',
    fields: [
      { key: 'angie_worker_processes', label: 'workerProcesses', kind: 'workers', defaultValue: 'auto', help: 'workerProcesses' },
      {
        key: 'angie_worker_shutdown_timeout',
        label: 'workerShutdownTimeout',
        kind: 'duration',
        defaultValue: '1h',
        help: 'workerShutdownTimeout',
      },
      { key: 'angie_listen_backlog', label: 'listenBacklog', kind: 'backlog', defaultValue: '4096', help: 'listenBacklog' },
      {
        key: 'angie_access_log_buffer',
        label: 'accessLogBuffer',
        kind: 'size',
        defaultValue: '',
        help: 'accessLogBuffer',
      },
    ],
  },
]

const DURATION_RE = /^\d+(ms|s|m|h|d)?$/
const SIZE_RE = /^\d+[kKmM]?$/
const BUFFERS_RE = /^\d+ \d+[kKmM]?$/
const INT_RE = /^\d+$/

export const normalizeWhitespace = (value: string): string => value.trim().split(/\s+/).filter(Boolean).join(' ')

/** i18n error key (under performance.errors) or null when valid. Empty is valid. */
export function validateTuningValue(kind: TuningKind, raw: string): string | null {
  const value = normalizeWhitespace(raw)
  if (value === '') return null
  switch (kind) {
    case 'duration':
      return DURATION_RE.test(value) ? null : 'invalidDuration'
    case 'size':
      return SIZE_RE.test(value) ? null : 'invalidSize'
    case 'nonzeroSize':
      return SIZE_RE.test(value) && parseSize(value) ? null : 'invalidSize'
    case 'buffers':
      return BUFFERS_RE.test(value) ? null : 'invalidBuffers'
    case 'int':
      return INT_RE.test(value) && Number(value) > 0 ? null : 'invalidInt'
    case 'backlog':
      return INT_RE.test(value) && Number(value) <= 1_048_576 ? null : 'invalidBacklog'
    case 'workers':
      return value === 'auto' || (INT_RE.test(value) && Number(value) > 0 && Number(value) <= 1024) ? null : 'invalidWorkers'
  }
}

export function parseNextUpstream(value: string): string[] {
  const tokens = new Set(value.split(/\s+/).filter(Boolean))
  return NEXT_UPSTREAM_CONDITIONS.filter((c) => tokens.has(c))
}

export function serializeNextUpstream(selected: Iterable<string>): string {
  const set = new Set(selected)
  return NEXT_UPSTREAM_CONDITIONS.filter((c) => set.has(c)).join(' ')
}

export const isTrue = (value: string | null | undefined): boolean =>
  ['true', '1', 'yes', 'on'].includes((value ?? '').trim().toLowerCase())

// ---- proxy buffer group (mirrors angie_tuning.check_buffer_group) --------
// Angie rejects the config unless, with size = max(buffer size, one buffer):
// at least 2 buffers, and size <= busy <= (count - 1) * buffer.

export const BUFFER_SIZE_KEY = 'angie_proxy_buffer_size'
export const BUFFERS_KEY = 'angie_proxy_buffers'
export const BUSY_BUFFERS_KEY = 'angie_proxy_busy_buffers_size'

// Angie's own values when a directive is omitted (one 4k page).
const ANGIE_BUFFER_SIZE_DEFAULT = 4096
const ANGIE_BUFFERS_DEFAULT: [number, number] = [8, 4096]

export function parseSize(value: string): number | null {
  const m = /^(\d+)([kKmM]?)$/.exec(value.trim())
  if (!m) return null
  const mult = { '': 1, k: 1024, m: 1024 * 1024 }[m[2].toLowerCase() as '' | 'k' | 'm']
  return Number(m[1]) * mult
}

export function formatSize(n: number): string {
  if (n % (1024 * 1024) === 0) return `${n / (1024 * 1024)}m`
  if (n % 1024 === 0) return `${n / 1024}k`
  return String(n)
}

function parseBuffers(value: string): [number, number] | null {
  const parts = normalizeWhitespace(value).split(' ')
  if (parts.length !== 2 || !/^\d+$/.test(parts[0])) return null
  const size = parseSize(parts[1])
  return size === null ? null : [Number(parts[0]), size]
}

export interface BufferGroupError {
  field: string
  /** i18n key under performance.errors */
  error: string
  params?: Record<string, string>
}

/** Effective values (null = directive omitted). Returns the first problem. */
export function checkBufferGroup(
  bufferSize: string | null,
  buffers: string | null,
  busy: string | null,
): BufferGroupError | null {
  const bs = bufferSize === null ? ANGIE_BUFFER_SIZE_DEFAULT : parseSize(bufferSize)
  const bufs = buffers === null ? ANGIE_BUFFERS_DEFAULT : parseBuffers(buffers)
  if (bs === null || bufs === null) return null
  const [count, one] = bufs
  if (count < 2) return { field: BUFFERS_KEY, error: 'bufferCount' }
  const size = Math.max(bs, one)
  const upper = (count - 1) * one
  if (busy === null) {
    return upper < size ? { field: BUFFERS_KEY, error: 'buffersTooSmall', params: { min: formatSize(size) } } : null
  }
  const busyN = parseSize(busy)
  if (busyN === null) return null
  if (busyN < size || busyN > upper) {
    return { field: BUSY_BUFFERS_KEY, error: 'busyRange', params: { min: formatSize(size), max: formatSize(upper) } }
  }
  return null
}
