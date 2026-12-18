// Field definitions + validation for the deployment-wide Angie tuning
// settings (`angie_<directive>` keys). Mirrors backend/app/services/angie_tuning.py —
// keep defaults and accepted formats in sync with it.

export type TuningKind = 'duration' | 'size' | 'int' | 'buffers' | 'backlog'

export interface TuningField {
  key: string
  /** i18n key under pages:globalOptions.performance.fields */
  label: string
  kind: TuningKind
  /** Backend default; '' means the directive is omitted unless set. */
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
    ],
  },
  {
    id: 'buffers',
    title: 'buffers',
    fields: [
      { key: 'angie_proxy_buffer_size', label: 'proxyBufferSize', kind: 'size', defaultValue: '16k', help: 'proxyBufferSize' },
      { key: 'angie_proxy_buffers', label: 'proxyBuffers', kind: 'buffers', defaultValue: '8 16k' },
      { key: 'angie_proxy_busy_buffers_size', label: 'proxyBusyBuffersSize', kind: 'size', defaultValue: '32k' },
    ],
  },
  {
    id: 'sockets',
    title: 'sockets',
    fields: [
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
    case 'buffers':
      return BUFFERS_RE.test(value) ? null : 'invalidBuffers'
    case 'int':
      return INT_RE.test(value) && Number(value) > 0 ? null : 'invalidInt'
    case 'backlog':
      return INT_RE.test(value) && Number(value) <= 1_048_576 ? null : 'invalidBacklog'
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
