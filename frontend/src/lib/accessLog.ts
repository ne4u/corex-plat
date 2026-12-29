/** One request in the access log. The names are those of `_json_log_fields` in backend/app/services/angie.py. */
export type LogFields = Record<string, string | undefined>

export interface LogEntry {
  /** Stays the same while newer requests come in on top. */
  key: string
  raw: string
  time?: string
  fields: LogFields
  geo: { city?: string; country?: string; asn?: string }
}

interface Answer {
  lines?: { raw: string; docker_ts?: string; parsed?: LogFields; geo?: LogEntry['geo'] }[]
  skipped_non_json?: number
}

/** The latest requests, the newest first. */
export function readLog({ lines, skipped_non_json: skipped }: Answer): { entries: LogEntry[]; skipped: number } {
  const seen = new Map<string, number>()
  const entries = (lines ?? []).map(({ raw, docker_ts, parsed, geo }) => {
    const fields = parsed ?? {}
    const id = fields.request_id || fields.unique_id || raw
    const count = seen.get(id) ?? 0
    seen.set(id, count + 1)
    return { key: count ? `${id} ${count}` : id, raw, time: fields.ts || docker_ts, fields, geo: geo ?? {} }
  })
  return { entries: entries.reverse(), skipped: skipped ?? 0 }
}

/** Angie writes "-" or nothing for what it does not know. */
export const valueOf = (fields: LogFields, name: string): string => {
  const value = String(fields[name] ?? '')
  return value === '-' ? '' : value
}

export type AnsweredBy = 'edge' | 'backend'

/**
 * The agent marks only the answers it gives itself. Another one is the backend's if the upstream sent that status. For
 * 502 and 504, Angie logs the same upstream status when it got no answer, so those stay open.
 */
export function answeredBy(fields: LogFields): AnsweredBy | null {
  const source = valueOf(fields, 'status_source')
  if (source) return source === 'backend' ? 'backend' : 'edge'
  const upstream = valueOf(fields, 'upstream_status').split(/[\s,:]+/).pop()
  return upstream && upstream === fields.status && !['502', '504'].includes(upstream) ? 'backend' : null
}

export const STATUS_CLASSES = ['2xx', '3xx', '4xx', '5xx'] as const
export type StatusClass = (typeof STATUS_CLASSES)[number]
export const statusClassOf = (fields: LogFields) => STATUS_CLASSES.find((one) => one[0] === valueOf(fields, 'status')[0])

/** Whether one of the values has the text in it, which is in lower case. */
export const entryHas = ({ fields, geo }: LogEntry, text: string) =>
  [...Object.values(fields), ...Object.values(geo)].some((value) => String(value ?? '').toLowerCase().includes(text))

/** The lookup says "AS64500", a database of the older format says "64500". */
export const asnName = (asn: string) => (/^as/i.test(asn) ? asn : `AS${asn}`)

/** "0.0421" seconds as "42 ms". After a retry, Angie writes one time for each attempt, and these stay as they are. */
export function readableSeconds(time: string): string {
  const value = Number(time)
  if (!time || Number.isNaN(value)) return time
  return value < 1 ? `${Math.round(value * 1000)} ms` : `${value.toFixed(2)} s`
}
