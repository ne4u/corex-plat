import type { AuditEvent } from '../services/api'

/** Parts of action names that are written in their own way. */
const WORDS: Record<string, string> = {
  api: 'API', asn: 'ASN', auth0: 'Auth0', captcha: 'CAPTCHA', crowdsec: 'CrowdSec', crs: 'CRS', dlp: 'DLP', dns: 'DNS', fcgi: 'FastCGI', geoip: 'GeoIP',
  ha: 'HA', haproxy: 'HAProxy', hsts: 'HSTS', ja4: 'JA4', maxmind: 'MaxMind', mcp: 'MCP', oauth: 'OAuth', openapi: 'OpenAPI', pat: 'PAT',
  ssllabs: 'SSL Labs', totp: 'TOTP', valkey: 'Valkey', vpatch: 'virtual patch', vpatches: 'virtual patches', waf: 'WAF',
  // Up to December 2026, they were cut off.
  preferenc: 'preferences', profil: 'profile', rul: 'rule', scop: 'scope', zon: 'zone',
}

/** "update_waf_rule" as "Update WAF rule". The names come from `derive_action` in backend/app/services/audit.py. */
export function readable(name: string): string {
  const text = name.split(/[_-]/).filter(Boolean).map((word) => WORDS[word] ?? word).join(' ')
  return text.charAt(0).toUpperCase() + text.slice(1)
}

/** What was changed: the name it got, if there is one, and its ID. */
export function subjectOf({ payload, resource_id: id }: AuditEvent): string {
  const name = typeof payload?.name === 'string' ? payload.name.trim() : ''
  return [name, id && (/^\d+$/.test(id) ? `#${id}` : id)].filter(Boolean).join(' ')
}

export const failed = ({ status_code: status }: AuditEvent) => (status ?? 0) >= 400

/** The data of a request, as `truncate_payload` in backend/app/services/audit.py kept it. `size` is there if that is not all. */
export function payloadOf({ payload }: AuditEvent): { text: string; size?: number } | null {
  if (!payload) return null
  const { _truncated: cut, _size: size, _preview: preview, _raw: raw, _list: list, _value: value } = payload
  return {
    text: String(preview ?? raw ?? JSON.stringify(list ?? value ?? payload, null, 2)),
    ...(cut === true && typeof size === 'number' && { size }),
  }
}

/** An apply between two events. Without an ID, these are all that were before the oldest snapshot that is kept, and maybe that one. */
export interface Apply { id: number | null; comment: string | null; time: string }

/** The events with the applies between them: what is below one was applied with it. The latest is first. */
export function timeline(events: AuditEvent[]): { event: AuditEvent; apply?: Apply }[] {
  // Applies mean nothing for a list of sign-ins.
  if (!events.some(({ state }) => state === 'applied')) return events.map((event) => ({ event }))
  let last: number | null | undefined
  return events.map((event) => {
    // Not applied yet, or later than the last apply.
    if (!event.snapshot_created_at || event.snapshot_id === last) return { event }
    last = event.snapshot_id
    return { event, apply: { id: event.snapshot_id, comment: event.snapshot_comment, time: event.snapshot_created_at } }
  })
}
