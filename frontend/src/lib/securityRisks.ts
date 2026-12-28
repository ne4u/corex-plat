export const SEVERITIES = ['critical', 'high', 'medium', 'low'] as const
export type Severity = typeof SEVERITIES[number]

export type RiskArea = 'waf' | 'tls' | 'api' | 'pages' | 'lists' | 'access'

export interface SecurityRisk {
  area: RiskArea
  kind: string
  severity: Severity
  /** All it is about. `items` names only the first ones. */
  count: number
  items: string[]
}

export interface SecurityRisks {
  /** The worst first. */
  risks: SecurityRisk[]
  /** Without those that there is nothing to check for, or that the user may not see. */
  areas: Partial<Record<RiskArea, 'ok' | 'risk' | 'off'>>
}

/** Where each risk can be fixed. */
const LINKS: Record<string, string> = {
  listener_without_waf: '/waf',
  waf_without_signatures: '/waf?tab=crs',
  waf_not_blocking: '/waf',
  waf_update_failed: '/waf',
  no_rate_limit: '/rate-limits',
  certificate_expired: '/certificates',
  certificate_expiring: '/certificates',
  tls_without_certificate: '/load-balancing?tab=frontends',
  old_tls: '/load-balancing?tab=frontends',
  plain_http: '/load-balancing?tab=frontends',
  upstream_not_verified: '/load-balancing?tab=backends',
  api_data_exposed: '/api-armor?tab=findings',
  api_findings: '/api-armor?tab=findings',
  script_changed: '/page-armor?tab=inventory&status=changed',
  script_high_risk: '/page-armor?tab=inventory&risk=elevated',
  script_new: '/page-armor?tab=inventory&status=new',
  feed_failing: '/security-lists?tab=feeds',
  admin_without_2fa: '/system?tab=users',
  failed_logins: '/audit-logs',
}

export const riskLink = (kind: string) => LINKS[kind] ?? '/'

/** The names that fit on a card, and how many more there are. */
export function namesOf(risk: SecurityRisk, max = 2) {
  const names = risk.items.slice(0, max).map((name) => name.replace(/^https?:\/\//, ''))
  // Its count is that of the sign-ins, the names are addresses.
  const total = risk.kind === 'failed_logins' ? risk.items.length : risk.count
  return { names, more: names.length ? Math.max(0, total - names.length) : 0 }
}
