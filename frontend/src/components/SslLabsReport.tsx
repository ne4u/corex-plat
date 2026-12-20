import { useTranslation } from 'react-i18next'
import { ExternalLink, ShieldCheck, CheckCircle2, XCircle, AlertTriangle, HelpCircle } from 'lucide-react'
import { Badge } from './ui'
import { useDateTime } from '../contexts/DateTimeContext'

interface SslLabsReportProps {
  report: Record<string, any>
}

function gradeColor(grade: string | null | undefined): string {
  if (!grade) return 'text-muted-foreground'
  if (grade.startsWith('A')) return 'text-green-400'
  if (grade.startsWith('B')) return 'text-amber-400'
  if (grade.startsWith('C') || grade.startsWith('D')) return 'text-orange-400'
  return 'text-red-400'
}

function gradeBg(grade: string | null | undefined): string {
  if (!grade) return 'bg-subtle text-secondary-foreground'
  if (grade.startsWith('A')) return 'bg-green-500/20 text-green-400 border-green-500/30'
  if (grade.startsWith('B')) return 'bg-amber-500/20 text-amber-400 border-amber-500/30'
  if (grade.startsWith('C') || grade.startsWith('D')) return 'bg-orange-500/20 text-orange-400 border-orange-500/30'
  return 'bg-red-500/20 text-red-400 border-red-500/30'
}

function vulnIcon(variant: 'success' | 'error' | 'warning' | 'default') {
  const cls = 'h-3 w-3 shrink-0'
  if (variant === 'success') return <CheckCircle2 className={cls} />
  if (variant === 'error') return <XCircle className={cls} />
  if (variant === 'warning') return <AlertTriangle className={cls} />
  return <HelpCircle className={cls} />
}

function boolVulnBadge(value: boolean | undefined, vulnerableLabel: string, safeLabel: string) {
  // For boolean vuln fields: true = vulnerable (bad), false = not vulnerable (good)
  if (value === undefined || value === null) return <span className="text-muted-foreground">-</span>
  const variant = value ? 'error' : 'success'
  return <Badge variant={variant} size="sm"><span className="inline-flex items-center gap-1">{vulnIcon(variant)}{value ? vulnerableLabel : safeLabel}</span></Badge>
}

function boolSafeBadge(value: boolean | undefined, trueLabel: string, falseLabel: string) {
  // For boolean security-feature fields: true = supported (good), false = not supported (bad)
  if (value === undefined || value === null) return <span className="text-muted-foreground">-</span>
  const variant = value ? 'success' : 'warning'
  return <Badge variant={variant} size="sm"><span className="inline-flex items-center gap-1">{vulnIcon(variant)}{value ? trueLabel : falseLabel}</span></Badge>
}

function intVulnBadge(value: number | undefined, labels: Record<number, { text: string; variant: 'success' | 'error' | 'warning' | 'default' }>) {
  // For integer vuln fields with specific value mappings per the SSL Labs API docs
  if (value === undefined || value === null) return <span className="text-muted-foreground">-</span>
  const entry = labels[value]
  if (entry) return <Badge variant={entry.variant} size="sm"><span className="inline-flex items-center gap-1">{vulnIcon(entry.variant)}{entry.text}</span></Badge>
  return <Badge variant="default" size="sm"><span className="inline-flex items-center gap-1">{vulnIcon('default')}{String(value)}</span></Badge>
}

function forwardSecrecyBadge(value: number | undefined, t: (key: string) => string) {
  // Bitmask: bit 0 (1) = at least one browser FS, bit 1 (2) = FS with modern, bit 2 (4) = all clients FS
  if (value === undefined || value === null) return <span className="text-muted-foreground">-</span>
  if (value & 4) return <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.fsFull')}</span></Badge>
  if (value & 2) return <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.fsModern')}</span></Badge>
  if (value & 1) return <Badge variant="warning" size="sm"><span className="inline-flex items-center gap-1"><AlertTriangle className="h-3 w-3" />{t('pages:ssllabs.report.fsPartial')}</span></Badge>
  return <Badge variant="error" size="sm"><span className="inline-flex items-center gap-1"><XCircle className="h-3 w-3" />{t('pages:ssllabs.report.fsNone')}</span></Badge>
}

export default function SslLabsReport({ report }: SslLabsReportProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()

  const host = report.host || ''
  const endpoints = report.endpoints || []
  const certs = report.certs || []
  const details = endpoints[0]?.details || {}

  const protocols = details.protocols || []
  const suites = details.suites || []
  const namedGroups = details.namedGroups?.list || []
  const sims = details.sims?.results || []
  const httpTransactions = details.httpTransactions || []
  const hsts = details.hstsPolicy
  const hpkp = details.hpkpPolicy
  const certChains = details.certChains || []

  const bestGrade = endpoints
    .map((e: any) => e.grade)
    .filter(Boolean)
    .sort((a: string, b: string) => (a > b ? -1 : 1))[0]

  const ssllabsUrl = `https://www.ssllabs.com/ssltest/analyze.html?d=${encodeURIComponent(host)}`

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <ShieldCheck className="h-6 w-6 text-primary" />
            <div>
              <h3 className="text-xl font-bold">{host}</h3>
              <p className="text-xs text-muted-foreground">
                {report.engineVersion && t('pages:ssllabs.report.engine', { version: report.engineVersion })}
                {report.engineVersion && report.criteriaVersion && ' · '}
                {report.criteriaVersion && t('pages:ssllabs.report.criteria', { version: report.criteriaVersion })}
              </p>
            </div>
          </div>
          {bestGrade && (
            <div className={`px-4 py-2 rounded-lg border text-2xl font-bold ${gradeBg(bestGrade)}`}>
              {bestGrade}
            </div>
          )}
        </div>
        <div className="flex flex-wrap gap-4 text-sm text-muted-foreground">
          {report.startTime && (
            <div><span className="text-muted-foreground">{t('pages:ssllabs.report.started')}</span> {formatDateTime(new Date(report.startTime).toISOString())}</div>
          )}
          {report.testTime && (
            <div><span className="text-muted-foreground">{t('pages:ssllabs.report.completed')}</span> {formatDateTime(new Date(report.testTime).toISOString())}</div>
          )}
        </div>
        <a href={ssllabsUrl} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-primary text-sm hover:underline">
          <ExternalLink className="h-3 w-3" />
          {t('pages:ssllabs.report.viewOnSsllabs')}
        </a>
      </div>

      {/* Endpoints */}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.endpoints')}</h4>
        <div className="overflow-x-auto">
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border">
              <tr>
                <th>{t('pages:ssllabs.report.ip')}</th>
                <th>{t('pages:ssllabs.report.server')}</th>
                <th>{t('pages:ssllabs.report.grade')}</th>
                <th>{t('pages:ssllabs.report.status')}</th>
                <th>{t('pages:ssllabs.report.eta')}</th>
              </tr>
            </thead>
            <tbody>
              {endpoints.map((ep: any, i: number) => (
                <tr key={i} className="border-b border-border last:border-0">
                  <td className="py-2 font-mono text-xs">{ep.ipAddress}</td>
                  <td className="text-muted-foreground">{ep.serverName || '-'}</td>
                  <td><span className={`font-bold ${gradeColor(ep.grade)}`}>{ep.grade || '-'}</span></td>
                  <td className="text-muted-foreground">{ep.statusMessage || '-'}</td>
                  <td className="text-muted-foreground">{ep.eta != null ? `${ep.eta}s` : '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Protocols */}
      {protocols.length > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.protocols')}</h4>
          <div className="flex flex-wrap gap-2">
            {protocols.map((p: any, i: number) => (
              <Badge key={i} variant={p.q === 0 ? 'error' : 'success'} size="sm">{p.name} {p.version}{p.q === 0 ? ` (${t('pages:ssllabs.report.insecure')})` : ''}</Badge>
            ))}
          </div>
        </div>
      )}

      {/* Cipher Suites */}
      {suites.length > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.cipherSuites')}</h4>
          <div className="space-y-4">
            {suites.map((s: any, i: number) => {
              const proto = protocols.find((p: any) => p.id === s.protocol)
              return (
                <div key={i}>
                  <p className="text-sm font-semibold text-secondary-foreground mb-2">
                    {proto ? `${proto.name} ${proto.version}` : t('pages:ssllabs.report.protocolFallback', { id: s.protocol })}
                    {s.preference && <span className="text-xs text-muted-foreground ms-2">{t('pages:ssllabs.report.serverPreference')}</span>}
                  </p>
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-start">
                      <thead className="text-muted-foreground border-b border-border">
                        <tr>
                          <th>{t('pages:ssllabs.report.cipher')}</th>
                          <th>{t('pages:ssllabs.report.strength')}</th>
                          <th>{t('pages:ssllabs.report.keyExchange')}</th>
                          <th>{t('pages:ssllabs.report.group')}</th>
                          <th>{t('pages:ssllabs.report.rating')}</th>
                        </tr>
                      </thead>
                      <tbody>
                        {(s.list || []).map((c: any, j: number) => (
                          <tr key={j} className="border-b border-border/50 last:border-0">
                            <td className="py-1 font-mono text-secondary-foreground">{c.name}</td>
                            <td className="text-muted-foreground">{c.cipherStrength || '-'}</td>
                            <td className="text-muted-foreground">{c.kxType || '-'} {c.kxStrength ? `(${c.kxStrength})` : ''}</td>
                            <td className="text-muted-foreground">{c.namedGroupName || '-'}</td>
                            <td>{c.q === 0 ? <Badge variant="error" size="sm">{t('pages:ssllabs.report.insecure')}</Badge> : c.q === 1 ? <Badge variant="warning" size="sm">{t('pages:ssllabs.report.weak')}</Badge> : <Badge variant="success" size="sm">{t('pages:ssllabs.report.strong')}</Badge>}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Named Groups */}
      {namedGroups.length > 0 && (() => {
        const pqcGroups = namedGroups.filter((g: any) => g.namedGroupType === 'PQC')
        const hasPQC = pqcGroups.length > 0
        return (
          <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.namedGroups')}</h4>
              {hasPQC && (
                <Badge variant="success" size="md">
                  <span className="inline-flex items-center gap-1">
                    <ShieldCheck className="h-4 w-4" />
                    {t('pages:ssllabs.report.quantumSafeSupported')}
                  </span>
                </Badge>
              )}
            </div>
            {hasPQC && (
              <div className="flex items-start gap-2 p-3 rounded-lg bg-green-500/10 border border-green-500/20 text-green-400">
                <ShieldCheck className="h-4 w-4 shrink-0 mt-0.5" />
                <p className="text-xs">
                  {t('pages:ssllabs.report.quantumSafeDetail')}
                  {' '}
                  <span className="font-mono font-semibold">{pqcGroups.map((g: any) => g.name).join(', ')}</span>.
                  {t('pages:ssllabs.report.quantumSafeProtects')}
                </p>
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-sm text-start">
                <thead className="text-muted-foreground border-b border-border">
                  <tr><th>{t('pages:ssllabs.report.name')}</th><th>{t('pages:ssllabs.report.bits')}</th><th>{t('pages:ssllabs.report.type')}</th></tr>
                </thead>
                <tbody>
                  {namedGroups.map((g: any, i: number) => (
                    <tr key={i} className="border-b border-border/50 last:border-0">
                      <td className="py-1 font-mono text-xs">{g.name}</td>
                      <td className="text-muted-foreground">{g.bits}</td>
                      <td><Badge variant={g.namedGroupType === 'PQC' ? 'success' : 'default'} size="sm">{g.namedGroupType || 'ECDHE'}</Badge></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )
      })()}

      {/* Vulnerabilities */}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.vulnerabilities')}</h4>
        <div className="grid grid-cols-2 gap-2 text-sm">
          {/* Boolean fields: true = vulnerable */}
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.heartbleed')}</span>{boolVulnBadge(details.heartbleed, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.heartbeat')}</span>{boolVulnBadge(details.heartbeat, t('pages:ssllabs.report.yes'), t('pages:ssllabs.report.no'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.poodleSsl')}</span>{boolVulnBadge(details.poodle, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.beast')}</span>{boolVulnBadge(details.vulnBeast, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.freak')}</span>{boolVulnBadge(details.freak, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.logjam')}</span>{boolVulnBadge(details.logjam, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.drown')}</span>{boolVulnBadge(details.drownVulnerable, t('pages:ssllabs.report.vulnerable'), t('pages:ssllabs.report.notVulnerable'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.rc4')}</span>{boolVulnBadge(details.supportsRc4, t('pages:ssllabs.report.yes'), t('pages:ssllabs.report.no'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.rc4Modern')}</span>{boolVulnBadge(details.rc4WithModern, t('pages:ssllabs.report.yes'), t('pages:ssllabs.report.no'))}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.fallbackScsv')}</span>{boolSafeBadge(details.fallbackScsv, t('pages:ssllabs.report.supported'), t('pages:ssllabs.report.notSupported'))}</div>

          {/* Integer fields with specific value mappings */}
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.poodleTls')}</span>{intVulnBadge(details.poodleTls, {
            [-3]: { text: t('pages:ssllabs.report.timeout'), variant: 'warning' },
            [-2]: { text: t('pages:ssllabs.report.tlsNotSupported'), variant: 'default' },
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.opensslCcs')}</span>{intVulnBadge(details.openSslCcs, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.possiblyVulnerable'), variant: 'warning' },
            [3]: { text: t('pages:ssllabs.report.vulnerableExploitable'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.luckyMinus20')}</span>{intVulnBadge(details.openSSLLuckyMinus20, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.vulnerableInsecure'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.ticketbleed')}</span>{intVulnBadge(details.ticketbleed, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
            [3]: { text: t('pages:ssllabs.report.similarBug'), variant: 'warning' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.robot')}</span>{intVulnBadge(details.bleichenbacher, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.vulnerableWeak'), variant: 'error' },
            [3]: { text: t('pages:ssllabs.report.vulnerableStrong'), variant: 'error' },
            [4]: { text: t('pages:ssllabs.report.inconsistent'), variant: 'warning' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.zombiePoodle')}</span>{intVulnBadge(details.zombiePoodle, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [2]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
            [3]: { text: t('pages:ssllabs.report.vulnerableExploitable'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.goldenDoodle')}</span>{intVulnBadge(details.goldenDoodle, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [4]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
            [5]: { text: t('pages:ssllabs.report.vulnerableExploitable'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.sleepingPoodle')}</span>{intVulnBadge(details.sleepingPoodle, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [10]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
            [11]: { text: t('pages:ssllabs.report.vulnerableExploitable'), variant: 'error' },
          })}</div>
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.zeroLength')}</span>{intVulnBadge(details.zeroLengthPaddingOracle, {
            [-1]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [0]: { text: t('pages:ssllabs.report.unknown'), variant: 'default' },
            [1]: { text: t('pages:ssllabs.report.notVulnerable'), variant: 'success' },
            [6]: { text: t('pages:ssllabs.report.vulnerable'), variant: 'error' },
            [7]: { text: t('pages:ssllabs.report.vulnerableExploitable'), variant: 'error' },
          })}</div>

          {/* Bitmask field */}
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.forwardSecrecy')}</span>{forwardSecrecyBadge(details.forwardSecrecy, t)}</div>

          {/* 0-RTT (TLS 1.3 only) */}
          <div className="flex items-center justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.vulnNames.zeroRtt')}</span>{intVulnBadge(details.zeroRTTEnabled, {
            [-2]: { text: t('pages:ssllabs.report.testFailed'), variant: 'warning' },
            [-1]: { text: t('pages:ssllabs.report.notPerformed'), variant: 'default' },
            [0]: { text: t('pages:ssllabs.report.notEnabled'), variant: 'success' },
            [1]: { text: t('pages:ssllabs.report.enabled'), variant: 'error' },
          })}</div>
        </div>
      </div>

      {/* SNI & Chain Info */}
      {(details.sniRequired != null || certChains.length > 0) && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.serverConfiguration')}</h4>
          <div className="grid grid-cols-2 gap-2 text-sm">
            {details.sniRequired != null && (
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">{t('pages:ssllabs.report.sniRequired')}</span>
                <Badge variant={details.sniRequired ? 'info' : 'success'} size="sm">
                  <span className="inline-flex items-center gap-1">
                    {details.sniRequired ? <AlertTriangle className="h-3 w-3" /> : <CheckCircle2 className="h-3 w-3" />}
                    {details.sniRequired ? t('pages:ssllabs.report.sniRequiredYes') : t('pages:ssllabs.report.sniRequiredNo')}
                  </span>
                </Badge>
              </div>
            )}
            {details.noSniSuites && details.noSniSuites.list && details.noSniSuites.list.length > 0 && (
              <div className="flex items-center justify-between">
                <span className="text-muted-foreground">{t('pages:ssllabs.report.noSniSuites')}</span>
                <Badge variant="warning" size="sm">{t('pages:ssllabs.report.suitesWithoutSni', { count: details.noSniSuites.list.length })}</Badge>
              </div>
            )}
          </div>

          {/* Chain issues */}
          {certChains.length > 0 && (
            <div className="border-t border-border pt-3 space-y-2">
              <p className="text-xs text-muted-foreground uppercase tracking-wider">{t('pages:ssllabs.report.chainIssues')}</p>
              {certChains.map((chain: any, ci: number) => {
                const chainIssues = chain.issues || 0
                const hasIssues = chainIssues > 0
                const noSni = chain.noSni
                return (
                  <div key={ci} className="text-xs space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="text-muted-foreground">{noSni ? t('pages:ssllabs.report.chainNoSni', { n: ci + 1 }) : t('pages:ssllabs.report.chainLabel', { n: ci + 1 })}:</span>
                      {hasIssues ? (
                        <div className="flex flex-wrap gap-1">
                          {chainIssues & 2 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.incompleteChain')}</Badge>}
                          {chainIssues & 4 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.unrelatedCerts')}</Badge>}
                          {chainIssues & 8 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.incorrectOrder')}</Badge>}
                          {chainIssues & 16 && <Badge variant="default" size="sm">{t('pages:ssllabs.report.selfSignedRoot')}</Badge>}
                          {chainIssues & 32 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.couldNotValidate')}</Badge>}
                        </div>
                      ) : (
                        <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.noIssues')}</span></Badge>
                      )}
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </div>
      )}

      {/* Certificate Chain — matching certs only */}
      {(() => {
        const matchingCerts = certs.filter((c: any) => !(c.issues & 8))
        const mismatchedCerts = certs.filter((c: any) => !!(c.issues & 8))
        const renderCert = (cert: any, i: number) => (
          <div key={cert.id || i} className="border border-border rounded-lg p-3 space-y-2">
            <div className="flex items-start justify-between">
              <div>
                <p className="text-sm font-semibold text-secondary-foreground">{cert.subject}</p>
                <p className="text-xs text-muted-foreground">{t('pages:ssllabs.report.issuer', { issuer: cert.issuerSubject })}</p>
              </div>
              <div className="flex flex-wrap gap-1 justify-end">
                {cert.validationType === 'E' && <Badge variant="info" size="sm">EV</Badge>}
                {cert.sct && <span title={t('pages:ssllabs.report.sctTitle')}><Badge variant="success" size="sm">SCT</Badge></span>}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs text-muted-foreground">
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.keyLine')}</span> {t('pages:ssllabs.report.keyDetail', { alg: cert.keyAlg, size: cert.keySize, strength: cert.keyStrength })}</div>
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.signature')}</span> {cert.sigAlg}</div>
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.notBefore')}</span> {cert.notBefore ? formatDateTime(new Date(cert.notBefore).toISOString()) : '-'}</div>
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.notAfter')}</span> {cert.notAfter ? formatDateTime(new Date(cert.notAfter).toISOString()) : '-'}</div>
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.serial')}</span> <span className="font-mono">{cert.serialNumber}</span></div>
              <div><span className="text-muted-foreground">{t('pages:ssllabs.report.sha256')}</span> <span className="font-mono text-[10px]">{cert.sha256Hash?.substring(0, 24)}...</span></div>
              {cert.revocationStatus != null && (
                <div><span className="text-muted-foreground">{t('pages:ssllabs.report.revocation')}</span> {intVulnBadge(cert.revocationStatus, {
                  [0]: { text: t('pages:ssllabs.report.notChecked'), variant: 'default' },
                  [1]: { text: t('pages:ssllabs.report.revoked'), variant: 'error' },
                  [2]: { text: t('pages:ssllabs.report.notRevoked'), variant: 'success' },
                  [3]: { text: t('pages:ssllabs.report.checkError'), variant: 'warning' },
                  [4]: { text: t('pages:ssllabs.report.noRevocationInfo'), variant: 'default' },
                  [5]: { text: t('pages:ssllabs.report.internalError'), variant: 'warning' },
                })}</div>
              )}
              {cert.issues && cert.issues > 0 && (
                <div className="col-span-2 flex flex-wrap gap-1">
                  {cert.issues & 1 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.noChainOfTrust')}</Badge>}
                  {cert.issues & 2 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.notYetValid')}</Badge>}
                  {cert.issues & 4 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.expired')}</Badge>}
                  {cert.issues & 8 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.hostnameMismatch')}</Badge>}
                  {cert.issues & 16 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.revoked')}</Badge>}
                  {cert.issues & 32 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.badCommonName')}</Badge>}
                  {cert.issues & 64 && <Badge variant="warning" size="sm">{t('pages:ssllabs.report.selfSigned')}</Badge>}
                  {cert.issues & 128 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.blacklisted')}</Badge>}
                  {cert.issues & 256 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.insecureSignature')}</Badge>}
                  {cert.issues & 512 && <Badge variant="error" size="sm">{t('pages:ssllabs.report.insecureKey')}</Badge>}
                </div>
              )}
            </div>
            {cert.altNames && cert.altNames.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {cert.altNames.map((name: string, j: number) => (
                  <Badge key={j} variant="default" size="sm">{name}</Badge>
                ))}
              </div>
            )}
            {/* Trust paths */}
            {certChains.map((chain: any, ci: number) => {
              const trustPaths = chain.trustPaths || []
              const relevantTrust = trustPaths.filter((tp: any) => tp.certIds?.[0] === cert.id)
              if (relevantTrust.length === 0) return null
              return (
                <div key={ci} className="flex flex-wrap gap-2">
                  {relevantTrust.flatMap((tp: any, ti: number) =>
                    (tp.trust || []).map((tr: any, tri: number) => (
                      <Badge key={`${ci}-${ti}-${tri}`} variant={tr.isTrusted ? 'success' : 'error'} size="sm">
                        {tr.rootStore}: {tr.isTrusted ? t('pages:ssllabs.report.trusted') : t('pages:ssllabs.report.notTrusted')}
                      </Badge>
                    ))
                  )}
                </div>
              )
            })}
          </div>
        )
        return (
          <>
            {matchingCerts.length > 0 && (
              <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
                <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.certificateChain')}</h4>
                <div className="space-y-4">
                  {matchingCerts.map((cert: any, i: number) => renderCert(cert, i))}
                </div>
              </div>
            )}
            {mismatchedCerts.length > 0 && (
              <div className="rounded-lg border bg-card p-6 shadow-sm space-y-3 border-amber-500/30">
                <div className="flex items-center gap-2">
                  <AlertTriangle className="h-5 w-5 text-amber-400" />
                  <h4 className="text-sm font-semibold uppercase tracking-wider text-amber-400">{t('pages:ssllabs.report.nonSniTitle')}</h4>
                </div>
                <p className="text-xs text-amber-400/70">
                  {t('pages:ssllabs.report.nonSniHelp', { host })}
                </p>
                <div className="space-y-4">
                  {mismatchedCerts.map((cert: any, i: number) => renderCert(cert, i))}
                </div>
              </div>
            )}
          </>
        )
      })()}

      {/* Certificate Transparency */}
      {details.hasSct != null && details.hasSct > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.sctSection')}</h4>
          <p className="text-xs text-muted-foreground">{t('pages:ssllabs.report.sctHelp')}</p>
          <div className="flex flex-wrap gap-2">
            {details.hasSct & 1 && <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.sctEmbedded')}</span></Badge>}
            {details.hasSct & 2 && <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.sctOcsp')}</span></Badge>}
            {details.hasSct & 4 && <Badge variant="success" size="sm"><span className="inline-flex items-center gap-1"><CheckCircle2 className="h-3 w-3" />{t('pages:ssllabs.report.sctExtension')}</span></Badge>}
          </div>
        </div>
      )}

      {/* HSTS */}
      {hsts && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.hsts')}</h4>
          <div className="space-y-2 text-sm">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">{t('pages:ssllabs.report.status')}</span>
              <Badge variant={hsts.status === 'present' ? 'success' : hsts.status === 'invalid' || hsts.status === 'disabled' ? 'error' : 'warning'} size="sm">{hsts.status}</Badge>
            </div>
            {hsts.maxAge && <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.maxAge')}</span><span>{hsts.maxAge}s</span></div>}
            <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.includeSubdomains')}</span>{hsts.includeSubDomains === undefined || hsts.includeSubDomains === null ? <span className="text-muted-foreground">-</span> : <Badge variant={hsts.includeSubDomains ? 'success' : 'default'} size="sm">{hsts.includeSubDomains ? t('pages:ssllabs.report.yes') : t('pages:ssllabs.report.no')}</Badge>}</div>
            <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.preload')}</span>{hsts.preload === undefined || hsts.preload === null ? <span className="text-muted-foreground">-</span> : <Badge variant={hsts.preload ? 'success' : 'default'} size="sm">{hsts.preload ? t('pages:ssllabs.report.yes') : t('pages:ssllabs.report.no')}</Badge>}</div>
            {hsts.header && <div className="text-xs font-mono text-muted-foreground mt-2">{hsts.header}</div>}
            {hsts.error && <p className="text-xs text-red-400">{hsts.error}</p>}
          </div>
        </div>
      )}

      {/* HPKP */}
      {hpkp && hpkp.status !== 'absent' && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.hpkp')}</h4>
          <div className="space-y-2 text-sm">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">{t('pages:ssllabs.report.status')}</span>
              <Badge variant={hpkp.status === 'valid' ? 'success' : hpkp.status === 'invalid' || hpkp.status === 'forbidden' ? 'error' : 'warning'} size="sm">{hpkp.status}</Badge>
            </div>
            {hpkp.maxAge != null && <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.maxAge')}</span><span>{hpkp.maxAge}s</span></div>}
            {hpkp.includeSubDomains != null && <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.includeSubdomains')}</span><Badge variant={hpkp.includeSubDomains ? 'success' : 'default'} size="sm">{hpkp.includeSubDomains ? t('pages:ssllabs.report.yes') : t('pages:ssllabs.report.no')}</Badge></div>}
            {hpkp.reportUri && <div className="flex justify-between"><span className="text-muted-foreground">{t('pages:ssllabs.report.reportUri')}</span><span className="text-xs font-mono text-secondary-foreground">{hpkp.reportUri}</span></div>}
            {hpkp.error && <p className="text-xs text-red-400">{hpkp.error}</p>}
            {hpkp.header && <div className="text-xs font-mono text-muted-foreground mt-2">{hpkp.header}</div>}
          </div>
        </div>
      )}

      {/* Client Simulations */}
      {sims.length > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.clientSimulations')}</h4>
          <div className="overflow-x-auto max-h-96">
            <table className="w-full text-xs text-start">
              <thead className="text-muted-foreground border-b border-border sticky top-0 bg-card">
                <tr>
                  <th>{t('pages:ssllabs.report.client')}</th>
                  <th>{t('pages:ssllabs.report.platform')}</th>
                  <th>{t('pages:ssllabs.report.version')}</th>
                  <th>{t('pages:ssllabs.report.result')}</th>
                </tr>
              </thead>
              <tbody>
                {sims.map((sim: any, i: number) => {
                  const c = sim.client || {}
                  const ok = sim.errorCode === 0
                  return (
                    <tr key={i} className="border-b border-border/50 last:border-0">
                      <td className="py-1">
                        {c.name}
                        {c.isReference && <span className="text-amber-400 ms-1" title={t('pages:ssllabs.report.referenceClient')}>*</span>}
                      </td>
                      <td className="text-muted-foreground">{c.platform || '-'}</td>
                      <td className="text-muted-foreground">{c.version}</td>
                      <td>
                        {ok ? (
                          <span className="text-green-400 flex items-center gap-1">
                            <CheckCircle2 className="h-3 w-3" />
                            {sim.suiteName || 'OK'}
                          </span>
                        ) : (
                          <span className="text-red-400 flex items-center gap-1">
                            <XCircle className="h-3 w-3" />
                            {sim.errorMessage || t('pages:ssllabs.report.errorCode', { code: sim.errorCode })}
                          </span>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* HTTP Transaction */}
      {httpTransactions.length > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted-foreground">{t('pages:ssllabs.report.httpTransaction')}</h4>
          {httpTransactions.map((txn: any, i: number) => (
            <div key={i} className="space-y-2">
              <div className="text-xs">
                {txn.requestUrl && <p className="text-muted-foreground font-mono">{txn.requestUrl}</p>}
                <p className="text-secondary-foreground font-mono">{txn.requestLine}</p>
                <p className={`font-mono ${txn.statusCode && txn.statusCode >= 400 ? 'text-red-400' : 'text-green-400'}`}>{txn.responseLine}</p>
              </div>
              {txn.responseHeaders && txn.responseHeaders.length > 0 && (
                <div className="text-xs space-y-1">
                  <p className="text-muted-foreground uppercase tracking-wider">{t('pages:ssllabs.report.responseHeaders')}</p>
                  <div className="font-mono text-muted-foreground space-y-0.5 max-h-48 overflow-y-auto">
                    {txn.responseHeaders.map((h: any, j: number) => (
                      <div key={j}><span className="text-muted-foreground">{h.name}:</span> {h.value}</div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          ))}
          {httpTransactions.some((txn: any) => txn.fragileServer) && (
            <p className="text-xs text-amber-400">{t('pages:ssllabs.report.fragile')}</p>
          )}
        </div>
      )}
    </div>
  )
}
