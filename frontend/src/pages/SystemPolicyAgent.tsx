import { useCallback, useEffect, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Shield,
  RefreshCw,
  Activity,
  Box,
  HeartPulse,
  Database,
  FileCheck,
  ScrollText,
  ScanSearch,
  type LucideIcon,
} from 'lucide-react'
import { policyAgentDebug, getErrorDetail } from '../services/api'
import { useNotifications } from '../contexts/NotificationContext'
import { Badge } from '../components/ui'
import XdpGuardCard from '../components/XdpGuardCard'

const AUTO_REFRESH_MS = 5000

interface XnapStats {
  conns_accepted?: number
  conns_open?: number
  accept_errors?: number
  tls_errors?: number
  protocol_errors?: number
  notify_errors?: number
  requests?: number
  requests_open?: number
  taps?: number
  taps_open?: number
  taps_skipped?: number
  oversize_verdicts?: number
}

interface ReloadStats {
  reloads?: number
  errors?: number
  running_sha256?: string | null
  pending_bad_sha256?: string | null
  last_error?: string | null
  last_error_at?: number | null
}

interface EventStats {
  enabled?: boolean
  written?: number
  dropped?: number
  write_errors?: number
}

interface TapStats {
  sinks?: number
  ended?: number
  aborted?: number
  truncated?: number
  unsupported?: number
  decode_errors?: number
  pii_scanned?: number
  leak_hits?: number
  held_leak_hits?: number
  held_leak_denies?: number
}

interface AgentStats {
  reloads?: ReloadStats
  events?: EventStats
  response_taps?: TapStats
  agent?: string
  agent_id?: string
  bundle_version?: number | null
  boot_id?: string
  uptime_secs?: number
  control_pushers?: number
  bans?: { ips?: number; ja4s?: number; keys?: number }
  rate_limit_keys?: number
  shared_state?: Record<string, unknown> | null
  xnap?: XnapStats | null
  bundle?: Record<string, number>
  health_checks?: { total?: number; up?: number; down?: number }
}

interface Overview {
  available: boolean
  error?: string | null
  stats: AgentStats | null
  health: Record<string, { up?: boolean; consec_fail?: number; last_error?: string | null }> | null
  state: Record<string, unknown> | null
}

function formatUptime(seconds: number | undefined): string {
  if (seconds == null) return '-'
  const d = Math.floor(seconds / 86400)
  const h = Math.floor((seconds % 86400) / 3600)
  const m = Math.floor((seconds % 3600) / 60)
  const s = seconds % 60
  if (d > 0) return `${d}d ${String(h).padStart(2, '0')}h ${String(m).padStart(2, '0')}m`
  if (h > 0) return `${h}h ${String(m).padStart(2, '0')}m`
  if (m > 0) return `${m}m ${s}s`
  return `${s}s`
}

function shortSha(sha: string | null | undefined): string {
  return sha ? `${sha.slice(0, 12)}…` : '-'
}

function StatGrid({ items }: { items: Array<{ label: string; value: string | number; warn?: boolean }> }) {
  return (
    <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3">
      {items.map((item) => (
        <div key={item.label} className="rounded-md border border-border/60 bg-background/40 px-3 py-2">
          <div className="text-xs text-muted-foreground">{item.label}</div>
          <div className={`mt-0.5 text-sm font-semibold tabular-nums ${item.warn ? 'text-amber-400' : ''}`}>
            {item.value}
          </div>
        </div>
      ))}
    </div>
  )
}

function Card({
  title,
  icon: Icon,
  children,
  badge,
}: {
  title: string
  icon: LucideIcon
  children: ReactNode
  badge?: ReactNode
}) {
  return (
    <div className="rounded-lg border border-border bg-card shadow-sm p-4 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-secondary-foreground flex items-center gap-2">
          <Icon className="h-4 w-4 text-primary" /> {title}
        </h3>
        {badge}
      </div>
      {children}
    </div>
  )
}

export default function SystemPolicyAgent() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [data, setData] = useState<Overview | null>(null)
  const [loading, setLoading] = useState(true)
  const [autoRefresh, setAutoRefresh] = useState(true)

  const load = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true)
    try {
      const res = await policyAgentDebug.overview()
      setData(res.data)
    } catch (err) {
      if (!quiet) {
        addNotification({
          type: 'error',
          title: t('pages:systemPolicyAgent.title'),
          message: getErrorDetail(err, t('common:errors.loadFailed')),
        })
      }
      setData({ available: false, error: getErrorDetail(err), stats: null, health: null, state: null })
    } finally {
      if (!quiet) setLoading(false)
    }
  }, [addNotification, t])

  useEffect(() => {
    load()
  }, [load])

  useEffect(() => {
    if (!autoRefresh) return
    const id = setInterval(() => load(true), AUTO_REFRESH_MS)
    return () => clearInterval(id)
  }, [autoRefresh, load])

  const stats = data?.stats
  const xnap = stats?.xnap
  const bans = stats?.bans
  const reloads = stats?.reloads
  const events = stats?.events
  const taps = stats?.response_taps

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Shield className="h-5 w-5 text-primary" /> {t('pages:systemPolicyAgent.title')}
        </h2>
        <div className="flex items-center gap-3">
          <label className="flex items-center gap-2 text-sm text-muted-foreground cursor-pointer">
            <input
              type="checkbox"
              className="rounded border-border"
              checked={autoRefresh}
              onChange={(e) => setAutoRefresh(e.target.checked)}
            />
            {t('pages:systemPolicyAgent.autoRefresh')}
          </label>
          <button onClick={() => load()} className="btn-secondary text-sm inline-flex items-center gap-1.5" disabled={loading}>
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
            {loading ? t('common:actions.loading') : t('common:actions.refresh')}
          </button>
        </div>
      </div>

      <p className="text-sm text-muted-foreground">{t('pages:systemPolicyAgent.description')}</p>

      {loading && !data ? (
        <p>{t('common:actions.loading')}</p>
      ) : !data?.available ? (
        <div className="rounded-lg border shadow-sm p-4 border-amber-800/50 bg-amber-900/10">
          <p className="text-sm text-amber-300">
            {t('pages:systemPolicyAgent.unavailable')}
            {data?.error ? `: ${data.error}` : ''}
          </p>
        </div>
      ) : (
        <>
          <Card
            title={t('pages:systemPolicyAgent.overview')}
            icon={Shield}
            badge={
              <Badge variant="success">{t('pages:systemPolicyAgent.online')}</Badge>
            }
          >
            <StatGrid
              items={[
                { label: t('pages:systemPolicyAgent.bundleVersion'), value: stats?.bundle_version ?? '-' },
                { label: t('pages:systemPolicyAgent.uptime'), value: formatUptime(stats?.uptime_secs) },
                { label: t('pages:systemPolicyAgent.controlPushers'), value: stats?.control_pushers ?? 0 },
                { label: t('pages:systemPolicyAgent.rateLimitKeys'), value: stats?.rate_limit_keys ?? 0 },
                { label: t('pages:systemPolicyAgent.banIps'), value: bans?.ips ?? 0 },
                { label: t('pages:systemPolicyAgent.banJa4s'), value: bans?.ja4s ?? 0 },
                { label: t('pages:systemPolicyAgent.banKeys'), value: bans?.keys ?? 0 },
                {
                  label: t('pages:systemPolicyAgent.bootId'),
                  value: stats?.boot_id ? `${stats.boot_id.slice(0, 12)}…` : '-',
                },
              ]}
            />
            {stats?.boot_id && (
              <p className="text-xs text-muted-foreground font-mono break-all">{stats.boot_id}</p>
            )}
          </Card>

          <Card title={t('pages:systemPolicyAgent.xnapStats')} icon={Activity}>
            {!xnap ? (
              <p className="text-sm text-muted-foreground">{t('pages:systemPolicyAgent.xnapPending')}</p>
            ) : (
              <StatGrid
                items={[
                  { label: t('pages:systemPolicyAgent.connsOpen'), value: xnap.conns_open ?? 0 },
                  { label: t('pages:systemPolicyAgent.connsAccepted'), value: xnap.conns_accepted ?? 0 },
                  { label: t('pages:systemPolicyAgent.requestsOpen'), value: xnap.requests_open ?? 0 },
                  { label: t('pages:systemPolicyAgent.requests'), value: xnap.requests ?? 0 },
                  { label: t('pages:systemPolicyAgent.tapsOpen'), value: xnap.taps_open ?? 0 },
                  { label: t('pages:systemPolicyAgent.taps'), value: xnap.taps ?? 0 },
                  {
                    label: t('pages:systemPolicyAgent.tapsSkipped'),
                    value: xnap.taps_skipped ?? 0,
                    warn: (xnap.taps_skipped ?? 0) > 0,
                  },
                  {
                    label: t('pages:systemPolicyAgent.oversizeVerdicts'),
                    value: xnap.oversize_verdicts ?? 0,
                    warn: (xnap.oversize_verdicts ?? 0) > 0,
                  },
                  {
                    label: t('pages:systemPolicyAgent.acceptErrors'),
                    value: xnap.accept_errors ?? 0,
                    warn: (xnap.accept_errors ?? 0) > 0,
                  },
                  {
                    label: t('pages:systemPolicyAgent.protocolErrors'),
                    value: xnap.protocol_errors ?? 0,
                    warn: (xnap.protocol_errors ?? 0) > 0,
                  },
                  {
                    label: t('pages:systemPolicyAgent.notifyErrors'),
                    value: xnap.notify_errors ?? 0,
                    warn: (xnap.notify_errors ?? 0) > 0,
                  },
                  {
                    label: t('pages:systemPolicyAgent.tlsErrors'),
                    value: xnap.tls_errors ?? 0,
                    warn: (xnap.tls_errors ?? 0) > 0,
                  },
                ]}
              />
            )}
          </Card>

          {reloads && (
            <Card
              title={t('pages:systemPolicyAgent.reloads')}
              icon={FileCheck}
              badge={
                reloads.pending_bad_sha256 ? (
                  <Badge variant="error">{t('pages:systemPolicyAgent.reloadErrors')}</Badge>
                ) : undefined
              }
            >
              <StatGrid
                items={[
                  { label: t('pages:systemPolicyAgent.reloadsOk'), value: reloads.reloads ?? 0 },
                  {
                    label: t('pages:systemPolicyAgent.reloadErrors'),
                    value: reloads.errors ?? 0,
                    warn: (reloads.errors ?? 0) > 0,
                  },
                  { label: t('pages:systemPolicyAgent.runningSha'), value: shortSha(reloads.running_sha256) },
                  {
                    label: t('pages:systemPolicyAgent.pendingBadSha'),
                    value: shortSha(reloads.pending_bad_sha256),
                    warn: !!reloads.pending_bad_sha256,
                  },
                ]}
              />
              {reloads.pending_bad_sha256 && (
                <p className="text-sm text-amber-300">{t('pages:systemPolicyAgent.reloadFailedHint')}</p>
              )}
              {reloads.last_error && (
                <p className="text-xs font-mono text-muted-foreground break-all">
                  {t('pages:systemPolicyAgent.lastReloadError')}: {reloads.last_error}
                </p>
              )}
            </Card>
          )}

          {(events || taps) && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {events && (
                <Card title={t('pages:systemPolicyAgent.events')} icon={ScrollText}>
                  {events.enabled === false ? (
                    <p className="text-sm text-muted-foreground">{t('pages:systemPolicyAgent.eventsDisabled')}</p>
                  ) : (
                    <StatGrid
                      items={[
                        { label: t('pages:systemPolicyAgent.eventsWritten'), value: events.written ?? 0 },
                        {
                          label: t('pages:systemPolicyAgent.eventsDropped'),
                          value: events.dropped ?? 0,
                          warn: (events.dropped ?? 0) > 0,
                        },
                        {
                          label: t('pages:systemPolicyAgent.eventsWriteErrors'),
                          value: events.write_errors ?? 0,
                          warn: (events.write_errors ?? 0) > 0,
                        },
                      ]}
                    />
                  )}
                </Card>
              )}
              {taps && (
                <Card title={t('pages:systemPolicyAgent.responseTaps')} icon={ScanSearch}>
                  <StatGrid
                    items={[
                      { label: t('pages:systemPolicyAgent.tapSinks'), value: taps.sinks ?? 0 },
                      { label: t('pages:systemPolicyAgent.tapEnded'), value: taps.ended ?? 0 },
                      { label: t('pages:systemPolicyAgent.tapAborted'), value: taps.aborted ?? 0 },
                      { label: t('pages:systemPolicyAgent.tapTruncated'), value: taps.truncated ?? 0 },
                      {
                        label: t('pages:systemPolicyAgent.tapUnsupported'),
                        value: taps.unsupported ?? 0,
                        warn: (taps.unsupported ?? 0) > 0,
                      },
                      {
                        label: t('pages:systemPolicyAgent.tapDecodeErrors'),
                        value: taps.decode_errors ?? 0,
                        warn: (taps.decode_errors ?? 0) > 0,
                      },
                      { label: t('pages:systemPolicyAgent.tapPiiScanned'), value: taps.pii_scanned ?? 0 },
                      { label: t('pages:systemPolicyAgent.tapLeakHits'), value: taps.leak_hits ?? 0 },
                      { label: t('pages:systemPolicyAgent.heldLeakHits'), value: taps.held_leak_hits ?? 0 },
                      { label: t('pages:systemPolicyAgent.heldLeakDenies'), value: taps.held_leak_denies ?? 0 },
                    ]}
                  />
                </Card>
              )}
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <Card title={t('pages:systemPolicyAgent.bundle')} icon={Box}>
              <StatGrid
                items={[
                  { label: t('pages:systemPolicyAgent.securityRules'), value: stats?.bundle?.security_rules ?? 0 },
                  { label: t('pages:systemPolicyAgent.rateLimits'), value: stats?.bundle?.rate_limits ?? 0 },
                  { label: t('pages:systemPolicyAgent.wafProfiles'), value: stats?.bundle?.waf_profiles ?? 0 },
                  { label: t('pages:systemPolicyAgent.lists'), value: stats?.bundle?.lists ?? 0 },
                  { label: t('pages:systemPolicyAgent.healthChecks'), value: stats?.bundle?.health_checks ?? 0 },
                  { label: t('pages:systemPolicyAgent.cspPolicies'), value: stats?.bundle?.csp_policies ?? 0 },
                ]}
              />
            </Card>

            <Card title={t('pages:systemPolicyAgent.activeChecks')} icon={HeartPulse}>
              <StatGrid
                items={[
                  { label: t('pages:systemPolicyAgent.checksTotal'), value: stats?.health_checks?.total ?? 0 },
                  { label: t('pages:systemPolicyAgent.checksUp'), value: stats?.health_checks?.up ?? 0 },
                  {
                    label: t('pages:systemPolicyAgent.checksDown'),
                    value: stats?.health_checks?.down ?? 0,
                    warn: (stats?.health_checks?.down ?? 0) > 0,
                  },
                ]}
              />
              {data.health && Object.keys(data.health).length > 0 && (
                <div className="mt-2 overflow-x-auto">
                  <table className="w-full text-xs text-start">
                    <thead className="text-muted-foreground border-b border-border">
                      <tr>
                        <th className="py-1 pe-2">{t('pages:systemPolicyAgent.server')}</th>
                        <th className="py-1 pe-2">{t('pages:systemPolicyAgent.status')}</th>
                        <th className="py-1 pe-2">{t('pages:systemPolicyAgent.failStreak')}</th>
                        <th className="py-1">{t('pages:systemPolicyAgent.lastError')}</th>
                      </tr>
                    </thead>
                    <tbody>
                      {Object.entries(data.health).map(([name, h]) => (
                        <tr key={name} className="border-b border-border/40">
                          <td className="py-1.5 pe-2 font-mono">{name}</td>
                          <td className="py-1.5 pe-2">
                            <Badge variant={h.up ? 'success' : 'error'}>
                              {h.up ? t('pages:systemPolicyAgent.up') : t('pages:systemPolicyAgent.down')}
                            </Badge>
                          </td>
                          <td className="py-1.5 pe-2 tabular-nums">{h.consec_fail ?? 0}</td>
                          <td className="py-1.5 text-muted-foreground truncate max-w-[16rem]">
                            {h.last_error || '-'}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </Card>
          </div>

          <XdpGuardCard />

          {data.state && (
            <Card title={t('pages:systemPolicyAgent.sharedState')} icon={Database}>
              <pre className="text-xs font-mono text-muted-foreground overflow-x-auto whitespace-pre-wrap break-all">
                {JSON.stringify(data.state, null, 2)}
              </pre>
            </Card>
          )}

          <p className="text-xs text-muted-foreground">
            {t('pages:systemPolicyAgent.tablesHint')}
          </p>
        </>
      )}
    </div>
  )
}
