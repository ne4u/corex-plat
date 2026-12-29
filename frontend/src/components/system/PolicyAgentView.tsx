import { useTranslation } from 'react-i18next'
import useLoad from '../../hooks/useLoad'
import { policyAgentDebug } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import AutoRefresh from '../logging/AutoRefresh'
import { useAutoRefresh } from '../logging/useAutoRefresh'
import { formatDuration } from '../metrics/liveStatusUtils'
import { Section } from '../pageProtect/formFields'
import { TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import Stats, { Stat } from './Stats'

type Counters = Record<string, number | undefined>

interface AgentStats {
  bundle_version?: number | null
  boot_id?: string
  uptime_secs?: number
  control_pushers?: number
  rate_limit_keys?: number
  bans?: Counters
  xnap?: Counters | null
  bundle?: Counters
  health_checks?: Counters
  reloads?: { reloads?: number; errors?: number; running_sha256?: string | null; pending_bad_sha256?: string | null; last_error?: string | null }
  events?: { enabled?: boolean; written?: number; dropped?: number; write_errors?: number }
  response_taps?: Counters
}

interface Overview {
  available: boolean
  stats: AgentStats | null
  health: Record<string, { up?: boolean; consec_fail?: number; last_error?: string | null }> | null
  state: Record<string, unknown> | null
}

const load = (): Promise<Overview> => policyAgentDebug.overview().then(({ data }) => data)
const shortSha = (sha?: string | null) => (sha ? `${sha.slice(0, 12)}…` : '–')

/** What the policy agent has loaded and how it is doing. */
export default function PolicyAgentView({ onTables }: { onTables: () => void }) {
  const { t } = useTranslation('pages')
  const a = (key: string) => t(`systemPolicyAgent.${key}`)
  const { data, error, reload } = useLoad(load)
  const refresh = useAutoRefresh(reload, 5000, 'system.autoRefresh')

  /** [text, counter]; a "!" before the text is for one that should be 0. */
  const counters = (from: Counters | null | undefined, rows: [string, string][]): Stat[] => rows.map(([text, key]) => {
    const value = from?.[key] ?? 0
    return { label: a(text.replace('!', '')), value, warn: text.startsWith('!') && value > 0 }
  })

  const stats = data?.available ? data.stats : null
  const reloads = stats?.reloads
  const servers = Object.entries(data?.health ?? {})
  return (
    <div className="space-y-4">
      <TabHeader title={a('title')} description={a('description')}>
        {stats && <Badge variant="success">{a('online')}</Badge>}
        <AutoRefresh {...refresh} />
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && !data.available && <Warning>{a('unavailable')}</Warning>}
      {reloads?.pending_bad_sha256 && (
        <Warning>
          <p>{a('reloadFailedHint')}</p>
          {reloads.last_error && <p className="font-mono text-xs [overflow-wrap:anywhere]"><bdi dir="ltr">{reloads.last_error}</bdi></p>}
        </Warning>
      )}

      {stats && (
        <>
          <Section title={a('overview')} help={a('overviewHelp')}>
            <Stats
              items={[
                { label: a('uptime'), value: stats.uptime_secs == null ? '–' : formatDuration(stats.uptime_secs * 1000) },
                { label: a('controlPushers'), value: stats.control_pushers ?? 0 },
                { label: a('bootId'), value: shortSha(stats.boot_id) },
              ]}
            />
          </Section>

          <Section title={a('bundle')} help={a('bundleHelp')}>
            <Stats
              items={[
                { label: a('bundleVersion'), value: stats.bundle_version ?? '–' },
                ...counters(stats.bundle, [
                  ['securityRules', 'security_rules'], ['rateLimits', 'rate_limits'], ['wafProfiles', 'waf_profiles'],
                  ['lists', 'lists'], ['healthChecks', 'health_checks'], ['cspPolicies', 'csp_policies'],
                ]),
                ...(reloads ? [
                  { label: a('reloadsOk'), value: reloads.reloads ?? 0 },
                  { label: a('reloadErrors'), value: reloads.errors ?? 0, warn: !!reloads.errors },
                  { label: a('runningSha'), value: shortSha(reloads.running_sha256) },
                  ...(reloads.pending_bad_sha256 ? [{ label: a('pendingBadSha'), value: shortSha(reloads.pending_bad_sha256), warn: true }] : []),
                ] : []),
              ]}
            />
          </Section>

          <Section title={a('blocked')} help={a('blockedHelp')}>
            <Stats
              items={[
                ...counters(stats.bans, [['banIps', 'ips'], ['banJa4s', 'ja4s'], ['banKeys', 'keys']]),
                { label: a('rateLimitKeys'), value: stats.rate_limit_keys ?? 0 },
              ]}
            />
            <Button size="sm" variant="secondary" onClick={onTables}>{a('showTables')}</Button>
          </Section>

          <Section title={a('activeChecks')} help={a('activeChecksHelp')}>
            <Stats items={counters(stats.health_checks, [['checksTotal', 'total'], ['checksUp', 'up'], ['!checksDown', 'down']])} />
            {servers.length > 0 && (
              <TableCard>
                <thead className="border-b border-border text-muted-foreground">
                  <tr><Th className="ps-4">{a('server')}</Th><Th>{a('status')}</Th><Th>{a('failStreak')}</Th><Th>{a('lastError')}</Th></tr>
                </thead>
                <tbody>
                  {servers.map(([name, { up, consec_fail: fails, last_error: problem }]) => (
                    <tr key={name} className="border-b border-border align-top last:border-0">
                      <td className="py-2 pe-4 ps-4 font-mono [overflow-wrap:anywhere]">{name}</td>
                      <td className="py-2 pe-4"><Badge variant={up ? 'success' : 'error'}>{a(up ? 'up' : 'down')}</Badge></td>
                      <td className="py-2 pe-4 tabular-nums">{fails ?? 0}</td>
                      <td className="py-2 pe-4 text-muted-foreground [overflow-wrap:anywhere]"><bdi>{problem || '–'}</bdi></td>
                    </tr>
                  ))}
                </tbody>
              </TableCard>
            )}
          </Section>

          <Section title={a('xnapStats')} help={stats.xnap ? a('xnapHelp') : a('xnapPending')}>
            {stats.xnap && (
              <Stats
                items={counters(stats.xnap, [
                  ['requests', 'requests'], ['requestsOpen', 'requests_open'], ['connsAccepted', 'conns_accepted'], ['connsOpen', 'conns_open'],
                  ['taps', 'taps'], ['tapsOpen', 'taps_open'], ['!tapsSkipped', 'taps_skipped'], ['!oversizeVerdicts', 'oversize_verdicts'],
                  ['!acceptErrors', 'accept_errors'], ['!protocolErrors', 'protocol_errors'], ['!notifyErrors', 'notify_errors'], ['!tlsErrors', 'tls_errors'],
                ])}
              />
            )}
          </Section>

          {stats.response_taps && (
            <Section title={a('responseTaps')} help={a('responseTapsHelp')}>
              <Stats
                items={counters(stats.response_taps, [
                  ['tapSinks', 'sinks'], ['tapEnded', 'ended'], ['tapAborted', 'aborted'], ['tapTruncated', 'truncated'],
                  ['!tapUnsupported', 'unsupported'], ['!tapDecodeErrors', 'decode_errors'], ['tapPiiScanned', 'pii_scanned'],
                  ['tapLeakHits', 'leak_hits'], ['heldLeakHits', 'held_leak_hits'], ['heldLeakDenies', 'held_leak_denies'],
                ])}
              />
            </Section>
          )}

          {stats.events && (
            <Section title={a('events')} help={stats.events.enabled === false ? a('eventsDisabled') : a('eventsHelp')}>
              {stats.events.enabled !== false && (
                <Stats
                  items={[
                    { label: a('eventsWritten'), value: stats.events.written ?? 0 },
                    { label: a('eventsDropped'), value: stats.events.dropped ?? 0, warn: !!stats.events.dropped },
                    { label: a('eventsWriteErrors'), value: stats.events.write_errors ?? 0, warn: !!stats.events.write_errors },
                  ]}
                />
              )}
            </Section>
          )}

          {data?.state && (
            <details className="rounded-lg border border-border bg-card p-5 shadow-sm">
              <summary className="cursor-pointer font-semibold">{a('sharedState')}</summary>
              <pre dir="ltr" className="mt-3 max-h-96 overflow-auto font-mono text-xs text-muted-foreground">{JSON.stringify(data.state, null, 2)}</pre>
            </details>
          )}
        </>
      )}
    </div>
  )
}
