import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { AlertTriangle, ArrowRight, Ban, CheckCircle2, Circle, Clock, MonitorSmartphone, Send, ServerCrash } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { gatewayUrls, GatewayStatus, isExpired, Listener, McpEvent, McpIdentity, McpMetrics, McpServer, serverName, Team } from '../../lib/mcp'
import { windowParams } from '../../lib/timeWindow'
import { listeners as listenersApi, mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Tile from '../dashboard/Tile'
import { Dot, TabHeader } from '../pageProtect/layout'
import { Badge, SegmentedControl } from '../ui'
import { EVENT_ACTIONS, eventActionKey } from './eventActions'
import { CopyText } from './shared'

const TAB = '/mcp-gateway?tab='
const DAY = { seconds: 86400 }

interface Setup { teams: Team[]; servers: McpServer[]; identities: McpIdentity[]; listeners: Listener[] }

const loadSetup = async (): Promise<Setup> => {
  const [teams, servers, identities, listeners] = await Promise.all([mcp.teams.list(), mcp.servers.list(), mcp.identities.list(), listenersApi.list()])
  return { teams: teams.data, servers: servers.data, identities: identities.data, listeners: listeners.data }
}
const loadStatus = async (): Promise<GatewayStatus> => (await mcp.gateway.status()).data
const loadDay = async (): Promise<{ actions: McpMetrics; statuses: McpMetrics; blocked: { events: McpEvent[]; total: number } }> => {
  const day = windowParams(DAY)
  const [actions, statuses, blocked] = await Promise.all([
    mcp.metrics.get({ ...day, breakdown: 'action' }), mcp.metrics.get({ ...day, breakdown: 'status' }), mcp.events.list({ ...day, blocked: true, limit: 5 }),
  ])
  return { actions: actions.data, statuses: statuses.data, blocked: blocked.data }
}

/** Of all calls of the day, not of the pieces of it. */
const averageOf = ({ latency }: McpMetrics) => {
  const count = latency.reduce((sum, one) => sum + one.count, 0)
  return count ? Math.round(latency.reduce((sum, one) => sum + one.avg * one.count, 0) / count) : null
}

function GatewayState({ status }: { status: GatewayStatus }) {
  const { t } = useTranslation('pages')
  const text = (key: string) => t(`mcpGateway.overview.${key}`)
  if (!status.reachable) {
    return (
      <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm">
        <p className="font-medium text-red-400">{text('unreachable')}</p>
        <p className="mt-1 text-muted-foreground">{text('unreachableHelp')}</p>
        {status.error && <code dir="ltr" className="mt-1 block text-xs [overflow-wrap:anywhere]">{status.error}</code>}
      </div>
    )
  }
  if (status.config_rejected) {
    return (
      <div role="alert" className="rounded-lg border border-red-500/40 bg-red-500/10 px-4 py-3 text-sm">
        <p className="font-medium text-red-400">{text('configRejected')}</p>
        <p className="mt-1 text-muted-foreground">{text('configRejectedHelp')}</p>
        {status.config_error && <code dir="ltr" className="mt-1 block text-xs [overflow-wrap:anywhere]">{status.config_error}</code>}
      </div>
    )
  }
  return (
    <p className="flex items-center gap-2 text-sm">
      <CheckCircle2 className="h-4 w-4 text-green-400" />
      {text(status.configured ? 'running' : 'notConfigured')}
    </p>
  )
}

/** The four things without which no client gets anywhere. */
function GetStarted({ setup, urls }: { setup: Setup; urls: string[] }) {
  const { t } = useTranslation('pages')
  const steps = [
    { key: 'team', done: setup.teams.length > 0, to: `${TAB}teams` },
    { key: 'server', done: setup.servers.some((one) => one.enabled), to: `${TAB}servers` },
    { key: 'identity', done: setup.identities.some((one) => one.enabled && (one.kind !== 'pat' || !!one.pat_prefix)), to: `${TAB}identities` },
    { key: 'listener', done: urls.length > 0, to: '/listeners' },
  ]
  const next = steps.findIndex((step) => !step.done)
  if (next < 0) return null
  return (
    <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
      <h4 className="font-semibold">{t('mcpGateway.overview.start.title')}</h4>
      <p className="mt-1 text-sm text-muted-foreground">{t('mcpGateway.overview.start.help')}</p>
      <ol className="mt-4 space-y-3">
        {steps.map((step, i) => (
          <li key={step.key} className="flex items-start gap-3 text-sm">
            {step.done
              ? <CheckCircle2 aria-label={t('mcpGateway.overview.start.done')} className="mt-0.5 h-4 w-4 shrink-0 text-green-400" />
              : <Circle aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" />}
            <div className="min-w-0">
              <p className={step.done ? 'text-muted-foreground' : 'font-medium'}>{t(`mcpGateway.overview.start.${step.key}`)}</p>
              {!step.done && <p className="mt-0.5 text-xs text-muted-foreground">{t(`mcpGateway.overview.start.${step.key}Help`)}</p>}
              {i === next && (
                <Link className="mt-1 inline-flex items-center gap-1 text-primary hover:underline" to={step.to}>
                  {t(`mcpGateway.overview.start.${step.key}Open`)} <ArrowRight className="h-3.5 w-3.5 rtl:-scale-x-100" />
                </Link>
              )}
            </div>
          </li>
        ))}
      </ol>
    </section>
  )
}

type Client = 'claude' | 'json'

function Connect({ urls }: { urls: string[] }) {
  const { t } = useTranslation('pages')
  const [client, setClient] = useState<Client>('claude')
  const text = (key: string, values: Record<string, unknown> = {}) => t(`mcpGateway.overview.connect.${key}`, values)
  if (urls.length === 0) return null
  const token = `<${text('token')}>`
  const samples: Record<Client, string> = {
    claude: `claude mcp add --transport http corex ${urls[0]} --header "Authorization: Bearer ${token}"`,
    json: JSON.stringify({ mcpServers: { corex: { type: 'http', url: urls[0], headers: { Authorization: `Bearer ${token}` } } } }, null, 2),
  }
  return (
    <section className="space-y-4 rounded-lg border border-border bg-card p-5 shadow-sm">
      <div>
        <h4 className="font-semibold">{text('title')}</h4>
        <p className="mt-1 text-sm text-muted-foreground">{text('help')}</p>
      </div>
      <div className="space-y-2">
        <p className="text-sm font-medium">{text('address')}</p>
        {urls.map((url) => <CopyText key={url} text={url} label={text('address')} />)}
        <p className="text-xs text-muted-foreground">{text('addressHelp')}</p>
      </div>
      <div className="space-y-2">
        <SegmentedControl aria-label={text('client')} options={[{ value: 'claude', label: 'Claude Code' }, { value: 'json', label: text('json') }]} value={client} onChange={setClient} />
        <CopyText text={samples[client]} label={client === 'claude' ? 'Claude Code' : text('json')} />
        <p className="text-xs text-muted-foreground">
          {text('tokenHelp')} <Link className="text-primary hover:underline" to={`${TAB}identities`}>{text('toIdentities')}</Link>
        </p>
      </div>
    </section>
  )
}

/** What somebody should look at, and where. */
function Attention({ setup, status }: { setup: Setup; status: GatewayStatus | null }) {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const text = (key: string, values: Record<string, unknown> = {}) => t(`mcpGateway.overview.attention.${key}`, values)
  const nameOf = (id: number) => {
    const server = setup.servers.find((one) => one.id === id)
    return server ? serverName(server) : `#${id}`
  }
  const paused = status?.open_circuits ?? []
  const items = [
    ...paused.map((one) => ({
      key: `circuit-${one.server_id}`, to: `${TAB}servers`, title: text('paused', { name: nameOf(one.server_id) }),
      detail: text('pausedHelp', { count: one.failures, at: formatDateTime(new Date(one.open_until * 1000).toISOString()) }),
    })),
    ...setup.servers
      .filter((one) => one.enabled && (one.health_status === 'unhealthy' || one.last_error) && !paused.some(({ server_id: id }) => id === one.id))
      .map((one) => ({ key: `server-${one.id}`, to: `${TAB}servers`, title: text('server', { name: serverName(one) }), detail: one.last_error })),
    ...(status?.alerts ?? [])
      .filter((one) => one.threshold > 0 && one.recent_count >= one.threshold)
      .map((one) => ({ key: `alert-${one.event_type}`, to: `${TAB}activity&show=refused`, title: t(`mcpGateway.alertTypes.${one.event_type}`, one.event_type), detail: text('lastMinute', { count: one.recent_count }) })),
    ...setup.identities
      .filter((one) => one.enabled && isExpired(one))
      .map((one) => ({ key: `identity-${one.id}`, to: `${TAB}identities`, title: text('expired', { name: one.name }), detail: formatDateTime(one.expires_at!) })),
  ]
  if (items.length === 0) return null
  return (
    <section className="rounded-lg border border-amber-500/40 bg-card shadow-sm">
      <h4 className="flex items-center gap-2 px-4 py-3 font-semibold"><AlertTriangle className="h-4 w-4 text-amber-400" /> {text('title')}</h4>
      <ul className="divide-y divide-border border-t border-border">
        {items.map((item) => (
          <li key={item.key}>
            <Link to={item.to} className="flex items-start gap-3 px-4 py-2.5 text-sm hover:bg-muted/40">
              <span className="min-w-0 flex-1">
                <span className="font-medium">{item.title}</span>
                {item.detail && <span className="mt-0.5 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere]">{item.detail}</span>}
              </span>
              <ArrowRight aria-hidden="true" className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground rtl:-scale-x-100" />
            </Link>
          </li>
        ))}
      </ul>
    </section>
  )
}

export default function McpOverviewTab() {
  const { t } = useTranslation('pages')
  const { formatDateTime } = useDateTime()
  const setup = useLoad(loadSetup)
  const status = useLoad(loadStatus)
  const day = useLoad(loadDay)
  const shownAt = useRef(Date.now())
  usePollWhenVisible(() => {
    // It also calls at once, when all of this is loading already.
    if (Date.now() - shownAt.current > 1000) void Promise.all([setup.reload(), status.reload(), day.reload()])
  }, 30_000)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`mcpGateway.overview.${key}`, values)
  const urls = setup.data ? gatewayUrls(setup.data.listeners, window.location.hostname) : []
  const requests = day.data && Object.values(day.data.actions.totals).reduce((sum, count) => sum + count, 0)
  const average = day.data && averageOf(day.data.actions)
  const activity = `${TAB}activity&range=86400`

  return (
    <div className="space-y-6">
      {status.data && <GatewayState status={status.data} />}
      <LoadState loaded={!!setup.data} error={setup.error} onRetry={() => void setup.reload()} />
      {setup.data && <Attention setup={setup.data} status={status.data} />}
      {setup.data && <GetStarted setup={setup.data} urls={urls} />}

      <section className="space-y-3">
        <TabHeader title={text('day')} />
        {day.error && <LoadState loaded={false} error={day.error} onRetry={() => void day.reload()} />}
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          <Tile icon={Send} label={text('requests')} value={requests === null ? null : requests.toLocaleString()} to={activity} />
          <Tile icon={Ban} label={text('blocked')} value={day.data ? day.data.blocked.total.toLocaleString() : null} tone={day.data?.blocked.total ? 'text-amber-400' : undefined} to={`${activity}&show=refused`} />
          <Tile icon={ServerCrash} label={text('serverErrors')} value={day.data ? (day.data.statuses.totals.upstream_error ?? 0).toLocaleString() : null} tone={day.data?.statuses.totals.upstream_error ? 'text-red-400' : undefined} to={activity} />
          <Tile icon={Clock} label={text('average')} value={average === null ? null : `${average.toLocaleString()} ms`} to={activity} />
          <Tile icon={MonitorSmartphone} label={text('sessions')} value={status.data?.reachable ? status.data.active_sessions.toLocaleString() : null} />
        </div>
      </section>

      {!!day.data?.blocked.events.length && (
        <section className="space-y-3">
          <TabHeader title={text('recentlyBlocked')}>
            <Link className="text-sm text-primary hover:underline" to={`${activity}&show=refused`}>{text('showAll')}</Link>
          </TabHeader>
          <ul className="divide-y divide-border rounded-lg border border-border bg-card shadow-sm">
            {day.data.blocked.events.map((event) => (
              <li key={event.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-sm">
                <Badge size="sm" variant={EVENT_ACTIONS[event.action ?? ''] ?? 'default'}>{t(eventActionKey(event.action ?? ''), { defaultValue: event.action ?? '' })}</Badge>
                <code dir="ltr" className="text-xs [overflow-wrap:anywhere]">{event.tool || event.prompt || event.resource_uri || event.jsonrpc_method}</code>
                <span className="ms-auto flex flex-wrap items-center gap-x-1.5 text-xs text-muted-foreground">
                  {event.identity_name && <>{event.identity_name}<Dot /></>}{formatDateTime(event.captured_at)}
                </span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {setup.data && <Connect urls={urls} />}
    </div>
  )
}
