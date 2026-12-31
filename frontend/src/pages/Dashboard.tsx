import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import {
  getStats, applyConfig, previewAllConfigs, getSystemHealth, restartService, cache, metrics,
  backends, listeners, certificates, backendRules, getConfigStatus,
} from '../services/api'
import {
  hasConfiguredSite, hasHttpChallengeListener, hasWorkingHttpsListener,
} from './firstSite'
import { initialQuickSiteSession } from './quickSite'
import type { QuickSiteSession } from './quickSite'
import { useNotifications } from '../contexts/NotificationContext'
import Modal from '../components/Modal'
import QuickSiteForm from '../components/QuickSiteForm'
import SecurityOverview from '../components/dashboard/SecurityOverview'
import Tile from '../components/dashboard/Tile'
import { usePollWhenVisible } from '../hooks/usePollWhenVisible'
import { cn } from '../lib/utils'
import {
  LayoutDashboard, Server, Users, ArrowUpDown, Play, Eye, Activity, HeartPulse,
  Gauge, CheckCircle, XCircle, MinusCircle, FileText, X, RotateCw, WandSparkles,
  ChevronUp, ChevronDown, AlertTriangle, CircleX,
} from 'lucide-react'

// Platform services that can be restarted from the System Health panel,
// mapped to their health-check state. Keys match backend service names.
const RESTARTABLE_ROWS: { service: string; labelKey: string; isOk: (h: any) => boolean; visible?: (h: any) => boolean }[] = [
  { service: 'dataplane', labelKey: 'pages:dashboard.healthChecks.angieApi', isOk: (h) => !!h.angie_api?.available },
  { service: 'valkey', labelKey: 'pages:dashboard.healthChecks.valkeyRedis', isOk: (h) => !!h.valkey?.available },
  { service: 'vector', labelKey: 'pages:dashboard.healthChecks.vector', isOk: (h) => !!h.vector?.running },
  { service: 'policy-agent', labelKey: 'pages:dashboard.healthChecks.policyAgent', isOk: (h) => !!h.policy_agent?.available },
  {
    service: 'mcp-gateway-rs',
    labelKey: 'pages:dashboard.healthChecks.mcpGateway',
    isOk: (h) => !!h.mcp?.gateway?.available,
    visible: (h) => h.mcp?.enabled !== false,
  },
  // Opt-in sidecar: only shown (and only restarted in bulk) once XDP is enabled.
  {
    service: 'xdp-guard',
    labelKey: 'pages:dashboard.healthChecks.xdpGuard',
    isOk: (h) => !!h.xdp?.ok,
    visible: (h) => !!h.xdp?.enabled,
  },
]
import { Tabs } from '../components/ui'

function fmtBytes(bytes: number): string {
  if (bytes >= 1e9) return (bytes / 1e9).toFixed(2) + ' GB'
  if (bytes >= 1e6) return (bytes / 1e6).toFixed(2) + ' MB'
  if (bytes >= 1e3) return (bytes / 1e3).toFixed(2) + ' KB'
  return bytes.toFixed(0) + ' B'
}

function fmtBytesRate(bps: number): string {
  if (bps >= 1e9) return (bps / 1e9).toFixed(2) + ' GB/s'
  if (bps >= 1e6) return (bps / 1e6).toFixed(2) + ' MB/s'
  if (bps >= 1e3) return (bps / 1e3).toFixed(2) + ' KB/s'
  return bps.toFixed(0) + ' B/s'
}

type ServerRow = {
  backend: string
  server: string
  status: string
  scur: number
  rtime: number
  requests_rate: number
  bytes_in_rate: number
  bytes_out_rate: number
}
type ServerSortKey = keyof ServerRow

// Not those that Angie reports as draining, busy, checking or recovering: that is on purpose, or passes.
const DOWN = ['DOWN', 'UNAVAILABLE', 'UNHEALTHY']
const isDown = (row: ServerRow) => DOWN.includes(row.status)

type SortDir = 'asc' | 'desc'

export default function Dashboard() {
  const { t } = useTranslation(['pages', 'common'])
  const [stats, setStats] = useState<any>({})
  const [previewConfigs, setPreviewConfigs] = useState<Record<string, string>>({})
  const [activeConfigTab, setActiveConfigTab] = useState('angie.conf')
  const [loading, setLoading] = useState(false)
  const [bandwidthSaved, setBandwidthSaved] = useState<number | null>(null)
  // undefined: not asked yet, null: no answer
  const [health, setHealth] = useState<any>()
  const [serverRows, setServerRows] = useState<ServerRow[]>([])
  const [serverSortKey, setServerSortKey] = useState<ServerSortKey | null>(null)
  const [serverSortDir, setServerSortDir] = useState<SortDir>('asc')
  const [rateMetrics, setRateMetrics] = useState<{ rps: number; throughputBps: number; errorShare: number } | null>(null)
  const [restarting, setRestarting] = useState<Record<string, boolean>>({})
  const [setup, setSetup] = useState<{ backends: any[]; listeners: any[]; certs: any[]; rules: any[]; unapplied: boolean } | null>(null)
  const [quickSiteOpen, setQuickSiteOpen] = useState(false)
  const [quickSiteSession, setQuickSiteSession] = useState<QuickSiteSession>(initialQuickSiteSession)
  const { addNotification, trackTask } = useNotifications()

  const loadSetup = () => {
    Promise.all([backends.list(), listeners.list(), certificates.list(), backendRules.list(), getConfigStatus()])
      .then(([backendRes, listenerRes, certRes, ruleRes, statusRes]) => {
        setSetup({
          backends: backendRes.data || [],
          listeners: listenerRes.data || [],
          certs: certRes.data || [],
          rules: ruleRes.data || [],
          unapplied: Boolean(statusRes.data?.unapplied),
        })
      })
      .catch(() => setSetup(null))
  }

  useEffect(() => { loadSetup() }, [])

  const loadTraffic = async () => {
    getStats().then((r) => setStats(r.data)).catch(() => setStats({}))
    const to = new Date().toISOString()
    const from = new Date(Date.now() - 300 * 1000).toISOString()
    try {
      const res = await metrics.get(from, to)
      const points = res.data?.data || []
      const latest = points[points.length - 1]
      if (!latest) {
        setServerRows([])
        setRateMetrics(null)
        return
      }
      const rows: ServerRow[] = []
      for (const [backend, servers] of Object.entries(latest.servers || {})) {
        for (const [server, info] of Object.entries(servers as Record<string, any>)) {
          rows.push({
            backend,
            server,
            status: info.status ?? '',
            scur: info.scur ?? 0,
            rtime: info.rtime_ms ?? 0,
            requests_rate: info.requests_rate ?? 0,
            bytes_in_rate: info.bytes_in_rate ?? 0,
            bytes_out_rate: info.bytes_out_rate ?? 0,
          })
        }
      }
      setServerRows(rows)
      const fe = latest.frontend || {}
      setRateMetrics({
        rps: fe.requests_rate ?? 0,
        throughputBps: (fe.bytes_in_rate ?? 0) + (fe.bytes_out_rate ?? 0),
        errorShare: fe.pct_5xx ?? 0,
      })
    } catch {
      setServerRows([])
      setRateMetrics(null)
    }
  }

  const loadCache = async () => {
    const to = new Date().toISOString()
    const from = new Date(Date.now() - 86400 * 1000).toISOString()
    try {
      const res = await cache.metrics({ from, to })
      setBandwidthSaved(res.data?.summary?.total_bandwidth_saved ?? 0)
    } catch {
      setBandwidthSaved(null)
    }
  }

  usePollWhenVisible(() => {
    void loadTraffic()
    loadHealth()
  }, 30000)
  usePollWhenVisible(loadCache, 60000)

  function loadHealth() {
    getSystemHealth()
      .then((r) => setHealth(r.data))
      .catch(() => setHealth(null))
  }

  const restartSvc = async (service: string, label: string, skipConfirm = false) => {
    if (!skipConfirm && !confirm(t('pages:dashboard.healthChecks.confirmRestartService', { service: label }))) return
    setRestarting((prev) => ({ ...prev, [service]: true }))
    try {
      await restartService(service)
      addNotification({
        type: 'success',
        title: t('pages:dashboard.systemHealth'),
        message: t('pages:dashboard.healthChecks.serviceRestarted', { service: label }),
      })
      // Give the container a moment to come back before re-probing.
      setTimeout(loadHealth, 5000)
    } catch (err: any) {
      addNotification({
        type: 'error',
        title: t('pages:dashboard.systemHealth'),
        message: err?.response?.data?.detail || t('pages:dashboard.healthChecks.serviceRestartFailed', { service: label }),
      })
    } finally {
      setRestarting((prev) => ({ ...prev, [service]: false }))
    }
  }

  // Older backends omit `enabled`; treat that as on so the rows still show.
  const mcpEnabled = health?.mcp?.enabled !== false
  const unhealthyServices = health
    ? RESTARTABLE_ROWS.filter((row) => (row.visible ? row.visible(health) : true) && !row.isOk(health))
    : []
  const servicesDown = unhealthyServices.length + (health ? [health.database, health.docker].filter((one) => !one?.available).length : 0)

  const restartAllUnhealthy = async () => {
    if (unhealthyServices.length === 0) return
    const names = unhealthyServices.map((r) => t(r.labelKey)).join(', ')
    if (!confirm(t('pages:dashboard.healthChecks.confirmRestartUnhealthy', { services: names }))) return
    for (const row of unhealthyServices) {
      await restartSvc(row.service, t(row.labelKey), true)
    }
  }

  const handlePreview = async () => {
    try {
      const r = await previewAllConfigs()
      const configs = r.data
      setPreviewConfigs(configs)
      const keys = Object.keys(configs)
      if (keys.length > 0 && !keys.includes(activeConfigTab)) {
        setActiveConfigTab(keys[0])
      }
    } catch {
      setPreviewConfigs({})
    }
  }

  const handleApply = async () => {
    setLoading(true)
    try {
      const r = await applyConfig()
      const id = addNotification({
        type: 'info',
        title: t('pages:dashboard.configApply'),
        message: r.data.message || t('pages:dashboard.configApplyStarted'),
      })
      trackTask(r.data.task_id, id, {
        title: t('pages:dashboard.configApply'),
        successMessage: r.data.message || t('pages:dashboard.configAppliedSuccessfully'),
      })
    } catch (err: any) {
      const detail = err?.response?.data?.detail
      addNotification({
        type: 'error',
        title: t('pages:dashboard.configApplyFailed'),
        message: typeof detail === 'object' ? detail?.message : (detail || t('pages:dashboard.applyFailed')),
        detail: typeof detail === 'object' ? (detail?.error || JSON.stringify(detail, null, 2)) : (err.message),
      })
    } finally {
      setLoading(false)
      loadSetup()
    }
  }

  const configTabs = Object.keys(previewConfigs)

  const toggleServerSort = (key: ServerSortKey) => {
    if (serverSortKey === key) {
      setServerSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))
    } else {
      setServerSortKey(key)
      setServerSortDir('asc')
    }
  }

  const sortedServerRows = (() => {
    // Until a column is chosen, those that are down come first.
    if (!serverSortKey) return [...serverRows].sort((a, b) => Number(isDown(b)) - Number(isDown(a)))
    const dir = serverSortDir === 'asc' ? 1 : -1
    return [...serverRows].sort((a, b) => {
      const va = a[serverSortKey]
      const vb = b[serverSortKey]
      const cmp = typeof va === 'number' && typeof vb === 'number'
        ? (va - vb) * dir
        : String(va).localeCompare(String(vb)) * dir
      if (cmp !== 0) return cmp
      return a.backend.localeCompare(b.backend) || a.server.localeCompare(b.server)
    })
  })()

  const siteConfigured = setup
    ? hasConfiguredSite(setup.listeners, setup.backends, setup.rules)
    : false
  const serversUp = serverRows.filter((row) => !isDown(row)).length
  const quickSiteRunning = quickSiteSession.phase === 'running'
  const inlineSessionActive = quickSiteSession.surface === 'inline' && quickSiteSession.phase !== 'idle'

  const handleQuickSiteDone = () => {
    setQuickSiteOpen(false)
    addNotification({
      type: 'success',
      title: t('pages:dashboard.quickSite.button'),
      message: t('pages:dashboard.quickSite.success'),
    })
    loadSetup()
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <h2 className="text-2xl font-bold flex items-center gap-2"><LayoutDashboard className="h-5 w-5 text-primary" /> {t('pages:dashboard.title')}</h2>
          {servicesDown > 0 && (
            <a href="#system-health" className="inline-flex items-center gap-1.5 rounded-full bg-red-500/15 px-2.5 py-1 text-xs font-medium text-red-400 hover:underline">
              <CircleX className="h-3.5 w-3.5" /> {t('pages:dashboard.healthChecks.servicesDown', { number: servicesDown })}
            </a>
          )}
        </div>
        <div className="flex flex-wrap gap-2">
          {siteConfigured && !inlineSessionActive && (
            <button onClick={() => setQuickSiteOpen(true)} className="btn-secondary"><WandSparkles className="w-4 h-4 me-2" /> {t('pages:dashboard.quickSite.button')}</button>
          )}
          <button onClick={handlePreview} className="btn-secondary"><Eye className="w-4 h-4 me-2" /> {t('pages:dashboard.preview')}</button>
          <button onClick={handleApply} disabled={loading || quickSiteRunning} className="btn-primary"><Play className="w-4 h-4 me-2" /> {t('pages:dashboard.applyConfig')}</button>
        </div>
      </div>

      {setup && (() => {
        const hasPool = setup.backends.length > 0
        const hasServer = setup.backends.some((b: any) => (b.servers || []).length > 0)
        const hasHttp = hasHttpChallengeListener(setup.listeners)
        const hasCert = setup.certs.some((c: any) => c.provider === 'letsencrypt')
        const hasIssued = setup.certs.some((c: any) => c.provider === 'letsencrypt' && c.not_after)
        const hasHttps = hasWorkingHttpsListener(setup.listeners, setup.backends, setup.certs, setup.rules)
        const applied = !setup.unapplied
        const steps = [
          { done: hasPool, label: t('pages:dashboard.firstSite.backend'), to: '/load-balancing?tab=backends' },
          { done: hasServer, label: t('pages:dashboard.firstSite.server'), to: '/load-balancing?tab=backends' },
          { done: hasHttp, label: t('pages:dashboard.firstSite.httpListener'), to: '/load-balancing?tab=frontends' },
          { done: hasHttp && applied, label: t('pages:dashboard.firstSite.apply'), to: '/' },
          { done: hasCert, label: t('pages:dashboard.firstSite.certificate'), to: '/certificates' },
          { done: hasIssued, label: t('pages:dashboard.firstSite.issue'), to: '/certificates' },
          { done: hasHttps, label: t('pages:dashboard.firstSite.httpsListener'), to: '/load-balancing?tab=frontends' },
          { done: hasHttps && applied, label: t('pages:dashboard.firstSite.applyHttps'), to: '/' },
        ]
        if ((siteConfigured || steps.every((step) => step.done)) && !inlineSessionActive) return null
        const next = steps.find((step) => !step.done)
        return (
          <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-lg bg-primary/10 text-primary"><WandSparkles className="h-5 w-5" /></div>
              <div>
                <h3 className="font-semibold">{t('pages:dashboard.firstSite.title')}</h3>
                <p className="text-sm text-muted-foreground mt-1">{t('pages:dashboard.firstSite.description')}</p>
              </div>
            </div>
            <QuickSiteForm
              existing={setup}
              session={quickSiteSession}
              onSessionChange={setQuickSiteSession}
              onDone={handleQuickSiteDone}
              onCancel={loadSetup}
            />
            <details className="text-sm">
              <summary className="cursor-pointer text-muted-foreground hover:text-secondary-foreground">
                {t('pages:dashboard.quickSite.manual')}
              </summary>
              <ol className="space-y-2 mt-3">
              {steps.map((step, idx) => (
                <li key={step.label} className="flex items-center justify-between gap-3 text-sm">
                  <span className={step.done ? 'text-muted-foreground line-through' : next?.label === step.label ? 'font-medium' : ''}>
                    {idx + 1}. {step.label}
                  </span>
                  {!step.done && next?.label === step.label && (
                    step.to === '/' ? (
                      <button type="button" onClick={handleApply} disabled={loading} className="btn-primary text-xs px-2 py-1">{t('pages:dashboard.applyConfig')}</button>
                    ) : (
                      <Link to={step.to} className="text-primary hover:underline">{t('pages:dashboard.firstSite.go')}</Link>
                    )
                  )}
                </li>
              ))}
              </ol>
            </details>
          </div>
        )
      })()}

      <Modal
        open={quickSiteOpen}
        showClose={!quickSiteRunning}
        onClose={() => {
          if (quickSiteRunning) return
          setQuickSiteOpen(false)
          loadSetup()
        }}
        title={t('pages:dashboard.quickSite.button')}
      >
        {setup && (
          <QuickSiteForm
            existing={setup}
            surface="modal"
            session={quickSiteSession}
            onSessionChange={setQuickSiteSession}
            onDone={handleQuickSiteDone}
            onCancel={() => { setQuickSiteOpen(false); loadSetup() }}
          />
        )}
      </Modal>

      {configTabs.length > 0 && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
          <div className="flex items-center justify-between">
            <h3 className="font-semibold flex items-center gap-2"><FileText className="h-4 w-4 text-primary" /> {t('pages:dashboard.configPreview')}</h3>
            <button onClick={() => setPreviewConfigs({})} className="text-muted-foreground hover:text-secondary-foreground" aria-label={t('pages:dashboard.closePreview')}><X className="w-4 h-4" /></button>
          </div>
          <Tabs
            tabs={configTabs.map((key) => ({ id: key, label: key }))}
            active={activeConfigTab}
            onChange={setActiveConfigTab}
          />
          <pre className="bg-background p-4 rounded-lg overflow-auto text-xs text-secondary-foreground max-h-96">{maskConfig(previewConfigs[activeConfigTab] || '')}</pre>
        </div>
      )}

      {!inlineSessionActive && <SecurityOverview onProtected={loadSetup} />}

      <section className="space-y-3">
        <h3 className="text-lg font-semibold">{t('pages:dashboard.traffic')}</h3>
        <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-6">
          <Tile icon={ArrowUpDown} label={t('pages:dashboard.statCards.totalRps')} value={rateMetrics && rateMetrics.rps.toFixed(1)} to="/metrics" />
          <Tile
            icon={CircleX}
            label={t('pages:dashboard.statCards.serverErrors')}
            value={rateMetrics && `${rateMetrics.errorShare.toFixed(1)}%`}
            tone={rateMetrics && rateMetrics.errorShare >= 5 ? 'text-red-400' : rateMetrics && rateMetrics.errorShare >= 1 ? 'text-amber-400' : undefined}
            to="/metrics"
          />
          <Tile icon={Activity} label={t('pages:dashboard.statCards.totalThroughput')} value={rateMetrics && fmtBytesRate(rateMetrics.throughputBps)} />
          <Tile icon={Users} label={t('pages:dashboard.statCards.currentConnections')} value={stats.current_connections?.toLocaleString() ?? null} />
          <Tile icon={Gauge} label={t('pages:dashboard.statCards.bandwidthSaved24h')} value={bandwidthSaved !== null ? fmtBytes(bandwidthSaved) : null} to="/caching" />
          <Tile
            icon={Server}
            label={t('pages:dashboard.statCards.serversUp')}
            value={serverRows.length > 0 ? `${serversUp}/${serverRows.length}` : null}
            tone={serversUp < serverRows.length ? 'text-red-400' : undefined}
            to="/load-balancing?tab=backends"
          />
        </div>
      </section>

      {/* System Health */}
      <div id="system-health" className="scroll-mt-4 rounded-lg border border-border bg-card p-6 shadow-sm">
        <div className="flex items-center justify-between gap-3 mb-4">
          <h3 className="font-semibold flex items-center gap-2"><HeartPulse className="h-4 w-4 text-primary" /> {t('pages:dashboard.systemHealth')}</h3>
          {unhealthyServices.length > 0 && (
            <button
              className="btn-secondary text-xs px-2 py-1 flex items-center gap-1"
              onClick={restartAllUnhealthy}
              disabled={unhealthyServices.some((r) => restarting[r.service])}
            >
              <RotateCw className={`w-3.5 h-3.5 ${unhealthyServices.some((r) => restarting[r.service]) ? 'animate-spin' : ''}`} />
              {t('pages:dashboard.healthChecks.restartUnhealthyServices')}
            </button>
          )}
        </div>
        {!health ? (
          <p className="text-muted-foreground text-sm">{health === undefined ? t('common:actions.loading') : t('pages:dashboard.healthChecks.notAvailable')}</p>
        ) : (
          <div className="space-y-3">
            <div className="grid grid-cols-[1fr_minmax(7rem,auto)_1.5rem] items-center gap-x-2 gap-y-1 lg:grid-cols-[1fr_minmax(7rem,auto)_3rem_1fr_minmax(7rem,auto)_1.5rem]">
              <HealthRow
                label={t('pages:dashboard.healthChecks.angieApi')}
                ok={health.angie_api?.available}
                okText={t('pages:dashboard.healthChecks.available')}
                failText={t('pages:dashboard.healthChecks.notAvailable')}
                onRestart={() => restartSvc('dataplane', t('pages:dashboard.healthChecks.angieApi'))}
                restarting={restarting['dataplane']}
                restartLabel={t('pages:dashboard.healthChecks.restart')}
              />
              <HealthRow
                label={t('pages:dashboard.healthChecks.database')}
                ok={health.database?.available}
                okText={
                  typeof health.database?.latency_ms === 'number'
                    ? `${t('pages:dashboard.healthChecks.available')} · ${t('pages:dashboard.healthChecks.databaseLatency', { latency: health.database.latency_ms })}`
                    : t('pages:dashboard.healthChecks.available')
                }
                failText={health.database?.error || t('pages:dashboard.healthChecks.notAvailable')}
              />
              <HealthRow
                label={t('pages:dashboard.healthChecks.valkeyRedis')}
                ok={health.valkey?.available}
                okText={t('pages:dashboard.healthChecks.available')}
                failText={health.valkey?.error || t('pages:dashboard.healthChecks.notAvailable')}
                warnText={health.valkey?.memory?.warning ? t('pages:dashboard.healthChecks.valkeyMemory', { percent: health.valkey.memory.used_percent }) : undefined}
                warnDetail={t('pages:dashboard.healthChecks.valkeyMemoryDetail')}
                onRestart={() => restartSvc('valkey', t('pages:dashboard.healthChecks.valkeyRedis'))}
                restarting={restarting['valkey']}
                restartLabel={t('pages:dashboard.healthChecks.restart')}
              />
              <HealthRow
                label={t('pages:dashboard.healthChecks.docker')}
                ok={health.docker?.available}
                okText={t('pages:dashboard.healthChecks.available')}
                failText={health.docker?.error || t('pages:dashboard.healthChecks.notAvailable')}
              />
              <HealthRow
                label={t('pages:dashboard.healthChecks.vector')}
                ok={health.vector?.running}
                okText={t('pages:dashboard.healthChecks.available')}
                failText={health.vector?.error || t('pages:dashboard.healthChecks.notAvailable')}
                onRestart={() => restartSvc('vector', t('pages:dashboard.healthChecks.vector'))}
                restarting={restarting['vector']}
                restartLabel={t('pages:dashboard.healthChecks.restart')}
              />
              <HealthRow
                label={t('pages:dashboard.healthChecks.policyAgent')}
                ok={health.policy_agent?.available}
                okText={t('pages:dashboard.healthChecks.available')}
                failText={t('pages:dashboard.healthChecks.notAvailable')}
                onRestart={() => restartSvc('policy-agent', t('pages:dashboard.healthChecks.policyAgent'))}
                restarting={restarting['policy-agent']}
                restartLabel={t('pages:dashboard.healthChecks.restart')}
              />
              {mcpEnabled && (
                <HealthRow
                  label={t('pages:dashboard.healthChecks.mcpGateway')}
                  ok={health.mcp?.gateway?.available}
                  okText={t('pages:dashboard.healthChecks.available')}
                  failText={health.mcp?.gateway?.error || t('pages:dashboard.healthChecks.notAvailable')}
                  warnText={health.mcp?.gateway?.config_rejected ? t('pages:dashboard.healthChecks.mcpConfigRejected') : undefined}
                  warnDetail={health.mcp?.gateway?.config_error}
                  onRestart={() => restartSvc('mcp-gateway-rs', t('pages:dashboard.healthChecks.mcpGateway'))}
                  restarting={restarting['mcp-gateway-rs']}
                  restartLabel={t('pages:dashboard.healthChecks.restart')}
                />
              )}
              {health.xdp?.enabled && (
                <HealthRow
                  label={t('pages:dashboard.healthChecks.xdpGuard')}
                  ok={health.xdp.ok}
                  okText={t('pages:dashboard.healthChecks.xdpGuardMode', { mode: health.xdp.mode })}
                  failText={health.xdp.error || t('pages:dashboard.healthChecks.notAvailable')}
                  onRestart={() => restartSvc('xdp-guard', t('pages:dashboard.healthChecks.xdpGuard'))}
                  restarting={restarting['xdp-guard']}
                  restartLabel={t('pages:dashboard.healthChecks.restart')}
                />
              )}
              {mcpEnabled && (
              <div className="col-span-3 grid grid-cols-subgrid items-center py-1">
                <span className="text-sm text-secondary-foreground">{t('pages:dashboard.healthChecks.mcpServers')}</span>
                {!health.mcp?.servers || health.mcp.servers.total === 0 ? (
                  <span className="flex items-center gap-1.5 text-xs font-medium whitespace-nowrap text-muted-foreground">
                    <MinusCircle className="w-4 h-4 shrink-0" />
                    <span>{t('pages:dashboard.healthChecks.mcpNoServers')}</span>
                  </span>
                ) : (
                  <span className={`flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${health.mcp.servers.unhealthy > 0 ? 'text-red-400' : 'text-green-400'}`}>
                    {health.mcp.servers.unhealthy > 0 ? <XCircle className="w-4 h-4 shrink-0" /> : <CheckCircle className="w-4 h-4 shrink-0" />}
                    <span className="max-w-56 truncate">
                      {t('pages:dashboard.healthChecks.mcpAvailableOfTotal', {
                        healthy: health.mcp.servers.healthy,
                        total: health.mcp.servers.total,
                      })}
                      {health.mcp.servers.unhealthy > 0 && ` · ${t('pages:dashboard.healthChecks.mcpUnavailableCount', { count: health.mcp.servers.unhealthy })}`}
                    </span>
                  </span>
                )}
                <span className="w-6 h-6" aria-hidden="true" />
              </div>
              )}
            </div>
            <div className="pt-2 border-t border-border">
              <p className="text-xs text-muted-foreground mb-2">{t('pages:dashboard.healthChecks.geoipDatabases')}</p>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                <div className="rounded-md border border-border bg-muted/30 px-3 py-2">
                  <HealthRow
                    label={t('pages:dashboard.healthChecks.countryDb')}
                    ok={health.geoip?.country_db_exists}
                    okText={t('pages:dashboard.healthChecks.available')}
                    failText={t('pages:dashboard.healthChecks.notAvailable')}
                    compact
                  />
                </div>
                <div className="rounded-md border border-border bg-muted/30 px-3 py-2">
                  <HealthRow
                    label={t('pages:dashboard.healthChecks.cityDb')}
                    ok={health.geoip?.city_db_exists}
                    okText={t('pages:dashboard.healthChecks.available')}
                    failText={t('pages:dashboard.healthChecks.notAvailable')}
                    compact
                  />
                </div>
                <div className="rounded-md border border-border bg-muted/30 px-3 py-2">
                  <HealthRow
                    label={t('pages:dashboard.healthChecks.asnDb')}
                    ok={health.geoip?.asn_db_exists}
                    okText={t('pages:dashboard.healthChecks.available')}
                    failText={t('pages:dashboard.healthChecks.notAvailable')}
                    compact
                  />
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Upstream servers by status */}
      <div className="rounded-lg border border-border bg-card shadow-sm p-6 space-y-3">
        <h3 className="font-semibold flex items-center gap-2"><Server className="h-4 w-4 text-primary" /> {t('pages:dashboard.serverStatus')}</h3>
        {serverRows.length === 0 ? (
          <p className="text-muted-foreground text-sm">{t('pages:dashboard.noServerData')}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-start">
              <thead className="text-muted-foreground border-b border-border">
                <tr>
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.backend')} sortKey="backend" activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.server')} sortKey="server" activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.status')} sortKey="status" activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.sessions')} sortKey="scur" numeric activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.responseMs')} sortKey="rtime" numeric activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.rps')} sortKey="requests_rate" numeric activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.inPerSec')} sortKey="bytes_in_rate" numeric activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                  <ServerSortTh label={t('pages:dashboard.serverTableHeaders.outPerSec')} sortKey="bytes_out_rate" numeric activeKey={serverSortKey} dir={serverSortDir} onSort={toggleServerSort} />
                </tr>
              </thead>
              <tbody>
                {sortedServerRows.map((row) => (
                  <tr key={`${row.backend}:${row.server}`} className="border-b border-border last:border-0 hover:bg-muted/40 [&>td]:px-2 [&>td]:py-2">
                    <td className="font-medium">{row.backend}</td>
                    <td>{row.server}</td>
                    <td>
                      <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium ${
                        isDown(row) ? 'bg-red-500/20 text-red-400' : row.status === 'UP' ? 'bg-green-500/20 text-green-400' : 'bg-amber-500/20 text-amber-400'
                      }`}>
                        {row.status}
                      </span>
                    </td>
                    <td className="text-end tabular-nums">{row.scur}</td>
                    {/* 0 is a server that has not answered anything. */}
                    <td className="text-end tabular-nums">{row.rtime || '–'}</td>
                    <td className="text-end tabular-nums">{row.requests_rate.toFixed(1)}</td>
                    <td className="text-end tabular-nums whitespace-nowrap"><bdi>{fmtBytesRate(row.bytes_in_rate)}</bdi></td>
                    <td className="text-end tabular-nums whitespace-nowrap"><bdi>{fmtBytesRate(row.bytes_out_rate)}</bdi></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  )
}

const SENSITIVE_RE = /\b(auth|user|username|password|passwd|secret|token|credential)\b/i

function maskConfig(config: string): string {
  return config
    .split('\n')
    .map((line) => {
      if (!SENSITIVE_RE.test(line)) return line
      const match = line.match(/^(\s*\S+\s+\S+\s+)/)
      if (!match) return line
      return match[1] + '***'
    })
    .join('\n')
}

function ServerSortTh({ label, sortKey, numeric, activeKey, dir, onSort }: {
  label: string
  sortKey: ServerSortKey
  numeric?: boolean
  activeKey: ServerSortKey | null
  dir: SortDir
  onSort: (key: ServerSortKey) => void
}) {
  const isActive = activeKey === sortKey
  return (
    <th aria-sort={isActive ? (dir === 'asc' ? 'ascending' : 'descending') : 'none'} className={cn('whitespace-nowrap px-2 pb-2', numeric && 'text-end')}>
      <button
        type="button"
        onClick={() => onSort(sortKey)}
        className="inline-flex items-center gap-1 hover:text-secondary-foreground cursor-pointer select-none"
      >
        {label}
        {isActive ? (
          dir === 'asc'
            ? <ChevronUp className="w-3.5 h-3.5" />
            : <ChevronDown className="w-3.5 h-3.5" />
        ) : (
          <ArrowUpDown className="w-3 h-3 opacity-40" />
        )}
      </button>
    </th>
  )
}

function HealthRow({
  label, ok, okText, failText, warnText, warnDetail, compact, onRestart, restarting, restartLabel,
}: {
  label: string
  ok: boolean | undefined
  okText: string
  failText: string
  /** Shown instead of okText: it works, but something needs attention. */
  warnText?: string
  warnDetail?: string | null
  compact?: boolean
  onRestart?: () => void
  restarting?: boolean
  restartLabel?: string
}) {
  const isOk = !!ok
  const isWarning = isOk && !!warnText
  const statusText = isWarning ? warnText : isOk ? okText : failText
  if (compact) {
    return (
      <div className="flex items-center justify-between">
        <span className="text-sm text-secondary-foreground">{label}</span>
        <span className={`flex items-center gap-1.5 text-xs font-medium ${isOk ? 'text-green-400' : 'text-red-400'}`}>
          {isOk ? <CheckCircle className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
          {statusText}
        </span>
      </div>
    )
  }
  return (
    <div className="col-span-3 grid grid-cols-subgrid items-center py-1">
      <span className="text-sm text-secondary-foreground">{label}</span>
      <span
        className={`flex items-center gap-1.5 text-xs font-medium whitespace-nowrap ${isWarning ? 'text-amber-400' : isOk ? 'text-green-400' : 'text-red-400'}`}
        title={isWarning && warnDetail ? `${statusText}: ${warnDetail}` : statusText}
      >
        {isWarning ? <AlertTriangle className="w-4 h-4 shrink-0" /> : isOk ? <CheckCircle className="w-4 h-4 shrink-0" /> : <XCircle className="w-4 h-4 shrink-0" />}
        <span className="max-w-56 truncate">{statusText}</span>
      </span>
      {onRestart ? (
        <button
          className={`w-6 h-6 flex items-center justify-center rounded hover:bg-primary/10 ${isOk ? 'text-muted-foreground' : 'text-red-400'} disabled:opacity-50`}
          onClick={onRestart}
          disabled={restarting}
          title={restartLabel}
          aria-label={restartLabel}
        >
          <RotateCw className={`w-3.5 h-3.5 ${restarting ? 'animate-spin' : ''}`} />
        </button>
      ) : (
        <span className="w-6 h-6" aria-hidden="true" />
      )}
    </div>
  )
}
