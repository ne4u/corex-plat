import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Database, Plus, WandSparkles } from 'lucide-react'
import { backends, cache, getErrorDetail } from '../services/api'
import CacheConfigDialog from '../components/caching/CacheConfigDialog'
import CacheMetricsCard from '../components/caching/CacheMetricsCard'
import CacheRulesDialog from '../components/caching/CacheRulesDialog'
import CacheTable from '../components/caching/CacheTable'
import { Button, Menu } from '../components/ui'
import CachingWizard from '../components/wizard/CachingWizard'
import { useNotifications } from '../contexts/NotificationContext'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { useProxyEngine } from '../hooks/useProxyEngine'
import { CacheConfig, CacheMetrics, Range, RANGES } from '../lib/caching'
import { notifyConfigChanged } from '../lib/configStatus'

interface Backend {
  id: number
  name: string
  protocol: string
}

type Dialog = { type: 'wizard' | 'add' } | { type: 'edit' | 'rules'; config: CacheConfig }

export default function Caching() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const memoryOnly = useProxyEngine() === 'haproxy'
  const [configs, setConfigs] = useState<CacheConfig[]>([])
  const [allBackends, setAllBackends] = useState<Backend[]>([])
  const [loading, setLoading] = useState(true)
  const [loadError, setLoadError] = useState('')
  const [dialog, setDialog] = useState<Dialog | null>(null)

  const [range, setRange] = useState<Range>('1h')
  const [backendId, setBackendId] = useState(0)
  // The table shows every backend, also while the charts show one.
  const [metrics, setMetrics] = useState<{ all: CacheMetrics; shown: CacheMetrics } | null>(null)
  const [metricsLoading, setMetricsLoading] = useState(true)
  const [metricsFailed, setMetricsFailed] = useState(false)

  const load = useCallback(async () => {
    try {
      const [configsRes, backendsRes] = await Promise.all([cache.listConfigs(), backends.list()])
      setConfigs(configsRes.data)
      setAllBackends(backendsRes.data)
      setLoadError('')
    } catch (err) {
      setLoadError(getErrorDetail(err, t('pages:caching.failedToLoadCacheData')))
    } finally {
      setLoading(false)
    }
  }, [t])

  useEffect(() => { void load() }, [load])

  useEffect(() => {
    // An answer for the range selected before may come last.
    let cancelled = false
    const loadMetrics = async () => {
      const now = Date.now()
      const params = { from: new Date(now - RANGES[range] * 1000).toISOString(), to: new Date(now).toISOString() }
      try {
        const [all, one] = await Promise.all([
          cache.metrics(params),
          backendId ? cache.metrics({ ...params, backend_id: backendId }) : null,
        ])
        if (cancelled) return
        setMetrics({ all: all.data, shown: (one ?? all).data })
        setMetricsFailed(false)
      } catch {
        if (!cancelled) setMetricsFailed(true)
      } finally {
        if (!cancelled) setMetricsLoading(false)
      }
    }
    setMetricsLoading(true)
    void loadMetrics()
    const timer = setInterval(loadMetrics, 30000)
    return () => {
      cancelled = true
      clearInterval(timer)
    }
  }, [range, backendId])

  const changed = async () => {
    await load()
    void notifyConfigChanged()
  }

  const clear = async (question: string, run: () => ReturnType<typeof cache.clearAll>, failedTitle: string) => {
    if (!window.confirm(question)) return
    try {
      const { message, failed, memory_cleared, disk_cleared } = (await run()).data
      if (failed.length > 0) addNotification({ type: 'error', title: failedTitle, message })
      else addNotification({ type: memory_cleared || disk_cleared ? 'success' : 'info', title: t('pages:caching.title'), message })
    } catch (err) {
      addNotification({ type: 'error', title: failedTitle, message: getErrorDetail(err, t('common:errors.requestFailed')) })
    }
  }

  const remove = (config: CacheConfig) => confirmDelete(
    t('pages:caching.confirmDelete', { name: config.backend_name }),
    () => cache.removeConfig(config.backend_id),
    async () => {
      if (backendId === config.backend_id) setBackendId(0)
      await changed()
    },
  )

  const saved = async (config: CacheConfig) => {
    // Without rules nothing is cached, so they are the next step.
    setDialog(config.rule_count === 0 && (config.haproxy_enabled || (config.disk_cache_enabled && !memoryOnly)) ? { type: 'rules', config } : null)
    await changed()
  }

  const isTcp = (id: number) => allBackends.find((b) => b.id === id)?.protocol === 'tcp'
  const uncached = allBackends
    .filter((b) => b.protocol !== 'tcp' && !configs.some((c) => c.backend_id === b.id))
    .sort((a, b) => a.name.localeCompare(b.name))
  const close = () => setDialog(null)

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><Database className="h-5 w-5 text-primary" /> {t('pages:caching.title')}</h2>
        {configs.length > 0 && (
          <div className="flex flex-wrap items-center gap-2">
            <Button variant="secondary" onClick={() => clear(t('pages:caching.confirmClearAll'), cache.clearAll, t('pages:caching.failedToClearAllCaches'))}>
              {t('pages:caching.clearAllCaches')}
            </Button>
            <Menu
              label={t('common:actions.add')}
              aria-label={t('pages:caching.modal.addTitle')}
              items={[
                { label: t('pages:caching.addMenu.config'), icon: Plus, onSelect: () => setDialog({ type: 'add' }), disabled: uncached.length === 0 },
                { label: t('pages:caching.addMenu.wizard'), icon: WandSparkles, onSelect: () => setDialog({ type: 'wizard' }) },
              ]}
            />
          </div>
        )}
      </div>

      {loadError && <p role="alert" className="text-sm text-red-400">{loadError}</p>}

      {loading ? (
        <p className="text-sm text-muted-foreground">{t('pages:caching.loading')}</p>
      ) : configs.length > 0 ? (
        <CacheTable
          configs={configs}
          metrics={metrics?.all.backends}
          range={range}
          isTcp={isTcp}
          memoryOnly={memoryOnly}
          onEdit={(config) => setDialog({ type: 'edit', config })}
          onRules={(config) => setDialog({ type: 'rules', config })}
          onClear={(config) => clear(
            t(memoryOnly ? 'pages:caching.confirmClearHaproxy' : 'pages:caching.confirmClear', { name: config.backend_name }),
            () => cache.clearBackend(config.backend_id),
            t('pages:caching.failedToClearCache'),
          )}
          onDelete={remove}
        />
      ) : !loadError && (
        <div className="space-y-4 rounded-lg border border-border bg-card px-4 py-10 text-center shadow-sm">
          <div className="space-y-1">
            <p className="font-medium">{t('pages:caching.empty.title')}</p>
            <p className="mx-auto max-w-xl text-sm text-muted-foreground">{t('pages:caching.empty.text')}</p>
          </div>
          <div className="flex flex-wrap justify-center gap-2">
            <Button icon={WandSparkles} onClick={() => setDialog({ type: 'wizard' })}>{t('pages:caching.addMenu.wizard')}</Button>
            <Button variant="secondary" icon={Plus} disabled={uncached.length === 0} onClick={() => setDialog({ type: 'add' })}>{t('pages:caching.addMenu.config')}</Button>
          </div>
        </div>
      )}

      {/* Also without a cache, if there was one in this time. */}
      {(configs.length > 0 || !!metrics?.shown.snapshots.length) && (
        <CacheMetricsCard
          configs={configs}
          memoryOnly={memoryOnly}
          data={metrics?.shown ?? null}
          loading={metricsLoading}
          failed={metricsFailed}
          range={range}
          onRange={setRange}
          backendId={backendId}
          onBackend={setBackendId}
        />
      )}

      {dialog?.type === 'wizard' && <CachingWizard onClose={close} onDone={changed} />}
      {(dialog?.type === 'add' || dialog?.type === 'edit') && (
        <CacheConfigDialog
          config={dialog.type === 'edit' ? dialog.config : undefined}
          backends={uncached}
          onClose={close}
          onSaved={saved}
        />
      )}
      {dialog?.type === 'rules' && <CacheRulesDialog config={dialog.config} onClose={close} onChanged={changed} />}
    </div>
  )
}
