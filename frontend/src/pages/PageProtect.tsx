import React, { useState, useEffect, useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { ScanEye, Plus, Trash2, RefreshCw, Download, AlertTriangle, CheckCircle2, Play, Square, Wand2, LayoutDashboard, Shield, FileCode, ClipboardList, Settings as SettingsIcon, History, Pencil, Activity, RotateCcw, ChevronUp, ChevronDown, ArrowUpDown, Eye, EyeOff, ScanSearch, Globe, Layers, ShieldQuestion } from 'lucide-react'
import { pageProtect, backends, getErrorDetail, settings as settingsApi } from '../services/api'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import { Tabs, IconButton } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'
import { usePollWhenVisible } from '../hooks/usePollWhenVisible'
import { AnalysisDetailModal, CategoryLabel, RiskBadge } from '../components/pageProtect/ScriptAnalysis'
import { ANALYSIS_CATEGORIES, RISK_LEVELS } from '../components/pageProtect/analysisTypes'
import DomainRulesTab from '../components/pageProtect/DomainRulesTab'
import ExclusionsTab from '../components/pageProtect/ExclusionsTab'
import VariantsModal from '../components/pageProtect/VariantsModal'
import RecommendModal from '../components/pageProtect/RecommendModal'
import { RecommendResponse, mergeDirectives, originOf } from '../components/pageProtect/policyRecommend'

interface PageProtectPolicy {
  id: number
  name: string
  enabled: boolean
  backend_ids: number[]
  mode: string
  sample_rate_percent: number
  report_path: string
  directives: Record<string, string[]>
  created_at: string
  updated_at: string
}

interface CspReport {
  id: number
  policy_id: number | null
  captured_at: string
  client_ip: string | null
  document_uri: string | null
  referrer: string | null
  violated_directive: string | null
  effective_directive: string | null
  original_policy: string | null
  blocked_uri: string | null
  source_file: string | null
  line_number: number | null
  column_number: number | null
  status_code: number | null
  script_sample: string | null
  backend_name: string | null
  listener_name: string | null
  report_type: string | null
}

interface PageProtectScript {
  id: number
  url: string
  resource_type: string | null
  first_seen: string
  last_seen: string
  occurrence_count: number
  domain: string | null
  first_hash: string | null
  first_hash_at: string | null
  last_hash: string | null
  last_hash_at: string | null
  hash_checked_at: string | null
  hash_changed: boolean
  ignored: boolean
  has_content: boolean
  notes: string | null
  source: string | null
  fetch_method: string | null
  last_fetch_method: string | null
  analysis_category: string | null
  analysis_risk_score: number | null
  analysis_risk_level: string | null
  analysis_behavior_count: number | null
  analyzed_at: string | null
  url_key: string | null
  variant_count: number
  last_variant_at: string | null
  client_hash: string | null
  client_hash_at: string | null
  client_hash_mismatch: boolean
}

interface PageProtectAssetContent {
  hash: string
  content: string | null
  size: number
  content_type: string | null
  source: 'client' | 'server'
  url: string | null
  created_at: string
}

interface PageProtectStats {
  total_scripts: number
  total_reports: number
  changed_scripts: number
  high_risk_scripts: number
  active_policies: number
  reports_24h: number
  top_violated_directives: { directive: string; count: number }[]
  top_blocked_uris: { uri: string; count: number }[]
}

interface PageProtectSettings {
  monitoring_enabled: boolean
  change_detection_enabled: boolean
  change_detection_interval_hours: number
  report_retention_days: number
  report_path: string
  beacon_injection_enabled: boolean
  beacon_trust_enabled: boolean
  beacon_path: string
  beacon_script_path: string
  beacon_content_types: string
  beacon_path_patterns: string
  beacon_backend_ids: number[]
  auto_prune_stale_days: number
  analysis_mode: 'off' | 'manual' | 'auto'
  analysis_llm_enabled: boolean
  analysis_llm_max_per_hour: number
  group_dynamic_urls: boolean
  client_hash_enabled: boolean
  client_hash_sample_percent: number
  client_upload_max_bytes: number
  client_min_reporters: number
  client_tickets_per_ip_per_hour: number
}

// Server-side hashing succeeded on the most recent check.
function serverFetchOk(s: PageProtectScript): boolean {
  if (!s.last_hash_at) return false
  return !s.hash_checked_at || s.last_hash_at >= s.hash_checked_at
}

// Baseline comes from corroborated browser reports because the server could not fetch the asset.
function clientDrivenBaseline(s: PageProtectScript): boolean {
  return !!s.client_hash && !serverFetchOk(s) && s.last_hash === s.client_hash
}

interface BaselineStatus {
  status: 'idle' | 'baselining' | 'complete'
  start?: string
  end?: string
  note: string
  elapsed_seconds?: number
  duration_seconds?: number
  scripts_count?: number
  reports_count?: number
  distinct_ips?: number
  distinct_pages?: number
}

const CSP_DIRECTIVES = [
  'default-src', 'script-src', 'connect-src', 'img-src', 'style-src',
  'font-src', 'frame-src', 'object-src', 'media-src', 'worker-src',
  'base-uri', 'form-action', 'report-uri', 'upgrade-insecure-requests',
]

const COMMON_SOURCES = ["'self'", "'none'", "'unsafe-inline'", "'unsafe-eval'", "'strict-dynamic'"]
void COMMON_SOURCES

type Tab = 'dashboard' | 'policies' | 'scripts' | 'domainRules' | 'exclusions' | 'reports' | 'settings' | 'baseline'

export default function PageProtect() {
  const { t } = useTranslation(['pages', 'common'])
  const [tab, setTab] = useState<Tab>('dashboard')
  const [stats, setStats] = useState<PageProtectStats | null>(null)
  const { items: backendList } = useApiList<any>(backends.list)

  const loadStats = useCallback(async () => {
    try {
      const r = await pageProtect.stats()
      setStats(r.data)
    } catch (e) {
      console.error(e)
    }
  }, [])

  useEffect(() => {
    if (tab === 'dashboard') loadStats()
  }, [tab, loadStats])

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <ScanEye className="h-5 w-5 text-primary" /> {t('pages:pageProtect.title')}
        </h2>
      </div>
      <p className="text-sm text-muted-foreground">
        {t('pages:pageProtect.description')}
      </p>
      <Tabs
        tabs={[
          { id: 'dashboard', label: t('pages:pageProtect.tabs.dashboard'), icon: LayoutDashboard },
          { id: 'policies', label: t('pages:pageProtect.tabs.policies'), icon: Shield },
          { id: 'scripts', label: t('pages:pageProtect.tabs.scripts'), icon: FileCode },
          { id: 'domainRules', label: t('pages:pageProtect.tabs.domainRules'), icon: Globe },
          { id: 'exclusions', label: t('pages:pageProtect.tabs.exclusions'), icon: EyeOff },
          { id: 'reports', label: t('pages:pageProtect.tabs.reports'), icon: ClipboardList },
          { id: 'baseline', label: t('pages:pageProtect.tabs.baseline'), icon: History },
          { id: 'settings', label: t('pages:pageProtect.tabs.settings'), icon: SettingsIcon },
        ]}
        active={tab}
        onChange={(id) => setTab(id as Tab)}
      />

      {tab === 'dashboard' && <DashboardTab stats={stats} reload={loadStats} />}
      {tab === 'policies' && <PoliciesTab backendList={backendList} />}
      {tab === 'scripts' && <ScriptsTab />}
      {tab === 'domainRules' && <DomainRulesTab />}
      {tab === 'exclusions' && <ExclusionsTab />}
      {tab === 'reports' && <ReportsTab />}
      {tab === 'settings' && <SettingsTab reloadStats={loadStats} />}
      {tab === 'baseline' && <BaselineTab />}
    </div>
  )
}

function DashboardTab({ stats, reload }: { stats: PageProtectStats | null; reload: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  usePollWhenVisible(reload, 15000)

  if (!stats) return <div className="text-muted-foreground">{t('pages:pageProtect.dashboard.loading')}</div>

  const cards = [
    { label: t('pages:pageProtect.dashboard.totalScripts'), value: stats.total_scripts, color: 'text-blue-400' },
    { label: t('pages:pageProtect.dashboard.violations24h'), value: stats.reports_24h, color: 'text-amber-400' },
    { label: t('pages:pageProtect.dashboard.changedScripts'), value: stats.changed_scripts, color: stats.changed_scripts > 0 ? 'text-red-400' : 'text-green-400' },
    { label: t('pages:pageProtect.dashboard.highRiskScripts'), value: stats.high_risk_scripts ?? 0, color: (stats.high_risk_scripts ?? 0) > 0 ? 'text-red-400' : 'text-green-400' },
    { label: t('pages:pageProtect.dashboard.activePolicies'), value: stats.active_policies, color: 'text-primary' },
  ]

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-2 md:grid-cols-5 gap-4">
        {cards.map(c => (
          <div key={c.label} className="rounded-lg border border-border bg-card shadow-sm p-4">
            <div className="text-sm text-muted-foreground">{c.label}</div>
            <div className={`text-3xl font-bold ${c.color}`}>{c.value}</div>
          </div>
        ))}
      </div>
      <div className="grid md:grid-cols-2 gap-4">
        <div className="rounded-lg border border-border bg-card shadow-sm p-4">
          <h3 className="font-semibold mb-3">{t('pages:pageProtect.dashboard.topViolatedDirectives')}</h3>
          {stats.top_violated_directives.length === 0 ? (
            <div className="text-sm text-muted-foreground">{t('pages:pageProtect.dashboard.noData')}</div>
          ) : (
            <table className="w-full text-sm">
              <tbody>
                {stats.top_violated_directives.map((d, i) => (
                  <tr key={i} className="border-b border-border last:border-0">
                    <td className="py-2 font-mono text-secondary-foreground">{d.directive}</td>
                    <td className="py-2 text-end text-muted-foreground">{d.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div className="rounded-lg border border-border bg-card shadow-sm p-4">
          <h3 className="font-semibold mb-3">{t('pages:pageProtect.dashboard.topBlockedUris')}</h3>
          {stats.top_blocked_uris.length === 0 ? (
            <div className="text-sm text-muted-foreground">{t('pages:pageProtect.dashboard.noData')}</div>
          ) : (
            <table className="w-full text-sm">
              <tbody>
                {stats.top_blocked_uris.map((u, i) => (
                  <tr key={i} className="border-b border-border last:border-0">
                    <td className="py-2 font-mono text-secondary-foreground truncate max-w-xs">{u.uri}</td>
                    <td className="py-2 text-end text-muted-foreground">{u.count}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
    </div>
  )
}

function BaselineTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [baseline, setBaseline] = useState<BaselineStatus | null>(null)
  const [loading, setLoading] = useState(false)
  const [note, setNote] = useState('')
  const [error, setError] = useState('')

  const load = useCallback(async () => {
    try {
      const r = await pageProtect.baseline.get()
      setBaseline(r.data)
      setNote(r.data.note || '')
    } catch (e) {
      console.error(e)
    }
  }, [])

  usePollWhenVisible(load, 5000)

  const startBaseline = async () => {
    setLoading(true); setError('')
    try {
      const r = await pageProtect.baseline.start(note)
      setBaseline(r.data)
    } catch (e) { setError(getErrorDetail(e)) }
    finally { setLoading(false) }
  }

  const stopBaseline = async () => {
    setLoading(true); setError('')
    try {
      const r = await pageProtect.baseline.stop()
      setBaseline(r.data)
    } catch (e) { setError(getErrorDetail(e)) }
    finally { setLoading(false) }
  }

  const clearBaseline = async () => {
    if (!window.confirm(t('pages:pageProtect.baseline.confirmClear'))) return
    setLoading(true); setError('')
    try {
      const r = await pageProtect.baseline.clear()
      setBaseline(r.data)
      setNote('')
    } catch (e) { setError(getErrorDetail(e)) }
    finally { setLoading(false) }
  }

  if (!baseline) return <div className="text-muted-foreground">{t('pages:pageProtect.dashboard.loading')}</div>

  const status = baseline.status
  const elapsed = baseline.elapsed_seconds || 0
  const duration = baseline.duration_seconds || 0
  const fmtTime = (s: number) => {
    const h = Math.floor(s / 3600)
    const m = Math.floor((s % 3600) / 60)
    const sec = s % 60
    return h > 0 ? `${h}h ${m}m` : m > 0 ? `${m}m ${sec}s` : `${sec}s`
  }

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-card shadow-sm p-6 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-lg font-semibold flex items-center gap-2">
            <ScanEye className="h-5 w-5 text-primary" /> {t('pages:pageProtect.baseline.title')}
          </h3>
          <div className="flex items-center gap-2">
            {status === 'baselining' && (
              <span className="flex items-center gap-1 text-sm text-amber-400">
                <span className="inline-block w-2 h-2 rounded-full bg-amber-400 animate-pulse" />
                {t('pages:pageProtect.baseline.baselining', { elapsed: fmtTime(elapsed) })}
              </span>
            )}
            {status === 'complete' && (
              <span className="flex items-center gap-1 text-sm text-green-400">
                <CheckCircle2 className="w-4 h-4" /> {t('pages:pageProtect.baseline.complete', { duration: fmtTime(duration) })}
              </span>
            )}
            {status === 'idle' && (
              <span className="text-sm text-muted-foreground">{t('pages:pageProtect.baseline.noBaselineWindow')}</span>
            )}
          </div>
        </div>

        <p className="text-sm text-muted-foreground">
          {t('pages:pageProtect.baseline.description')}
        </p>

        {error && <div className="text-sm text-red-400">{error}</div>}

        <div className="grid grid-cols-2 gap-3">
          <div>
            <label className="label">{t('pages:pageProtect.baseline.noteOptional')}</label>
            <input
              className="input"
              value={note}
              onChange={e => setNote(e.target.value)}
              placeholder={t('pages:pageProtect.baseline.notePlaceholder')}
              disabled={status === 'baselining'}
            />
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.baseline.window')}</label>
            <div className="input text-sm text-muted-foreground">
              {baseline.start ? (
                <>
                  {formatDateTime(baseline.start)}
                  {baseline.end ? <> → {formatDateTime(baseline.end)}</> : ` → ${t('pages:pageProtect.baseline.windowInProgress')}`}
                </>
              ) : '—'}
            </div>
          </div>
        </div>

        {(baseline.scripts_count !== undefined || baseline.reports_count !== undefined) && (
          <div className="grid grid-cols-4 gap-3">
            <div className="bg-muted/50 rounded-lg p-3 text-center">
              <div className="text-2xl font-bold text-blue-400">{baseline.scripts_count ?? 0}</div>
              <div className="text-xs text-muted-foreground">{t('pages:pageProtect.baseline.scripts')}</div>
            </div>
            <div className="bg-muted/50 rounded-lg p-3 text-center">
              <div className="text-2xl font-bold text-amber-400">{baseline.reports_count ?? 0}</div>
              <div className="text-xs text-muted-foreground">{t('pages:pageProtect.baseline.reports')}</div>
            </div>
            <div className="bg-muted/50 rounded-lg p-3 text-center">
              <div className="text-2xl font-bold text-purple-400">{baseline.distinct_ips ?? 0}</div>
              <div className="text-xs text-muted-foreground">{t('pages:pageProtect.baseline.distinctIps')}</div>
            </div>
            <div className="bg-muted/50 rounded-lg p-3 text-center">
              <div className="text-2xl font-bold text-green-400">{baseline.distinct_pages ?? 0}</div>
              <div className="text-xs text-muted-foreground">{t('pages:pageProtect.baseline.pagesObserved')}</div>
            </div>
          </div>
        )}

        <div className="flex gap-2">
          {status === 'idle' && (
            <button onClick={startBaseline} disabled={loading} className="btn-primary flex items-center gap-2">
              <Play className="w-4 h-4" /> {t('pages:pageProtect.baseline.startBaselining')}
            </button>
          )}
          {status === 'baselining' && (
            <button onClick={stopBaseline} disabled={loading} className="btn-primary flex items-center gap-2">
              <Square className="w-4 h-4" /> {t('pages:pageProtect.baseline.stopBaselining')}
            </button>
          )}
          {status === 'complete' && (
            <>
              <button onClick={startBaseline} disabled={loading} className="btn-secondary flex items-center gap-2">
                <Play className="w-4 h-4" /> {t('pages:pageProtect.baseline.redo')}
              </button>
              <button onClick={clearBaseline} disabled={loading} className="btn-secondary text-red-400">
                {t('pages:pageProtect.baseline.clear')}
              </button>
            </>
          )}
        </div>

        {status === 'baselining' && (
          <div className="text-xs text-muted-foreground">
            Tip: Crawl your site (or have users browse all pages) during the window to ensure
            complete resource coverage. The counts above update every 5 seconds.
          </div>
        )}
      </div>
    </div>
  )
}

function PoliciesTab({ backendList }: { backendList: any[] }) {
  const { t } = useTranslation(['pages', 'common'])
  const { items: policies, reload } = useApiList<PageProtectPolicy>(pageProtect.policies.list)
  const { items: scripts } = useApiList<PageProtectScript>(pageProtect.scripts.list)
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [recommendOpen, setRecommendOpen] = useState(false)
  const [recommendData, setRecommendData] = useState<RecommendResponse | null>(null)
  const [recommendLoading, setRecommendLoading] = useState(false)
  const [recommendError, setRecommendError] = useState('')
  const initialForm = {
    name: '',
    enabled: true,
    backend_ids: [] as number[],
    mode: 'monitor',
    sample_rate_percent: 100,
    report_path: '/_csp-report',
    directives: {} as Record<string, string[]>,
  }
  const [form, setForm] = useState<any>(initialForm)

  const openAdd = () => { setEditing(null); setForm(initialForm); setOpen(true) }
  const openEdit = (p: PageProtectPolicy) => {
    setEditing(p.id)
    setForm({ ...p, directives: p.directives || {} })
    setOpen(true)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    try {
      if (editing) await pageProtect.policies.update(editing, form)
      else await pageProtect.policies.create(form)
      setOpen(false)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const remove = async (id: number) => {
    if (!window.confirm(t('pages:pageProtect.policies.confirmDeletePolicy'))) return
    try {
      await pageProtect.policies.remove(id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const fetchRecommendation = async () => {
    setRecommendLoading(true); setRecommendError('')
    try {
      const r = await pageProtect.recommend(form.backend_ids.length ? form.backend_ids : undefined)
      setRecommendData(r.data)
      setRecommendOpen(true)
    } catch (e) {
      setRecommendError(getErrorDetail(e))
    } finally {
      setRecommendLoading(false)
    }
  }

  const applyRecommendation = (directives: Record<string, string[]>, mode: 'replace' | 'merge') => {
    const next = mode === 'merge' ? mergeDirectives(form.directives, directives) : { ...directives }
    // The policy's report path is appended when the header is rendered; a directive would override it.
    delete next['report-uri']
    setForm({ ...form, directives: next })
    setRecommendOpen(false)
  }

  const addDirective = () => {
    const d = { ...form.directives }
    const key = CSP_DIRECTIVES.find((dir) => !(dir in d)) || `directive-${Object.keys(d).length + 1}`
    d[key] = []
    setForm({ ...form, directives: d })
  }

  const updateDirectiveName = (oldKey: string, newKey: string) => {
    const d = { ...form.directives }
    if (oldKey !== newKey) {
      d[newKey] = d[oldKey] || []
      delete d[oldKey]
    }
    setForm({ ...form, directives: d })
  }

  const removeDirective = (key: string) => {
    const d = { ...form.directives }
    delete d[key]
    setForm({ ...form, directives: d })
  }

  const addSource = (key: string, source: string) => {
    if (!source.trim()) return
    const d = { ...form.directives }
    d[key] = [...(d[key] || []), source.trim()]
    setForm({ ...form, directives: d })
  }

  const removeSource = (key: string, idx: number) => {
    const d = { ...form.directives }
    d[key] = (d[key] || []).filter((_: string, i: number) => i !== idx)
    setForm({ ...form, directives: d })
  }

  const previewCsp = () => {
    const parts: string[] = []
    for (const [directive, sources] of Object.entries(form.directives)) {
      const srcList = sources as string[]
      if (srcList && srcList.length > 0) {
        parts.push(`${directive} ${srcList.join(' ')}`)
      } else {
        parts.push(directive)
      }
    }
    return parts.join('; ')
  }

  // Suggest origins, not URLs: grouped assets have hashed filenames that change on every deploy.
  const originsOf = (type: string) => {
    const seen = new Set<string>()
    for (const s of scripts) {
      if (s.resource_type !== type || s.ignored) continue
      const o = originOf(s.url)
      if (o) seen.add(o)
    }
    return [...seen]
  }
  const suggestScripts = originsOf('script')
  const suggestConnections = originsOf('connect')
  const addSuggested = (directive: string, origin: string) => {
    const d = { ...form.directives }
    const existing = d[directive] || []
    if (!existing.includes(origin)) d[directive] = [...existing, origin]
    setForm({ ...form, directives: d })
  }

  const renderBackend = (p: PageProtectPolicy) =>
    p.backend_ids?.length ? p.backend_ids.map(id => backendList.find(b => b.id === id)?.name).filter(Boolean).join(', ') : t('pages:pageProtect.policies.allBackends')

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h3 className="text-lg font-semibold">{t('pages:pageProtect.policies.title')}</h3>
        <button onClick={openAdd} className="btn-primary"><Plus className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.policies.addPolicy')}</button>
      </div>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr><th>{t('pages:pageProtect.policies.tableHeaders.name')}</th><th>{t('pages:pageProtect.policies.tableHeaders.backends')}</th><th>{t('pages:pageProtect.policies.tableHeaders.mode')}</th><th>{t('pages:pageProtect.policies.tableHeaders.sample')}</th><th>{t('pages:pageProtect.policies.tableHeaders.enabled')}</th><th></th></tr>
          </thead>
          <tbody>
            {policies.map(p => (
              <tr key={p.id} className="border-b border-border last:border-0">
                <td className="py-2 font-medium">{p.name}</td>
                <td className="text-muted-foreground">{renderBackend(p)}</td>
                <td>
                  <span className={`px-2 py-0.5 rounded text-xs ${p.mode === 'enforce' ? 'bg-red-500/20 text-red-300' : 'bg-amber-500/20 text-amber-300'}`}>
                    {p.mode === 'enforce' ? t('pages:pageProtect.policies.modeEnforce') : t('pages:pageProtect.policies.modeMonitor')}
                  </span>
                </td>
                <td className="text-muted-foreground">{p.sample_rate_percent}%</td>
                <td>{p.enabled ? <CheckCircle2 className="w-4 h-4 text-green-400" /> : <span className="text-muted-foreground">{t('pages:pageProtect.policies.off')}</span>}</td>
                <td>
                  <div className="flex gap-1">
                    <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEdit(p)} />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(p.id)} />
                  </div>
                </td>
              </tr>
            ))}
            {policies.length === 0 && <tr><td colSpan={6} className="py-4 text-center text-muted-foreground">{t('pages:pageProtect.policies.noPolicies')}</td></tr>}
          </tbody>
        </table>
      </div>

      <Modal open={open} onClose={() => setOpen(false)} title={editing ? t('pages:pageProtect.policies.modal.editTitle') : t('pages:pageProtect.policies.modal.addTitle')}>
        <form onSubmit={submit} className="space-y-4">
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label">{t('pages:pageProtect.policies.modal.name')}</label><input className="input" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} required /></div>
            <div><label className="label">{t('pages:pageProtect.policies.modal.mode')}</label><select className="input" value={form.mode} onChange={e => setForm({ ...form, mode: e.target.value })}><option value="monitor">{t('pages:pageProtect.policies.modal.modeMonitor')}</option><option value="enforce">{t('pages:pageProtect.policies.modal.modeEnforce')}</option></select></div>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label">{t('pages:pageProtect.policies.modal.sampleRate')}</label><input type="number" min={1} max={100} className="input" value={form.sample_rate_percent} onChange={e => setForm({ ...form, sample_rate_percent: parseInt(e.target.value) || 100 })} /></div>
            <div><label className="label">{t('pages:pageProtect.policies.modal.reportPath')}</label><input className="input" value={form.report_path} onChange={e => setForm({ ...form, report_path: e.target.value })} /></div>
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.policies.modal.backendsNoneAll')}</label>
            <div className="input h-auto max-h-32 overflow-y-auto p-2 space-y-1 text-sm text-secondary-foreground">
              {backendList.map(b => (
                <label key={b.id} className="flex items-center gap-2">
                  <input type="checkbox" className="rounded border-subtle bg-muted text-primary" checked={form.backend_ids.includes(b.id)} onChange={e => setForm({ ...form, backend_ids: e.target.checked ? [...form.backend_ids, b.id] : form.backend_ids.filter((id: number) => id !== b.id) })} />
                  {b.name}
                </label>
              ))}
              {backendList.length === 0 && <span className="text-muted-foreground">{t('pages:pageProtect.policies.modal.noBackends')}</span>}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <input type="checkbox" id="pp-enabled" className="rounded border-subtle bg-muted text-primary" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
            <label htmlFor="pp-enabled" className="text-sm text-secondary-foreground">{t('pages:pageProtect.policies.modal.enabled')}</label>
          </div>

          <div className="border-t border-border pt-4">
            <div className="flex items-center justify-between mb-2">
              <h4 className="font-semibold">{t('pages:pageProtect.policies.modal.cspDirectives')}</h4>
              <div className="flex gap-2">
                <button
                  type="button"
                  onClick={fetchRecommendation}
                  disabled={recommendLoading}
                  className="btn-secondary text-sm flex items-center gap-1"
                  title={t('pages:pageProtect.policies.modal.recommendTitle')}
                >
                  <Wand2 className="w-3 h-3" /> {recommendLoading ? t('pages:pageProtect.policies.modal.analyzing') : t('pages:pageProtect.policies.modal.recommendPolicy')}
                </button>
                <button type="button" onClick={addDirective} className="btn-secondary text-sm"><Plus className="w-3 h-3 inline me-1" /> {t('pages:pageProtect.policies.modal.addDirective')}</button>
              </div>
            </div>
            {recommendError && <div className="text-xs text-red-400 mb-2">{recommendError}</div>}
            {Object.entries(form.directives).map(([key, sources]) => (
              <div key={key} className="mb-3 p-3 bg-muted/50 rounded-lg">
                <div className="flex items-center gap-2 mb-2">
                  <select className="input flex-1" value={key} onChange={e => updateDirectiveName(key, e.target.value)}>
                    {CSP_DIRECTIVES.map(d => <option key={d} value={d}>{d}</option>)}
                  </select>
                  <button type="button" onClick={() => removeDirective(key)} className="text-red-400 hover:underline"><Trash2 className="w-4 h-4" /></button>
                </div>
                <div className="flex flex-wrap gap-1 mb-2">
                  {(sources as string[]).map((s, i) => (
                    <span key={i} className="px-2 py-0.5 bg-subtle rounded text-xs flex items-center gap-1">
                      <span className="font-mono">{s}</span>
                      <button type="button" onClick={() => removeSource(key, i)} className="text-red-400">&times;</button>
                    </span>
                  ))}
                  {(sources as string[]).length === 0 && <span className="text-xs text-muted-foreground">{t('pages:pageProtect.policies.modal.noSources')}</span>}
                </div>
                <SourceInput onAdd={(src) => addSource(key, src)} />
              </div>
            ))}
            {Object.keys(form.directives).length === 0 && <div className="text-sm text-muted-foreground">{t('pages:pageProtect.policies.modal.noDirectives')}</div>}
          </div>

          {(suggestScripts.length > 0 || suggestConnections.length > 0) && (
            <div className="border-t border-border pt-4">
              <h4 className="font-semibold mb-2">{t('pages:pageProtect.policies.modal.autoSuggest')}</h4>
              {suggestScripts.length > 0 && (
                <div className="mb-2">
                  <div className="text-xs text-muted-foreground mb-1">{t('pages:pageProtect.policies.modal.detectedScripts')}</div>
                  <div className="flex flex-wrap gap-1">
                    {suggestScripts.slice(0, 20).map(o => (
                      <button key={o} type="button" onClick={() => addSuggested('script-src', o)} className="px-2 py-0.5 bg-blue-500/20 text-blue-300 rounded text-xs hover:bg-blue-500/30">
                        + {o}
                      </button>
                    ))}
                  </div>
                </div>
              )}
              {suggestConnections.length > 0 && (
                <div>
                  <div className="text-xs text-muted-foreground mb-1">{t('pages:pageProtect.policies.modal.detectedConnections')}</div>
                  <div className="flex flex-wrap gap-1">
                    {suggestConnections.slice(0, 20).map(o => (
                      <button key={o} type="button" onClick={() => addSuggested('connect-src', o)} className="px-2 py-0.5 bg-purple-500/20 text-purple-300 rounded text-xs hover:bg-purple-500/30">
                        + {o}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          )}

          <div className="border-t border-border pt-4">
            <label className="label">{t('pages:pageProtect.policies.modal.cspHeaderPreview')}</label>
            <pre className="bg-muted p-3 rounded text-xs font-mono text-secondary-foreground overflow-x-auto">{previewCsp() || t('pages:pageProtect.policies.modal.cspPreviewEmpty')}</pre>
          </div>

          <button className="btn-primary w-full">{t('pages:pageProtect.policies.modal.save')}</button>
        </form>
      </Modal>

      <RecommendModal
        open={recommendOpen}
        data={recommendData}
        backendIds={form.backend_ids}
        hasExisting={Object.keys(form.directives).length > 0}
        onClose={() => setRecommendOpen(false)}
        onApply={applyRecommendation}
      />
    </div>
  )
}

function SourceInput({ onAdd }: { onAdd: (source: string) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [value, setValue] = useState('')
  return (
    <div className="flex gap-2">
      <input
        className="input flex-1 text-sm"
        placeholder={t('pages:pageProtect.policies.sourceInput.placeholder')}
        value={value}
        onChange={e => setValue(e.target.value)}
        onKeyDown={e => {
          if (e.key === 'Enter') {
            e.preventDefault()
            onAdd(value)
            setValue('')
          }
        }}
      />
      <button type="button" onClick={() => { onAdd(value); setValue('') }} className="btn-secondary text-sm">{t('pages:pageProtect.policies.sourceInput.add')}</button>
    </div>
  )
}

type ScriptSortKey = 'url' | 'resource_type' | 'domain' | 'source' | 'fetch_method' | 'occurrence_count' | 'last_seen' | 'last_hash_at' | 'hash_status' | 'category' | 'risk'
type SortDir = 'asc' | 'desc'

function SortTh({ label, sortKey, activeKey, dir, onSort }: {
  label: string
  sortKey: ScriptSortKey
  activeKey: ScriptSortKey | null
  dir: SortDir
  onSort: (key: ScriptSortKey) => void
}) {
  const isActive = activeKey === sortKey
  return (
    <th>
      <button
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

function ScriptsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { items: scripts, reload } = useApiList<PageProtectScript>(pageProtect.scripts.list)
  const [filterType, setFilterType] = useState('')
  const [filterStatus, setFilterStatus] = useState('')
  const [filterCategory, setFilterCategory] = useState('')
  const [filterRisk, setFilterRisk] = useState('')
  const [analysisMode, setAnalysisMode] = useState<'off' | 'manual' | 'auto'>('manual')
  const [analyzingId, setAnalyzingId] = useState<number | null>(null)
  const [queueing, setQueueing] = useState(false)
  const [detailScript, setDetailScript] = useState<PageProtectScript | null>(null)
  const [variantsScript, setVariantsScript] = useState<PageProtectScript | null>(null)
  const [consolidating, setConsolidating] = useState(false)
  const [checking, setChecking] = useState(false)
  const [showAddForm, setShowAddForm] = useState(false)
  const [newUrl, setNewUrl] = useState('')
  const [newType, setNewType] = useState('script')
  const [newMethod, setNewMethod] = useState('auto')
  const [adding, setAdding] = useState(false)
  const [sortKey, setSortKey] = useState<ScriptSortKey | null>(null)
  const [sortDir, setSortDir] = useState<SortDir>('asc')

  const toggleSort = (key: ScriptSortKey) => {
    if (sortKey === key) {
      setSortDir(d => d === 'asc' ? 'desc' : 'asc')
    } else {
      setSortKey(key)
      setSortDir('asc')
    }
  }

  useEffect(() => {
    pageProtect.settings.get()
      .then(r => setAnalysisMode(r.data?.analysis_mode || 'manual'))
      .catch(() => {})
  }, [])

  const analysisEnabled = analysisMode !== 'off'

  const filtered = scripts.filter(s => {
    if (filterType && s.resource_type !== filterType) return false
    if (filterStatus === 'changed' && !s.hash_changed) return false
    if (filterStatus === 'unchanged' && s.hash_changed) return false
    if (filterStatus === 'ignored' && !s.ignored) return false
    if (filterCategory && s.analysis_category !== filterCategory) return false
    if (filterRisk === 'unanalyzed' && s.analysis_risk_level) return false
    if (filterRisk && filterRisk !== 'unanalyzed' && s.analysis_risk_level !== filterRisk) return false
    return true
  })

  const sorted = (() => {
    if (!sortKey) return filtered
    const dir = sortDir === 'asc' ? 1 : -1
    const getVal = (s: PageProtectScript): string | number => {
      switch (sortKey) {
        case 'url': return s.url || ''
        case 'resource_type': return s.resource_type || ''
        case 'domain': return s.domain || ''
        case 'source': return s.source || ''
        case 'fetch_method': return s.fetch_method || 'auto'
        case 'occurrence_count': return s.occurrence_count || 0
        case 'last_seen': return s.last_seen || ''
        case 'last_hash_at': return s.last_hash_at || ''
        case 'category': return s.analysis_category || ''
        case 'risk': return s.analysis_risk_score ?? -1
        case 'hash_status': {
          // Derive a sortable rank: Ignored(0) < Mismatch(1) < Error/Unverified(1) < Changed(2) < Unchecked(3) < OK(4)
          if (s.ignored) return 0
          if (s.client_hash_mismatch) return 1
          if (clientDrivenBaseline(s)) return s.hash_changed ? 2 : 1
          const checkFailed = s.hash_checked_at && (!s.last_hash_at || s.hash_checked_at > s.last_hash_at)
          if (checkFailed) return 1
          if (s.hash_changed) return 2
          if (s.last_hash) return 4
          return 3
        }
      }
    }
    return [...filtered].sort((a, b) => {
      const va = getVal(a), vb = getVal(b)
      if (typeof va === 'number' && typeof vb === 'number') return (va - vb) * dir
      return String(va).localeCompare(String(vb)) * dir
    })
  })()

  const checkAll = async () => {
    setChecking(true)
    try {
      await pageProtect.scripts.checkAll()
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setChecking(false)
    }
  }

  const checkOne = async (id: number) => {
    try {
      await pageProtect.scripts.check(id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const analyzeOne = async (id: number) => {
    setAnalyzingId(id)
    try {
      await pageProtect.scripts.analyze(id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setAnalyzingId(null)
    }
  }

  const analyzeAll = async () => {
    setQueueing(true)
    try {
      const r = await pageProtect.scripts.analyzeAll()
      alert(t('pages:pageProtect.analysis.queued', { count: r.data.queued }))
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setQueueing(false)
    }
  }

  const consolidate = async () => {
    setConsolidating(true)
    try {
      const preview = (await pageProtect.scripts.consolidate(true)).data
      if (!preview.rows_merged) {
        alert(t('pages:pageProtect.grouping.nothingToMerge'))
        return
      }
      const example = preview.examples?.[0]
      const message = t('pages:pageProtect.grouping.confirmMerge', {
        rows: preview.rows_merged,
        groups: preview.groups_merged,
        after: preview.rows_after,
      }) + (example ? `\n\n${example.key} (${example.count})` : '')
      if (!window.confirm(message)) return
      const done = (await pageProtect.scripts.consolidate(false)).data
      alert(t('pages:pageProtect.grouping.merged', { rows: done.rows_merged, groups: done.groups_merged }))
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setConsolidating(false)
    }
  }

  const remove = async (id: number) => {
    if (!window.confirm(t('pages:pageProtect.scripts.confirmRemove'))) return
    try {
      await pageProtect.scripts.remove(id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const resetHash = async (id: number) => {
    if (!window.confirm(t('pages:pageProtect.scripts.resetHashConfirm'))) return
    try {
      await pageProtect.scripts.resetHash(id)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const toggleIgnore = async (script: PageProtectScript) => {
    if (!window.confirm(script.ignored ? t('pages:pageProtect.scripts.stopIgnoringConfirm') : t('pages:pageProtect.scripts.ignoreConfirm'))) return
    try {
      await pageProtect.scripts.update(script.id, { ignored: !script.ignored })
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const viewContent = async (id: number) => {
    try {
      const res = await pageProtect.scripts.content(id)
      const text = res.data as string
      const blob = new Blob([text], { type: 'text/plain' })
      const url = URL.createObjectURL(blob)
      const win = window.open(url, '_blank', 'width=900,height=700,noopener,noreferrer')
      if (!win) {
        alert(t('pages:pageProtect.scripts.popupBlocked'))
      }
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const viewClientContent = async (id: number) => {
    try {
      const res = await pageProtect.scripts.clientContent(id)
      const row = res.data as PageProtectAssetContent
      const header = row.source === 'client'
        ? `/* ${t('pageProtect.scripts.untrustedBanner')}\n * sha256: ${row.hash} */\n\n`
        : `/* sha256: ${row.hash} */\n\n`
      const blob = new Blob([header + (row.content ?? '')], { type: 'text/plain' })
      const url = URL.createObjectURL(blob)
      const win = window.open(url, '_blank', 'width=900,height=700,noopener,noreferrer')
      if (!win) {
        alert(t('pages:pageProtect.scripts.popupBlocked'))
      }
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const addAsset = async () => {
    if (!newUrl.trim()) return
    setAdding(true)
    try {
      await pageProtect.scripts.create({ url: newUrl.trim(), resource_type: newType, fetch_method: newMethod })
      setNewUrl('')
      setNewType('script')
      setNewMethod('auto')
      setShowAddForm(false)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setAdding(false)
    }
  }

  const sourceBadge = (source: string | null) => {
    if (source === 'manual') return <span className="text-xs px-1.5 py-0.5 rounded bg-blue-500/20 text-blue-400">{t('pages:pageProtect.scripts.sourceManual')}</span>
    if (source === 'beacon') return <span className="text-xs px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-400">{t('pages:pageProtect.scripts.sourceBeacon')}</span>
    return <span className="text-xs px-1.5 py-0.5 rounded bg-muted-foreground/20 text-muted-foreground">{t('pages:pageProtect.scripts.sourceCsp')}</span>
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h3 className="text-lg font-semibold">{t('pages:pageProtect.scripts.title')}</h3>
        <div className="flex gap-2 items-center">
          <select className="input text-sm" value={filterType} onChange={e => setFilterType(e.target.value)}>
            <option value="">{t('pages:pageProtect.scripts.filterAllTypes')}</option>
            <option value="script">{t('pages:pageProtect.scripts.filterScript')}</option>
            <option value="connect">{t('pages:pageProtect.scripts.filterConnect')}</option>
            <option value="img">{t('pages:pageProtect.scripts.filterImage')}</option>
            <option value="style">{t('pages:pageProtect.scripts.filterStyle')}</option>
            <option value="font">{t('pages:pageProtect.scripts.filterFont')}</option>
            <option value="frame">{t('pages:pageProtect.scripts.filterFrame')}</option>
            <option value="object">{t('pages:pageProtect.scripts.filterObject')}</option>
            <option value="other">{t('pages:pageProtect.scripts.filterOther')}</option>
          </select>
          <select className="input text-sm" value={filterStatus} onChange={e => setFilterStatus(e.target.value)}>
            <option value="">{t('pages:pageProtect.scripts.filterAll')}</option>
            <option value="changed">{t('pages:pageProtect.scripts.filterChanged')}</option>
            <option value="unchanged">{t('pages:pageProtect.scripts.filterUnchanged')}</option>
            <option value="ignored">{t('pages:pageProtect.scripts.filterIgnored')}</option>
          </select>
          <select
            className="input text-sm"
            value={filterCategory}
            onChange={e => setFilterCategory(e.target.value)}
            aria-label={t('pages:pageProtect.analysis.categoryFilter')}
          >
            <option value="">{t('pages:pageProtect.analysis.allCategories')}</option>
            {ANALYSIS_CATEGORIES.map(c => (
              <option key={c} value={c}>{t(`pages:pageProtect.analysis.categories.${c}`)}</option>
            ))}
          </select>
          <select
            className="input text-sm"
            value={filterRisk}
            onChange={e => setFilterRisk(e.target.value)}
            aria-label={t('pages:pageProtect.analysis.riskFilter')}
          >
            <option value="">{t('pages:pageProtect.analysis.allRisks')}</option>
            {RISK_LEVELS.map(l => (
              <option key={l} value={l}>{t(`pages:pageProtect.analysis.levels.${l}`)}</option>
            ))}
            <option value="unanalyzed">{t('pages:pageProtect.analysis.unanalyzed')}</option>
          </select>
          <button onClick={() => setShowAddForm(!showAddForm)} className="btn-secondary text-sm">
            <Plus className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.scripts.addAsset')}
          </button>
          <button
            onClick={consolidate}
            disabled={consolidating}
            className="btn-secondary text-sm"
            title={t('pages:pageProtect.grouping.consolidateHelp')}
          >
            <Layers className={`w-4 h-4 inline me-1 ${consolidating ? 'animate-pulse' : ''}`} /> {t('pages:pageProtect.grouping.consolidate')}
          </button>
          <button onClick={checkAll} disabled={checking} className="btn-secondary text-sm">
            <RefreshCw className={`w-4 h-4 inline me-1 ${checking ? 'animate-spin' : ''}`} /> {t('pages:pageProtect.scripts.checkAll')}
          </button>
          {analysisEnabled && (
            <button onClick={analyzeAll} disabled={queueing} className="btn-secondary text-sm">
              <ScanSearch className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.analysis.analyzeAll')}
            </button>
          )}
        </div>
      </div>
      {showAddForm && (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm flex flex-wrap gap-2 items-end">
          <div className="flex-1 min-w-[200px]">
            <label className="label">{t('pages:pageProtect.scripts.tableHeaders.url')}</label>
            <input
              className="input"
              placeholder="https://cdn.example.com/script.js"
              value={newUrl}
              onChange={e => setNewUrl(e.target.value)}
              onKeyDown={e => e.key === 'Enter' && addAsset()}
              autoFocus
            />
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.scripts.tableHeaders.type')}</label>
            <select className="input" value={newType} onChange={e => setNewType(e.target.value)}>
              <option value="script">{t('pages:pageProtect.scripts.filterScript')}</option>
              <option value="connect">{t('pages:pageProtect.scripts.filterConnect')}</option>
              <option value="img">{t('pages:pageProtect.scripts.filterImage')}</option>
              <option value="style">{t('pages:pageProtect.scripts.filterStyle')}</option>
              <option value="font">{t('pages:pageProtect.scripts.filterFont')}</option>
              <option value="frame">{t('pages:pageProtect.scripts.filterFrame')}</option>
              <option value="object">{t('pages:pageProtect.scripts.filterObject')}</option>
              <option value="other">{t('pages:pageProtect.scripts.filterOther')}</option>
            </select>
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.scripts.method')}</label>
            <select className="input" value={newMethod} onChange={e => setNewMethod(e.target.value)}>
              <option value="auto">{t('pages:pageProtect.scripts.methodAuto')}</option>
              <option value="GET">GET</option>
              <option value="POST">POST</option>
            </select>
          </div>
          <button onClick={addAsset} disabled={adding || !newUrl.trim()} className="btn-primary text-sm">
            {adding ? t('pages:pageProtect.scripts.adding') : t('common:actions.add')}
          </button>
          <button onClick={() => setShowAddForm(false)} className="btn-secondary text-sm">{t('common:actions.cancel')}</button>
        </div>
      )}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.url')} sortKey="url" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.type')} sortKey="resource_type" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.domain')} sortKey="domain" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.source')} sortKey="source" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.method')} sortKey="fetch_method" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.occurrences')} sortKey="occurrence_count" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.lastSeen')} sortKey="last_seen" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.lastCheckedHeader')} sortKey="last_hash_at" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.scripts.tableHeaders.hashStatus')} sortKey="hash_status" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.analysis.category')} sortKey="category" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <SortTh label={t('pages:pageProtect.analysis.risk')} sortKey="risk" activeKey={sortKey} dir={sortDir} onSort={toggleSort} />
              <th>{t('pageProtect.scripts.colClientHash')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {sorted.map(s => (
              <tr key={s.id} className="border-b border-border last:border-0">
                <td className="py-2 font-mono text-xs max-w-xs">
                  <div className="flex items-center gap-2">
                    <span className="truncate" title={s.url}>{s.url}</span>
                    {(s.variant_count || 1) > 1 && (
                      <button
                        type="button"
                        className="shrink-0 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary hover:bg-primary/25"
                        title={t('pages:pageProtect.grouping.viewVariants')}
                        onClick={() => setVariantsScript(s)}
                      >
                        {t('pages:pageProtect.grouping.variantBadge', { count: s.variant_count })}
                      </button>
                    )}
                  </div>
                </td>
                <td className="text-muted-foreground">{s.resource_type}</td>
                <td className="text-muted-foreground">{s.domain}</td>
                <td>{sourceBadge(s.source)}</td>
                <td className="text-muted-foreground text-xs">
                  {s.ignored
                    ? ''
                    : s.fetch_method?.toUpperCase() === 'AUTO' || !s.fetch_method
                      ? <span>{s.last_fetch_method ? t('pages:pageProtect.scripts.autoMethodWith', { method: s.last_fetch_method }) : t('pages:pageProtect.scripts.autoMethod')}</span>
                      : s.fetch_method.toUpperCase()}
                </td>
                <td className="text-muted-foreground">{s.occurrence_count}</td>
                <td className="text-muted-foreground text-xs">{s.last_seen ? formatDateTime(s.last_seen) : ''}</td>
                <td className="text-muted-foreground text-xs">{s.ignored ? '' : (s.last_hash_at ? formatDateTime(s.last_hash_at) : '')}</td>
                <td>
                  {(() => {
                    if (s.ignored) {
                      return <span className="flex items-center gap-1 text-muted-foreground text-xs"><EyeOff className="w-3 h-3" /> {t('pages:pageProtect.scripts.filterIgnored')}</span>
                    }
                    if (s.client_hash_mismatch) {
                      return <span className="flex items-center gap-1 text-red-400 text-xs" title={t('pageProtect.scripts.statusMismatchTitle')}><AlertTriangle className="w-3 h-3" /> {t('pageProtect.scripts.statusMismatch')}</span>
                    }
                    if (clientDrivenBaseline(s)) {
                      if (s.hash_changed) {
                        return <span className="flex items-center gap-1 text-red-400 text-xs" title={t('pageProtect.scripts.statusUnverifiedTitle')}><AlertTriangle className="w-3 h-3" /> {t('pages:pageProtect.scripts.changedUnverified', { status: t('pageProtect.scripts.statusUnverified') })}</span>
                      }
                      return <span className="flex items-center gap-1 text-sky-400 text-xs" title={t('pageProtect.scripts.statusUnverifiedTitle')}><ShieldQuestion className="w-3 h-3" /> {t('pageProtect.scripts.statusUnverified')}</span>
                    }
                    // A check was attempted but failed if hash_checked_at is set
                    // and last_hash_at is None or older than hash_checked_at.
                    const checkFailed = s.hash_checked_at && (!s.last_hash_at || s.hash_checked_at > s.last_hash_at)
                    if (checkFailed) {
                      return <span className="flex items-center gap-1 text-amber-400 text-xs"><AlertTriangle className="w-3 h-3" /> {t('pages:pageProtect.scripts.hashError')}</span>
                    }
                    if (s.hash_changed) {
                      return <span className="flex items-center gap-1 text-red-400 text-xs"><AlertTriangle className="w-3 h-3" /> {t('pages:pageProtect.scripts.hashChanged')}</span>
                    }
                    if (s.last_hash) {
                      return <span className="flex items-center gap-1 text-green-400 text-xs"><CheckCircle2 className="w-3 h-3" /> {t('pages:pageProtect.scripts.hashOk')}</span>
                    }
                    return <span className="text-muted-foreground text-xs">{t('pages:pageProtect.scripts.hashUnchecked')}</span>
                  })()}
                </td>
                <td><CategoryLabel category={s.analysis_category} /></td>
                <td>
                  {s.analysis_risk_level ? (
                    <button
                      type="button"
                      className="flex items-center gap-1.5"
                      onClick={() => setDetailScript(s)}
                      title={t('pages:pageProtect.analysis.viewDetails')}
                    >
                      <RiskBadge score={s.analysis_risk_score} level={s.analysis_risk_level} />
                      {!!s.analysis_behavior_count && (
                        <span className="text-xs text-muted-foreground">
                          {t('pages:pageProtect.analysis.behaviorCount', { count: s.analysis_behavior_count })}
                        </span>
                      )}
                    </button>
                  ) : (
                    <RiskBadge score={null} level={null} />
                  )}
                </td>
                <td className="font-mono text-xs text-muted-foreground">
                  {s.client_hash && (
                    <span title={`${s.client_hash}${s.client_hash_at ? `\n${t('pageProtect.scripts.clientHashAt', { at: formatDateTime(s.client_hash_at) })}` : ''}`}>
                      {s.client_hash.slice(0, 12)}
                    </span>
                  )}
                </td>
                <td>
                  <div className="flex gap-1">
                    {!s.ignored && (
                      <>
                        <IconButton icon={Activity} aria-label={t('pages:pageProtect.scripts.check')} onClick={() => checkOne(s.id)} />
                        <IconButton icon={RotateCcw} aria-label={t('pages:pageProtect.scripts.resetHash')} onClick={() => resetHash(s.id)} />
                      </>
                    )}
                    {analysisEnabled && (
                      <IconButton
                        icon={ScanSearch}
                        aria-label={t('pages:pageProtect.analysis.analyze')}
                        title={t('pages:pageProtect.analysis.analyze')}
                        onClick={() => analyzeOne(s.id)}
                        disabled={analyzingId != null}
                        className={analyzingId === s.id ? 'animate-pulse' : undefined}
                      />
                    )}
                    <IconButton
                      icon={FileCode}
                      aria-label={t('pages:pageProtect.scripts.viewContent')}
                      onClick={() => viewContent(s.id)}
                      disabled={!s.has_content}
                    />
                    {s.client_hash && (
                      <IconButton
                        icon={ShieldQuestion}
                        aria-label={t('pageProtect.scripts.viewClientContent')}
                        onClick={() => viewClientContent(s.id)}
                      />
                    )}
                    <IconButton
                      icon={s.ignored ? Eye : EyeOff}
                      aria-label={s.ignored ? t('pages:pageProtect.scripts.stopIgnoring') : t('pages:pageProtect.scripts.ignore')}
                      onClick={() => toggleIgnore(s)}
                    />
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(s.id)} />
                  </div>
                </td>
              </tr>
            ))}
            {sorted.length === 0 && <tr><td colSpan={13} className="py-4 text-center text-muted-foreground">{t('pages:pageProtect.scripts.noScripts')}</td></tr>}
          </tbody>
        </table>
      </div>
      <VariantsModal
        scriptId={variantsScript?.id ?? null}
        urlKey={variantsScript?.url_key ?? null}
        totalCount={variantsScript?.variant_count ?? 0}
        onClose={() => setVariantsScript(null)}
      />
      <AnalysisDetailModal
        scriptId={detailScript?.id ?? null}
        scriptUrl={detailScript?.url || ''}
        onClose={() => setDetailScript(null)}
        onAnalyzed={reload}
        canAnalyze={analysisEnabled}
      />
    </div>
  )
}

function extractHostname(uri: string | null): string {
  if (!uri) return '-'
  try { return new URL(uri).hostname || '-' } catch { return '-' }
}

function ReportsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [reports, setReports] = useState<CspReport[]>([])
  const [loading, setLoading] = useState(true)
  const [filters, setFilters] = useState({ violated_directive: '', host: '' })
  const [expanded, setExpanded] = useState<number | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try {
      const params: Record<string, unknown> = { limit: 200 }
      if (filters.violated_directive) params.violated_directive = filters.violated_directive
      const r = await pageProtect.reports.list(params)
      setReports(r.data)
    } catch (e) {
      console.error(e)
    } finally {
      setLoading(false)
    }
  }, [filters.violated_directive])

  useEffect(() => { load() }, [load])

  const exportCsv = async () => {
    try {
      const r = await pageProtect.reports.export()
      const url = URL.createObjectURL(new Blob([r.data]))
      const a = document.createElement('a')
      a.href = url
      a.download = 'csp_reports.csv'
      a.click()
      URL.revokeObjectURL(url)
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const clearAll = async () => {
    if (!window.confirm(t('pages:pageProtect.reports.confirmClearAll'))) return
    try {
      await pageProtect.reports.clear()
      load()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between flex-wrap gap-2">
        <h3 className="text-lg font-semibold">{t('pages:pageProtect.reports.title')}</h3>
        <div className="flex gap-2">
          <button onClick={exportCsv} className="btn-secondary text-sm"><Download className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.reports.exportCsv')}</button>
          <button onClick={clearAll} className="btn-secondary text-sm text-red-400"><Trash2 className="w-4 h-4 inline me-1" /> {t('pages:pageProtect.reports.clearAll')}</button>
        </div>
      </div>
      <div className="flex gap-2 flex-wrap">
        <input className="input text-sm flex-1" placeholder={t('pages:pageProtect.reports.filterByDirective')} value={filters.violated_directive} onChange={e => setFilters({ ...filters, violated_directive: e.target.value })} />
        <input className="input text-sm flex-1" placeholder={t('pages:pageProtect.reports.filterByHost')} value={filters.host} onChange={e => setFilters({ ...filters, host: e.target.value })} />
      </div>
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr><th>{t('pages:pageProtect.reports.tableHeaders.time')}</th><th>{t('pages:pageProtect.reports.tableHeaders.clientIp')}</th><th>{t('pages:pageProtect.reports.tableHeaders.documentUri')}</th><th>{t('pages:pageProtect.reports.tableHeaders.directive')}</th><th>{t('pages:pageProtect.reports.tableHeaders.blockedUri')}</th><th>{t('pages:pageProtect.reports.tableHeaders.hostname')}</th></tr>
          </thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={6} className="py-4 text-center text-muted-foreground">{t('pages:pageProtect.reports.loading')}</td></tr>
            ) : reports.length === 0 ? (
              <tr><td colSpan={6} className="py-4 text-center text-muted-foreground">{t('pages:pageProtect.reports.noReports')}</td></tr>
            ) : reports.filter(r => !filters.host || extractHostname(r.document_uri).includes(filters.host)).map(r => (
              <React.Fragment key={r.id}>
                <tr
                  className="border-b border-border last:border-0 cursor-pointer hover:bg-muted/50"
                  onClick={() => setExpanded(expanded === r.id ? null : r.id)}
                >
                  <td className="py-2 text-xs text-muted-foreground">{formatDateTime(r.captured_at)}</td>
                  <td className="text-secondary-foreground font-mono text-xs">{r.client_ip}</td>
                  <td className="font-mono text-xs truncate max-w-xs" title={r.document_uri || ''}>{r.document_uri}</td>
                  <td className="font-mono text-xs text-amber-300">{r.violated_directive}</td>
                  <td className="font-mono text-xs truncate max-w-xs" title={r.blocked_uri || ''}>{r.blocked_uri}</td>
                  <td className="text-muted-foreground text-xs">{extractHostname(r.document_uri)}</td>
                </tr>
                {expanded === r.id && (
                  <tr className="bg-muted/30">
                    <td colSpan={6} className="p-4">
                      <pre className="text-xs font-mono text-secondary-foreground overflow-x-auto whitespace-pre-wrap">
                        {JSON.stringify(r, null, 2)}
                      </pre>
                    </td>
                  </tr>
                )}
              </React.Fragment>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}

function SettingsTab({ reloadStats }: { reloadStats: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [settings, setSettings] = useState<PageProtectSettings | null>(null)
  const [saving, setSaving] = useState(false)
  const [sampling, setSampling] = useState(false)
  const [respTransformEnabled, setRespTransformEnabled] = useState(false)

  const load = useCallback(async () => {
    try {
      const r = await pageProtect.settings.get()
      setSettings(r.data)
    } catch (e) {
      console.error(e)
    }
    try {
      const sr = await settingsApi.get('resp_transform_enabled')
      const val = sr.data?.value
      setRespTransformEnabled(typeof val === 'string' ? ['true', '1', 'yes'].includes(val.toLowerCase()) : !!val)
    } catch {
      setRespTransformEnabled(false)
    }
  }, [])

  useEffect(() => { load() }, [load])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!settings) return
    setSaving(true)
    try {
      const payload = {
        ...settings,
        client_hash_enabled: settings.client_hash_enabled && settings.beacon_injection_enabled && settings.beacon_trust_enabled,
      }
      await pageProtect.settings.update(payload as unknown as Record<string, unknown>)
      alert(t('pages:pageProtect.settings.settingsSavedAlert'))
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setSaving(false)
    }
  }

  const sampleNow = async () => {
    setSampling(true)
    try {
      const r = await pageProtect.sample()
      alert(t('pages:pageProtect.settings.sampleComplete', { count: r.data.stored }))
      reloadStats()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setSampling(false)
    }
  }

  if (!settings) return <div className="text-muted-foreground">{t('pages:pageProtect.dashboard.loading')}</div>

  return (
    <div className="space-y-4 max-w-2xl">
      <h3 className="text-lg font-semibold">{t('pages:pageProtect.settings.title')}</h3>
      <form onSubmit={save} className="rounded-lg border border-border bg-card shadow-sm p-6 space-y-4">
        <div className="flex items-center gap-2">
          <input type="checkbox" id="pp-mon" className="rounded border-subtle bg-muted text-primary" checked={settings.monitoring_enabled} onChange={e => setSettings({ ...settings, monitoring_enabled: e.target.checked })} />
          <label htmlFor="pp-mon" className="text-sm">
            <span className="font-medium">{t('pages:pageProtect.settings.monitoringEnabled')}</span>
            <p className="text-xs text-muted-foreground">{t('pages:pageProtect.settings.monitoringEnabledHelp')}</p>
          </label>
        </div>
        <div className="flex items-center gap-2">
          <input type="checkbox" id="pp-hash" className="rounded border-subtle bg-muted text-primary" checked={settings.change_detection_enabled} onChange={e => setSettings({ ...settings, change_detection_enabled: e.target.checked })} />
          <label htmlFor="pp-hash" className="text-sm">
            <span className="font-medium">{t('pages:pageProtect.settings.codeChangeDetection')}</span>
            <p className="text-xs text-muted-foreground">{t('pages:pageProtect.settings.codeChangeDetectionHelp')}</p>
          </label>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">{t('pages:pageProtect.settings.changeDetectionInterval')}</label>
            <input type="number" min={1} className="input" value={settings.change_detection_interval_hours} onChange={e => setSettings({ ...settings, change_detection_interval_hours: parseInt(e.target.value) || 24 })} />
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.settings.reportRetention')}</label>
            <input type="number" min={1} className="input" value={settings.report_retention_days} onChange={e => setSettings({ ...settings, report_retention_days: parseInt(e.target.value) || 7 })} />
          </div>
          <div>
            <label className="label">{t('pages:pageProtect.settings.autoPruneStale')}</label>
            <input type="number" min={0} className="input" value={settings.auto_prune_stale_days} onChange={e => setSettings({ ...settings, auto_prune_stale_days: parseInt(e.target.value) || 0 })} />
            <p className="text-xs text-muted-foreground mt-1">{t('pages:pageProtect.settings.autoPruneStaleHelp')}</p>
          </div>
        </div>
        <div>
          <label className="label">{t('pages:pageProtect.settings.reportPath')}</label>
          <input className="input" value={settings.report_path} onChange={e => setSettings({ ...settings, report_path: e.target.value })} />
          <p className="text-xs text-muted-foreground mt-1">{t('pages:pageProtect.settings.reportPathHelp')}</p>
        </div>
        <div className="border-t border-border pt-4">
          {!respTransformEnabled && (
            <div className="mb-3 p-3 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs">
              {t('pageProtect.settings.beaconRequiresRespTransform')}
            </div>
          )}
          {respTransformEnabled && !settings.monitoring_enabled && (
            <div className="mb-3 p-3 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs">
              {t('pageProtect.settings.beaconRequiresMonitoring')}
            </div>
          )}
          <div className={`flex items-center gap-2 mb-3 ${(!respTransformEnabled || !settings.monitoring_enabled) ? 'opacity-50 pointer-events-none' : ''}`}>
            <input type="checkbox" id="pp-beacon" className="rounded border-subtle bg-muted text-primary" checked={settings.beacon_injection_enabled} onChange={e => setSettings({ ...settings, beacon_injection_enabled: e.target.checked })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
            <label htmlFor="pp-beacon" className="text-sm">
              <span className="font-medium">{t('pageProtect.settings.inventoryBeacon')}</span>
              <p className="text-xs text-muted-foreground">{t('pageProtect.settings.inventoryBeaconHelp')}</p>
            </label>
          </div>
          <div className={`flex items-center gap-2 mb-3 ${(!respTransformEnabled || !settings.monitoring_enabled) ? 'opacity-50 pointer-events-none' : ''}`}>
            <input type="checkbox" id="pp-beacon-trust" className="rounded border-subtle bg-muted text-primary" checked={settings.beacon_trust_enabled} onChange={e => setSettings({ ...settings, beacon_trust_enabled: e.target.checked })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
            <label htmlFor="pp-beacon-trust" className="text-sm">
              <span className="font-medium">{t('pageProtect.settings.beaconTrust')}</span>
              <p className="text-xs text-muted-foreground">{t('pageProtect.settings.beaconTrustHelp')}</p>
            </label>
          </div>
          <div className={`grid grid-cols-2 gap-4 ${(!respTransformEnabled || !settings.monitoring_enabled) ? 'opacity-50 pointer-events-none' : ''}`}>
            <div>
              <label className="label">{t('pageProtect.settings.beaconEndpointPath')}</label>
              <input className="input" value={settings.beacon_path} onChange={e => setSettings({ ...settings, beacon_path: e.target.value })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
              <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.beaconEndpointPathHelp')}</p>
            </div>
            <div>
              <label className="label">{t('pageProtect.settings.beaconScriptPath')}</label>
              <input className="input" value={settings.beacon_script_path} onChange={e => setSettings({ ...settings, beacon_script_path: e.target.value })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
              <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.beaconScriptPathHelp')}</p>
            </div>
          </div>
          <div className={`grid grid-cols-2 gap-4 mt-3 ${(!respTransformEnabled || !settings.monitoring_enabled) ? 'opacity-50 pointer-events-none' : ''}`}>
            <div>
              <label className="label">{t('pageProtect.settings.beaconContentTypes')}</label>
              <input className="input" value={settings.beacon_content_types} onChange={e => setSettings({ ...settings, beacon_content_types: e.target.value })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
              <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.beaconContentTypesHelp')}</p>
            </div>
            <div>
              <label className="label">{t('pageProtect.settings.beaconPathPatterns')}</label>
              <input className="input" value={settings.beacon_path_patterns} onChange={e => setSettings({ ...settings, beacon_path_patterns: e.target.value })} disabled={!respTransformEnabled || !settings.monitoring_enabled} />
              <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.beaconPathPatternsHelp')}</p>
            </div>
          </div>
        </div>
        <div className="border-t border-border pt-4 space-y-3">
          <h4 className="font-semibold">{t('pageProtect.grouping.settingsTitle')}</h4>
          <div className="flex items-center gap-2">
            <input
              type="checkbox"
              id="pp-group-urls"
              className="rounded border-subtle bg-muted text-primary"
              checked={settings.group_dynamic_urls ?? true}
              onChange={e => setSettings({ ...settings, group_dynamic_urls: e.target.checked })}
            />
            <label htmlFor="pp-group-urls" className="text-sm">
              <span className="font-medium">{t('pageProtect.grouping.groupToggle')}</span>
              <p className="text-xs text-muted-foreground">{t('pageProtect.grouping.groupToggleHelp')}</p>
            </label>
          </div>
        </div>
        <div className="border-t border-border pt-4 space-y-3">
          <h4 className="font-semibold">{t('pageProtect.analysis.settingsTitle')}</h4>
          <p className="text-xs text-muted-foreground">{t('pageProtect.analysis.settingsHelp')}</p>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="label" htmlFor="pp-analysis-mode">{t('pageProtect.analysis.mode')}</label>
              <select
                id="pp-analysis-mode"
                className="input"
                value={settings.analysis_mode || 'manual'}
                onChange={e => setSettings({ ...settings, analysis_mode: e.target.value as PageProtectSettings['analysis_mode'] })}
              >
                <option value="off">{t('pageProtect.analysis.modes.off')}</option>
                <option value="manual">{t('pageProtect.analysis.modes.manual')}</option>
                <option value="auto">{t('pageProtect.analysis.modes.auto')}</option>
              </select>
            </div>
            <div>
              <label className="label" htmlFor="pp-analysis-limit">{t('pageProtect.analysis.llmLimit')}</label>
              <input
                id="pp-analysis-limit"
                type="number"
                min={0}
                className="input"
                value={settings.analysis_llm_max_per_hour ?? 30}
                onChange={e => setSettings({ ...settings, analysis_llm_max_per_hour: Math.max(0, parseInt(e.target.value) || 0) })}
              />
            </div>
          </div>
          <div className="flex items-center gap-2">
            <input
              type="checkbox"
              id="pp-analysis-llm"
              className="rounded border-subtle bg-muted text-primary"
              checked={settings.analysis_llm_enabled ?? true}
              onChange={e => setSettings({ ...settings, analysis_llm_enabled: e.target.checked })}
            />
            <label htmlFor="pp-analysis-llm" className="text-sm">
              <span className="font-medium">{t('pageProtect.analysis.llmEnabled')}</span>
              <p className="text-xs text-muted-foreground">{t('pageProtect.analysis.llmEnabledHelp')}</p>
            </label>
          </div>
        </div>
        <div className="border-t border-border pt-4">
          {(() => {
            const clientHashAvailable = respTransformEnabled && settings.monitoring_enabled && settings.beacon_injection_enabled && settings.beacon_trust_enabled
            const off = !clientHashAvailable ? 'opacity-50 pointer-events-none' : ''
            const inputsOff = !clientHashAvailable || !settings.client_hash_enabled
            return (
              <>
                {!clientHashAvailable && (
                  <div className="mb-3 p-3 rounded bg-amber-500/10 border border-amber-500/30 text-amber-400 text-xs">
                    {t('pageProtect.settings.clientHashRequiresTrust')}
                  </div>
                )}
                <div className={`flex items-center gap-2 mb-3 ${off}`}>
                  <input type="checkbox" id="pp-client-hash" className="rounded border-subtle bg-muted text-primary" checked={settings.client_hash_enabled} onChange={e => setSettings({ ...settings, client_hash_enabled: e.target.checked })} disabled={!clientHashAvailable} />
                  <label htmlFor="pp-client-hash" className="text-sm">
                    <span className="font-medium">{t('pageProtect.settings.clientHash')}</span>
                    <p className="text-xs text-muted-foreground">{t('pageProtect.settings.clientHashHelp')}</p>
                  </label>
                </div>
                <div className={`grid grid-cols-2 gap-4 ${inputsOff ? 'opacity-50 pointer-events-none' : ''}`}>
                  <div>
                    <label className="label" htmlFor="pp-client-sample">{t('pageProtect.settings.clientHashSamplePercent')}</label>
                    <input id="pp-client-sample" type="number" min={0} max={100} className="input" value={settings.client_hash_sample_percent} onChange={e => setSettings({ ...settings, client_hash_sample_percent: parseInt(e.target.value) || 0 })} disabled={inputsOff} />
                    <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.clientHashSamplePercentHelp')}</p>
                  </div>
                  <div>
                    <label className="label" htmlFor="pp-client-upload-max">{t('pageProtect.settings.clientUploadMaxBytes')}</label>
                    <input id="pp-client-upload-max" type="number" min={0} max={2097152} className="input" value={settings.client_upload_max_bytes} onChange={e => setSettings({ ...settings, client_upload_max_bytes: parseInt(e.target.value) || 0 })} disabled={inputsOff} />
                    <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.clientUploadMaxBytesHelp')}</p>
                  </div>
                  <div>
                    <label className="label" htmlFor="pp-client-min-reporters">{t('pageProtect.settings.clientMinReporters')}</label>
                    <input id="pp-client-min-reporters" type="number" min={2} max={100} className="input" value={settings.client_min_reporters} onChange={e => setSettings({ ...settings, client_min_reporters: parseInt(e.target.value) || 0 })} disabled={inputsOff} />
                    <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.clientMinReportersHelp')}</p>
                  </div>
                  <div>
                    <label className="label" htmlFor="pp-client-tickets">{t('pageProtect.settings.clientTicketsPerIp')}</label>
                    <input id="pp-client-tickets" type="number" min={1} max={1000} className="input" value={settings.client_tickets_per_ip_per_hour} onChange={e => setSettings({ ...settings, client_tickets_per_ip_per_hour: parseInt(e.target.value) || 0 })} disabled={inputsOff} />
                    <p className="text-xs text-muted-foreground mt-1">{t('pageProtect.settings.clientTicketsPerIpHelp')}</p>
                  </div>
                </div>
              </>
            )
          })()}
        </div>
        <button type="submit" disabled={saving} className="btn-primary w-full">{saving ? t('pages:pageProtect.settings.saving') : t('pages:pageProtect.settings.saveSettings')}</button>

        <div className="border-t border-border pt-4 mt-4">
          <h4 className="font-semibold mb-1">{t('pages:pageProtect.settings.manualReportCollection')}</h4>
          <p className="text-xs text-muted-foreground mb-2">{t('pages:pageProtect.settings.manualReportCollectionHelp')}</p>
          <button
            type="button"
            onClick={sampleNow}
            disabled={sampling}
            className="btn-secondary text-sm w-full"
          >
            <RefreshCw className={`w-4 h-4 inline me-1 ${sampling ? 'animate-spin' : ''}`} />
            {sampling ? t('pages:pageProtect.settings.sampling') : t('pages:pageProtect.settings.sampleReportsNow')}
          </button>
        </div>

        <p className="text-xs text-muted-foreground">{t('pages:pageProtect.settings.applyConfigHint')}</p>
      </form>
    </div>
  )
}
