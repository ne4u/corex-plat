import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ShieldAlert, Settings as SettingsIcon, Activity, ListOrdered, Save, RefreshCw, CheckCircle2 } from 'lucide-react'
import { crowdsec, getErrorDetail } from '../services/api'
import { Tabs } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'

interface CrowdsecSettings {
  enabled: boolean
  lapi_url: string
  api_key_configured: boolean
  tls_verify: boolean
  scopes: string[]
  cti_api_key_configured: boolean
  cti_enabled: boolean
}

interface CrowdsecStatus {
  enabled?: boolean
  lapi_url?: string
  cti_enabled?: boolean
  last_success_at?: number | null
  last_error?: string | null
  cti_last_error?: string | null
  decision_counts?: { total?: number; by_type?: Record<string, number> }
  cti_cache_size?: number
  poller_running?: boolean
  decisions?: CrowdsecDecision[]
}

interface CrowdsecDecision {
  id: number
  scope: string
  value: string
  type: string
  scenario: string
  origin: string
  ttl_secs: number
}

type TabId = 'settings' | 'status' | 'decisions'

export default function CrowdSec() {
  const { t } = useTranslation(['pages', 'common'])
  const [tab, setTab] = useState<TabId>('settings')
  const [settings, setSettings] = useState<CrowdsecSettings | null>(null)
  const [error, setError] = useState('')
  const [success, setSuccess] = useState('')

  const loadSettings = useCallback(async () => {
    try {
      const res = await crowdsec.settings.get()
      setSettings(res.data)
    } catch (e) {
      setError(getErrorDetail(e))
    }
  }, [])

  useEffect(() => { loadSettings() }, [loadSettings])

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <ShieldAlert className="w-6 h-6 text-primary" />
        <div>
          <h1 className="text-2xl font-bold">{t('pages:crowdsec.title')}</h1>
          <p className="text-sm text-secondary-foreground mt-1">{t('pages:crowdsec.subtitle')}</p>
        </div>
      </div>

      {error && <div className="bg-red-500/10 border border-red-500/30 text-red-400 rounded p-3 text-sm">{error}</div>}
      {success && <div className="bg-green-500/10 border border-green-500/30 text-green-400 rounded p-3 text-sm">{success}</div>}

      <Tabs
        tabs={[
          { id: 'settings', label: t('pages:crowdsec.tabs.settings'), icon: SettingsIcon },
          { id: 'status', label: t('pages:crowdsec.tabs.status'), icon: Activity },
          { id: 'decisions', label: t('pages:crowdsec.tabs.decisions'), icon: ListOrdered },
        ]}
        active={tab}
        onChange={(id) => setTab(id as TabId)}
      />

      {tab === 'settings' && settings && (
        <SettingsTab
          settings={settings}
          onChange={loadSettings}
          onError={setError}
          onSuccess={setSuccess}
        />
      )}
      {tab === 'status' && <StatusTab onError={setError} />}
      {tab === 'decisions' && <DecisionsTab onError={setError} />}
    </div>
  )
}

function SettingsTab({ settings, onChange, onError, onSuccess }: {
  settings: CrowdsecSettings
  onChange: () => void
  onError: (msg: string) => void
  onSuccess: (msg: string) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const [enabled, setEnabled] = useState(settings.enabled)
  const [lapiUrl, setLapiUrl] = useState(settings.lapi_url)
  const [apiKey, setApiKey] = useState('')
  const [tlsVerify, setTlsVerify] = useState(settings.tls_verify)
  const [scopes, setScopes] = useState<string[]>(settings.scopes?.length ? settings.scopes : ['ip', 'range'])
  const [ctiEnabled, setCtiEnabled] = useState(settings.cti_enabled)
  const [ctiKey, setCtiKey] = useState('')
  const [saving, setSaving] = useState(false)
  const [testing, setTesting] = useState(false)
  const [testingCti, setTestingCti] = useState(false)

  useEffect(() => {
    setEnabled(settings.enabled)
    setLapiUrl(settings.lapi_url)
    setTlsVerify(settings.tls_verify)
    setScopes(settings.scopes?.length ? settings.scopes : ['ip', 'range'])
    setCtiEnabled(settings.cti_enabled)
    setApiKey('')
    setCtiKey('')
  }, [settings])

  const toggleScope = (scope: string) => {
    setScopes((prev) =>
      prev.includes(scope) ? prev.filter((s) => s !== scope) : [...prev, scope]
    )
  }

  const save = async () => {
    setSaving(true)
    onError('')
    onSuccess('')
    try {
      const payload: Record<string, unknown> = {
        enabled,
        lapi_url: lapiUrl,
        tls_verify: tlsVerify,
        scopes,
        cti_enabled: ctiEnabled,
      }
      if (apiKey) payload.api_key = apiKey
      if (ctiKey) payload.cti_api_key = ctiKey
      await crowdsec.settings.update(payload)
      onSuccess(t('pages:crowdsec.settings.saved'))
      onChange()
    } catch (e) {
      onError(getErrorDetail(e))
    } finally {
      setSaving(false)
    }
  }

  const testLapi = async () => {
    setTesting(true)
    onError('')
    onSuccess('')
    try {
      const res = await crowdsec.test({
        lapi_url: lapiUrl || undefined,
        api_key: apiKey || undefined,
        tls_verify: tlsVerify,
      })
      if (res.data?.ok) {
        onSuccess(t('pages:crowdsec.settings.testOk'))
      } else {
        onError(res.data?.error || t('pages:crowdsec.settings.testFailed'))
      }
    } catch (e) {
      onError(getErrorDetail(e))
    } finally {
      setTesting(false)
    }
  }

  const testCti = async () => {
    setTestingCti(true)
    onError('')
    onSuccess('')
    try {
      const res = await crowdsec.testCti({
        cti_api_key: ctiKey || undefined,
      })
      if (res.data?.ok) {
        onSuccess(t('pages:crowdsec.settings.testCtiOk', { score: res.data.score ?? 0 }))
      } else {
        onError(res.data?.error || t('pages:crowdsec.settings.testCtiFailed'))
      }
    } catch (e) {
      onError(getErrorDetail(e))
    } finally {
      setTestingCti(false)
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
      <p className="text-sm text-secondary-foreground">{t('pages:crowdsec.settings.help')}</p>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t('pages:crowdsec.settings.enabled')}
      </label>

      <div>
        <label className="block text-sm font-medium mb-1">{t('pages:crowdsec.settings.lapiUrl')}</label>
        <input
          className="input w-full"
          value={lapiUrl}
          onChange={(e) => setLapiUrl(e.target.value)}
          placeholder="https://crowdsec:8080"
        />
      </div>

      <div>
        <label className="block text-sm font-medium mb-1">{t('pages:crowdsec.settings.apiKey')}</label>
        <input
          className="input w-full"
          type="password"
          value={apiKey}
          onChange={(e) => setApiKey(e.target.value)}
          placeholder={settings.api_key_configured
            ? t('pages:crowdsec.settings.secretConfigured')
            : t('pages:crowdsec.settings.secretPlaceholder')}
        />
      </div>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={tlsVerify} onChange={(e) => setTlsVerify(e.target.checked)} />
        {t('pages:crowdsec.settings.tlsVerify')}
      </label>

      <div>
        <div className="text-sm font-medium mb-2">{t('pages:crowdsec.settings.scopes')}</div>
        <div className="flex gap-4">
          {['ip', 'range'].map((scope) => (
            <label key={scope} className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={scopes.includes(scope)}
                onChange={() => toggleScope(scope)}
              />
              {scope}
            </label>
          ))}
        </div>
      </div>

      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
        <h2 className="text-lg font-semibold">{t('pages:crowdsec.settings.ctiTitle')}</h2>
        <p className="text-sm text-secondary-foreground">{t('pages:crowdsec.settings.ctiHelp')}</p>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={ctiEnabled} onChange={(e) => setCtiEnabled(e.target.checked)} />
          {t('pages:crowdsec.settings.ctiEnabled')}
        </label>
        <div>
          <label className="block text-sm font-medium mb-1">{t('pages:crowdsec.settings.ctiApiKey')}</label>
          <input
            className="input w-full"
            type="password"
            value={ctiKey}
            onChange={(e) => setCtiKey(e.target.value)}
            placeholder={settings.cti_api_key_configured
              ? t('pages:crowdsec.settings.secretConfigured')
              : t('pages:crowdsec.settings.secretPlaceholder')}
          />
        </div>
      </div>

      <div className="flex flex-wrap gap-2">
        <button className="btn-primary inline-flex items-center gap-2" onClick={save} disabled={saving}>
          <Save className="w-4 h-4" />
          {saving ? t('common:actions.saving') : t('common:actions.save')}
        </button>
        <button className="btn-secondary inline-flex items-center gap-2" onClick={testLapi} disabled={testing}>
          <CheckCircle2 className="w-4 h-4" />
          {testing ? t('pages:crowdsec.settings.testing') : t('pages:crowdsec.settings.testLapi')}
        </button>
        <button className="btn-secondary inline-flex items-center gap-2" onClick={testCti} disabled={testingCti}>
          <CheckCircle2 className="w-4 h-4" />
          {testingCti ? t('pages:crowdsec.settings.testing') : t('pages:crowdsec.settings.testCti')}
        </button>
      </div>
    </div>
  )
}

function StatusTab({ onError }: { onError: (msg: string) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [status, setStatus] = useState<CrowdsecStatus | null>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    onError('')
    try {
      const res = await crowdsec.status()
      setStatus(res.data)
    } catch (e) {
      setStatus(null)
      onError(getErrorDetail(e))
    } finally {
      setLoading(false)
    }
  }, [onError])

  useEffect(() => { load() }, [load])

  const lastSync = status?.last_success_at
    ? formatDateTime(new Date(status.last_success_at * 1000).toISOString())
    : t('pages:crowdsec.status.never')

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-secondary-foreground">{t('pages:crowdsec.status.help')}</p>
        <button className="btn-secondary inline-flex items-center gap-2" onClick={load} disabled={loading}>
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          {t('common:actions.refresh')}
        </button>
      </div>
      {status && (
        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-sm">
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.enabled')}</dt><dd>{status.enabled ? t('common:actions.yes') : t('common:actions.no')}</dd></div>
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.poller')}</dt><dd>{status.poller_running ? t('pages:crowdsec.status.running') : t('pages:crowdsec.status.stopped')}</dd></div>
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.lastSync')}</dt><dd>{lastSync}</dd></div>
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.decisions')}</dt><dd>{status.decision_counts?.total ?? 0}</dd></div>
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.cti')}</dt><dd>{status.cti_enabled ? t('common:actions.yes') : t('common:actions.no')}</dd></div>
          <div><dt className="text-secondary-foreground">{t('pages:crowdsec.status.ctiCache')}</dt><dd>{status.cti_cache_size ?? 0}</dd></div>
          {status.last_error && (
            <div className="sm:col-span-2"><dt className="text-secondary-foreground">{t('pages:crowdsec.status.lapiError')}</dt><dd className="text-red-400">{status.last_error}</dd></div>
          )}
          {status.cti_last_error && (
            <div className="sm:col-span-2"><dt className="text-secondary-foreground">{t('pages:crowdsec.status.ctiError')}</dt><dd className="text-red-400">{status.cti_last_error}</dd></div>
          )}
        </dl>
      )}
    </div>
  )
}

function DecisionsTab({ onError }: { onError: (msg: string) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [rows, setRows] = useState<CrowdsecDecision[]>([])
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    onError('')
    try {
      const res = await crowdsec.decisions()
      setRows(res.data?.decisions || [])
    } catch (e) {
      setRows([])
      onError(getErrorDetail(e))
    } finally {
      setLoading(false)
    }
  }, [onError])

  useEffect(() => { load() }, [load])

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
      <div className="flex items-center justify-between">
        <p className="text-sm text-secondary-foreground">{t('pages:crowdsec.decisions.help')}</p>
        <button className="btn-secondary inline-flex items-center gap-2" onClick={load} disabled={loading}>
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          {t('common:actions.refresh')}
        </button>
      </div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-secondary-foreground border-b border-border">
              <th className="py-2 pe-3">{t('pages:crowdsec.decisions.value')}</th>
              <th className="py-2 pe-3">{t('pages:crowdsec.decisions.scope')}</th>
              <th className="py-2 pe-3">{t('pages:crowdsec.decisions.type')}</th>
              <th className="py-2 pe-3">{t('pages:crowdsec.decisions.scenario')}</th>
              <th className="py-2 pe-3">{t('pages:crowdsec.decisions.origin')}</th>
              <th className="py-2">{t('pages:crowdsec.decisions.ttl')}</th>
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-6 text-secondary-foreground">{t('pages:crowdsec.decisions.empty')}</td>
              </tr>
            ) : rows.map((row) => (
              <tr key={row.id} className="border-b border-border/60">
                <td className="py-2 pe-3 font-mono">{row.value}</td>
                <td className="py-2 pe-3">{row.scope}</td>
                <td className="py-2 pe-3">{row.type}</td>
                <td className="py-2 pe-3">{row.scenario || '—'}</td>
                <td className="py-2 pe-3">{row.origin || '—'}</td>
                <td className="py-2">{row.ttl_secs}s</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  )
}
