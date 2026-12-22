import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Settings } from 'lucide-react'
import { agents, backends, getErrorDetail, listeners } from '../../services/api'

interface GovSettings {
  enabled: boolean
  http_listener_ids: number[]
  http_backend_ids: number[]
  anonymous: 'allow' | 'deny'
  wba_pending_fail_closed: boolean
  revocation_fail_closed: boolean
  propagate_principal: boolean
  approval_ttl_secs: number
  approval_uses: number
  approval_webhook_url: string | null
  approval_link_base_url: string | null
  version?: string | null
  has_webhook_secret?: boolean
}

interface Named { id: number; name: string }

function IdChecklist({ items, value, onChange }: { items: Named[]; value: number[]; onChange: (v: number[]) => void }) {
  return (
    <div className="max-h-40 overflow-auto rounded border border-border p-2 space-y-1">
      {items.map(item => (
        <label key={item.id} className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={value.includes(item.id)} onChange={e => onChange(e.target.checked ? [...value, item.id] : value.filter(v => v !== item.id))} />
          {item.name}
        </label>
      ))}
    </div>
  )
}

export default function SettingsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const [form, setForm] = useState<GovSettings | null>(null)
  const [listenerList, setListenerList] = useState<Named[]>([])
  const [backendList, setBackendList] = useState<Named[]>([])
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    agents.settings.get().then(r => setForm(r.data)).catch(e => setMessage({ ok: false, text: getErrorDetail(e, t('pages:agentGovernance.common.loadFailed')) }))
    listeners.list().then(r => setListenerList(r.data.map((l: { id: number; name: string; bind_port: number }) => ({ id: l.id, name: `${l.name} (:${l.bind_port})` })))).catch(() => setListenerList([]))
    backends.list().then(r => setBackendList(r.data)).catch(() => setBackendList([]))
  }, [t])

  const save = async () => {
    if (!form) return
    setSaving(true)
    setMessage(null)
    try {
      const r = await agents.settings.update({
        enabled: form.enabled,
        http_listener_ids: form.http_listener_ids,
        http_backend_ids: form.http_backend_ids,
        anonymous: form.anonymous,
        wba_pending_fail_closed: form.wba_pending_fail_closed,
        revocation_fail_closed: form.revocation_fail_closed,
        propagate_principal: form.propagate_principal,
        approval_ttl_secs: form.approval_ttl_secs,
        approval_uses: form.approval_uses,
        approval_webhook_url: form.approval_webhook_url || null,
        approval_link_base_url: form.approval_link_base_url || null,
      })
      setForm(r.data)
      setMessage({ ok: true, text: t('pages:agentGovernance.settings.saved') })
      window.dispatchEvent(new Event('feature-flags-changed'))
    } catch (e) {
      setMessage({ ok: false, text: getErrorDetail(e, t('pages:agentGovernance.common.saveFailed')) })
    } finally { setSaving(false) }
  }

  if (!form) return message ? <p className="text-sm text-red-400">{message.text}</p> : <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h2 className="text-lg font-semibold flex items-center gap-2"><Settings className="h-5 w-5 text-primary" /> {t('pages:agentGovernance.settings.title')}</h2>
        {form.version && <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.settings.version', { version: form.version })}</p>}
      </div>

      <div className="card p-4 space-y-3">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
          <span className="text-sm font-medium">{t('pages:agentGovernance.settings.enabled')}</span>
        </label>
        <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.settings.enabledHelp')}</p>
      </div>

      <div className="card p-4 space-y-3">
        <h3 className="font-semibold">{t('pages:agentGovernance.settings.httpTitle')}</h3>
        <p className="text-xs text-muted-foreground">{t('pages:agentGovernance.settings.httpHelp')}</p>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">{t('pages:agentGovernance.settings.listeners')}</label>
            <IdChecklist items={listenerList} value={form.http_listener_ids} onChange={v => setForm({ ...form, http_listener_ids: v })} />
          </div>
          <div>
            <label className="label">{t('pages:agentGovernance.settings.backends')}</label>
            <IdChecklist items={backendList} value={form.http_backend_ids} onChange={v => setForm({ ...form, http_backend_ids: v })} />
          </div>
        </div>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">{t('pages:agentGovernance.settings.anonymous')}</label>
            <select className="input w-full" value={form.anonymous} onChange={e => setForm({ ...form, anonymous: e.target.value as 'allow' | 'deny' })}>
              <option value="deny">{t('pages:agentGovernance.settings.anonymousDeny')}</option>
              <option value="allow">{t('pages:agentGovernance.settings.anonymousAllow')}</option>
            </select>
          </div>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.wba_pending_fail_closed} onChange={e => setForm({ ...form, wba_pending_fail_closed: e.target.checked })} />
          {t('pages:agentGovernance.settings.wbaFailClosed')}
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.revocation_fail_closed} onChange={e => setForm({ ...form, revocation_fail_closed: e.target.checked })} />
          {t('pages:agentGovernance.settings.revocationFailClosed')}
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.propagate_principal} onChange={e => setForm({ ...form, propagate_principal: e.target.checked })} />
          {t('pages:agentGovernance.settings.propagatePrincipal')}
        </label>
      </div>

      <div className="card p-4 space-y-3">
        <h3 className="font-semibold">{t('pages:agentGovernance.settings.approvalsTitle')}</h3>
        <div className="grid grid-cols-2 gap-4">
          <div>
            <label className="label">{t('pages:agentGovernance.settings.approvalTtl')}</label>
            <input className="input w-full" type="number" min={30} max={604800} value={form.approval_ttl_secs} onChange={e => setForm({ ...form, approval_ttl_secs: Number(e.target.value) || 900 })} />
          </div>
          <div>
            <label className="label">{t('pages:agentGovernance.settings.approvalUses')}</label>
            <input className="input w-full" type="number" min={1} max={100} value={form.approval_uses} onChange={e => setForm({ ...form, approval_uses: Number(e.target.value) || 1 })} />
          </div>
        </div>
        <div>
          <label className="label">{t('pages:agentGovernance.settings.webhookUrl')}</label>
          <input className="input w-full" value={form.approval_webhook_url || ''} onChange={e => setForm({ ...form, approval_webhook_url: e.target.value })} placeholder="https://hooks.example.com/corex" />
          <p className="text-xs text-muted-foreground mt-1">
            {t('pages:agentGovernance.settings.webhookHelp')}
            {form.has_webhook_secret && ` ${t('pages:agentGovernance.settings.webhookSecretSet')}`}
          </p>
        </div>
        <div>
          <label className="label">{t('pages:agentGovernance.settings.linkBaseUrl')}</label>
          <input className="input w-full" value={form.approval_link_base_url || ''} onChange={e => setForm({ ...form, approval_link_base_url: e.target.value })} placeholder={window.location.origin} />
          <p className="text-xs text-muted-foreground mt-1">{t('pages:agentGovernance.settings.linkBaseUrlHelp')}</p>
        </div>
      </div>

      <div className="flex items-center gap-3">
        <button className="btn-primary" onClick={() => void save()} disabled={saving}>{saving ? t('common:actions.saving') : t('common:actions.save')}</button>
        {message && <p className={`text-sm ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>}
      </div>
    </div>
  )
}
