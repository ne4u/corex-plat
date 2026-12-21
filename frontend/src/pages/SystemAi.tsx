import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Bot, Plus, Pencil, Trash2, PlugZap, X } from 'lucide-react'
import { ai, AiProvider, getErrorDetail } from '../services/api'
import { useNotifications } from '../contexts/NotificationContext'
import { useDateTime } from '../contexts/DateTimeContext'
import { Badge, IconButton } from '../components/ui'
import ModelCombobox from '../components/ModelCombobox'

interface OrgCredential {
  id: number
  provider: AiProvider
  label: string | null
  key_last4: string | null
  base_url: string | null
  default_model: string | null
  enabled: boolean
  last_used_at: string | null
}

interface AiSettingsState {
  chat_enabled: boolean
  allow_user_keys: boolean
  chat_org_credential_id: number | null
  analysis_credential_id: number | null
}

interface ProviderInfo {
  id: AiProvider
  label: string
  default_model: string
}

interface FormState {
  id: number | null
  provider: AiProvider
  label: string
  api_key: string
  base_url: string
  default_model: string
  enabled: boolean
}

const EMPTY_FORM: FormState = {
  id: null, provider: 'openai', label: '', api_key: '', base_url: '', default_model: '', enabled: true,
}

const ALL_PROVIDERS: AiProvider[] = [
  'openai', 'anthropic', 'google', 'xai', 'openrouter', 'mistral', 'deepseek', 'groq', 'oneminai', 'openai_compatible',
]

export default function SystemAi() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const { formatDateTime } = useDateTime()
  const [settings, setSettings] = useState<AiSettingsState | null>(null)
  const [creds, setCreds] = useState<OrgCredential[]>([])
  const [providers, setProviders] = useState<ProviderInfo[]>([])
  const [models, setModels] = useState<string[]>([])
  const [form, setForm] = useState<FormState | null>(null)
  const [saving, setSaving] = useState(false)

  const notifyError = useCallback(
    (err: unknown, fallback: string) =>
      addNotification({ type: 'error', title: t('pages:system.ai.title'), message: getErrorDetail(err, fallback) }),
    [addNotification, t],
  )

  const load = useCallback(() => {
    ai.settings.get().then((r) => setSettings(r.data)).catch((err) => notifyError(err, t('common:errors.loadFailed')))
    ai.credentials.list().then((r) => setCreds(r.data)).catch(() => setCreds([]))
    ai.status().then((r) => setProviders(r.data.providers || [])).catch(() => {})
  }, [notifyError, t])

  useEffect(load, [load])

  // Model suggestions for the provider being edited (same source as the AI chat drawer).
  const formProvider = form?.provider
  const hasSavedKey = formProvider ? creds.some((c) => c.provider === formProvider && c.enabled) : false
  useEffect(() => {
    setModels([])
    if (!formProvider || !hasSavedKey) return
    let stale = false
    ai.models(formProvider)
      .then((r) => { if (!stale) setModels(r.data.models || []) })
      .catch(() => { if (!stale) setModels([]) })
    return () => { stale = true }
  }, [formProvider, hasSavedKey])

  const providerLabel = (p: string) => providers.find((x) => x.id === p)?.label || p

  const changed = () => window.dispatchEvent(new CustomEvent('ai-settings-changed'))

  const updateSettings = async (patch: Partial<AiSettingsState>) => {
    if (!settings) return
    const next = { ...settings, ...patch }
    setSettings(next)
    try {
      const r = await ai.settings.update(next)
      setSettings(r.data)
      changed()
    } catch (err) {
      notifyError(err, t('common:errors.saveFailed'))
      load()
    }
  }

  const saveForm = async () => {
    if (!form) return
    setSaving(true)
    const fields = {
      label: form.label.trim() || null,
      base_url: form.provider === 'openai_compatible' ? form.base_url.trim() || null : null,
      default_model: form.default_model.trim() || null,
      enabled: form.enabled,
    }
    const apiKey = form.api_key.trim()
    try {
      if (form.id == null) {
        await ai.credentials.create({ ...fields, provider: form.provider, api_key: apiKey })
      } else {
        await ai.credentials.update(form.id, apiKey ? { ...fields, api_key: apiKey } : fields)
      }
      setForm(null)
      load()
      changed()
    } catch (err) {
      notifyError(err, t('common:errors.saveFailed'))
    } finally {
      setSaving(false)
    }
  }

  const test = async (id: number) => {
    try {
      const r = await ai.credentials.test(id)
      addNotification({
        type: r.data.ok ? 'success' : 'error',
        title: t('pages:system.ai.testTitle'),
        message: r.data.detail,
      })
    } catch (err) {
      notifyError(err, t('pages:system.ai.testFailed'))
    }
  }

  const remove = async (id: number) => {
    if (!window.confirm(t('pages:system.ai.confirmDelete'))) return
    try {
      await ai.credentials.remove(id)
      load()
      changed()
    } catch (err) {
      notifyError(err, t('common:errors.deleteFailed'))
    }
  }

  const credentialSelect = (id: string, value: number | null, onChange: (v: number | null) => void) => (
    <select
      id={id}
      className="input w-full"
      value={value ?? ''}
      onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}
    >
      <option value="">{t('pages:system.ai.firstEnabled')}</option>
      {creds.map((c) => (
        <option key={c.id} value={c.id}>
          {c.label || providerLabel(c.provider)} (••••{c.key_last4 || ''})
        </option>
      ))}
    </select>
  )

  return (
    <div className="space-y-6">
      <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-4">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Bot className="h-5 w-5 text-primary" /> {t('pages:system.ai.title')}
        </h2>
        <p className="text-sm text-muted-foreground">{t('pages:system.ai.description')}</p>
        {settings && (
          <div className="grid gap-4 md:grid-cols-2">
            <label className="flex items-start gap-3">
              <input
                type="checkbox"
                className="mt-1"
                checked={settings.chat_enabled}
                onChange={(e) => updateSettings({ chat_enabled: e.target.checked })}
              />
              <span>
                <span className="block text-sm font-medium">{t('pages:system.ai.chatEnabled')}</span>
                <span className="block text-xs text-muted-foreground">{t('pages:system.ai.chatEnabledHelp')}</span>
              </span>
            </label>
            <label className="flex items-start gap-3">
              <input
                type="checkbox"
                className="mt-1"
                checked={settings.allow_user_keys}
                onChange={(e) => updateSettings({ allow_user_keys: e.target.checked })}
              />
              <span>
                <span className="block text-sm font-medium">{t('pages:system.ai.allowUserKeys')}</span>
                <span className="block text-xs text-muted-foreground">{t('pages:system.ai.allowUserKeysHelp')}</span>
              </span>
            </label>
            <div>
              <label className="label" htmlFor="ai-chat-cred">{t('pages:system.ai.chatCredential')}</label>
              {credentialSelect('ai-chat-cred', settings.chat_org_credential_id, (v) =>
                updateSettings({ chat_org_credential_id: v }),
              )}
            </div>
            <div>
              <label className="label" htmlFor="ai-analysis-cred">{t('pages:system.ai.analysisCredential')}</label>
              {credentialSelect('ai-analysis-cred', settings.analysis_credential_id, (v) =>
                updateSettings({ analysis_credential_id: v }),
              )}
            </div>
          </div>
        )}
        <p className="text-xs text-muted-foreground">{t('pages:system.ai.mcpNote')}</p>
      </div>

      <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="font-semibold">{t('pages:system.ai.orgKeys')}</h3>
          <button className="btn-primary flex items-center gap-1 text-sm" onClick={() => setForm({ ...EMPTY_FORM })}>
            <Plus className="h-4 w-4" /> {t('pages:system.ai.addKey')}
          </button>
        </div>
        {creds.length === 0 ? (
          <p className="text-sm text-muted-foreground">{t('pages:system.ai.noKeys')}</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-start text-xs text-muted-foreground border-b border-border">
                  <th className="py-2 text-start">{t('pages:system.ai.provider')}</th>
                  <th className="py-2 text-start">{t('pages:system.ai.label')}</th>
                  <th className="py-2 text-start">{t('pages:system.ai.key')}</th>
                  <th className="py-2 text-start">{t('pages:system.ai.model')}</th>
                  <th className="py-2 text-start">{t('pages:system.ai.lastUsed')}</th>
                  <th className="py-2 text-end">{t('common:table.actions')}</th>
                </tr>
              </thead>
              <tbody>
                {creds.map((c) => (
                  <tr key={c.id} className="border-b border-border/50">
                    <td className="py-2">
                      {providerLabel(c.provider)}
                      {!c.enabled && <Badge size="sm" className="ms-2">{t('common:status.disabled')}</Badge>}
                      {c.base_url && <p className="text-xs text-muted-foreground font-mono truncate max-w-xs">{c.base_url}</p>}
                    </td>
                    <td className="py-2">{c.label || '-'}</td>
                    <td className="py-2 font-mono">••••{c.key_last4 || ''}</td>
                    <td className="py-2 font-mono text-xs">{c.default_model || t('pages:system.ai.providerDefault')}</td>
                    <td className="py-2 text-xs">{c.last_used_at ? formatDateTime(c.last_used_at) : t('common:time.never')}</td>
                    <td className="py-2">
                      <div className="flex justify-end gap-1">
                        <IconButton icon={PlugZap} aria-label={t('common:actions.test')} onClick={() => test(c.id)} />
                        <IconButton
                          icon={Pencil}
                          aria-label={t('common:actions.edit')}
                          onClick={() =>
                            setForm({
                              id: c.id,
                              provider: c.provider,
                              label: c.label || '',
                              api_key: '',
                              base_url: c.base_url || '',
                              default_model: c.default_model || '',
                              enabled: c.enabled,
                            })
                          }
                        />
                        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(c.id)} />
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {form && (
          <div className="rounded-lg border border-border p-4 space-y-3" role="form" aria-label={t('pages:system.ai.addKey')}>
            <div className="flex items-center justify-between">
              <h4 className="text-sm font-semibold">{form.id == null ? t('pages:system.ai.addKey') : t('pages:system.ai.editKey')}</h4>
              <IconButton icon={X} aria-label={t('common:actions.cancel')} onClick={() => setForm(null)} />
            </div>
            <div className="grid gap-3 md:grid-cols-2">
              <div>
                <label className="label" htmlFor="ai-form-provider">{t('pages:system.ai.provider')}</label>
                <select
                  id="ai-form-provider"
                  className="input w-full"
                  value={form.provider}
                  disabled={form.id != null}
                  onChange={(e) => setForm({ ...form, provider: e.target.value as AiProvider })}
                >
                  {ALL_PROVIDERS.map((p) => <option key={p} value={p}>{providerLabel(p)}</option>)}
                </select>
              </div>
              <div>
                <label className="label" htmlFor="ai-form-label">{t('pages:system.ai.label')}</label>
                <input id="ai-form-label" className="input w-full" value={form.label} onChange={(e) => setForm({ ...form, label: e.target.value })} />
              </div>
              <div>
                <label className="label" htmlFor="ai-form-key">{t('pages:system.ai.key')}</label>
                <input
                  id="ai-form-key"
                  type="password"
                  autoComplete="off"
                  className="input w-full font-mono"
                  placeholder={form.id != null ? t('pages:system.ai.keepKey') : ''}
                  value={form.api_key}
                  onChange={(e) => setForm({ ...form, api_key: e.target.value })}
                />
              </div>
              <div>
                <label className="label" htmlFor="ai-form-model">{t('pages:system.ai.model')}</label>
                <ModelCombobox
                  id="ai-form-model"
                  inputClassName="font-mono"
                  options={models}
                  placeholder={providers.find((p) => p.id === form.provider)?.default_model || ''}
                  value={form.default_model}
                  onChange={(v) => setForm({ ...form, default_model: v })}
                />
              </div>
              {form.provider === 'openai_compatible' && (
                <div className="md:col-span-2">
                  <label className="label" htmlFor="ai-form-base">{t('pages:system.ai.baseUrl')}</label>
                  <input
                    id="ai-form-base"
                    className="input w-full font-mono"
                    placeholder="https://my-resource.openai.azure.com/openai/deployments/my-deployment"
                    value={form.base_url}
                    onChange={(e) => setForm({ ...form, base_url: e.target.value })}
                  />
                  <p className="text-xs text-muted-foreground mt-1">{t('pages:system.ai.baseUrlHelp')}</p>
                </div>
              )}
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={form.enabled} onChange={(e) => setForm({ ...form, enabled: e.target.checked })} />
              {t('common:status.enabled')}
            </label>
            <div className="flex gap-2">
              <button
                className="btn-primary"
                onClick={saveForm}
                disabled={saving || (form.id == null && !form.api_key.trim())}
              >
                {saving ? t('common:actions.saving') : t('common:actions.save')}
              </button>
              <button className="btn-secondary" onClick={() => setForm(null)}>{t('common:actions.cancel')}</button>
            </div>
          </div>
        )}
      </div>
    </div>
  )
}
