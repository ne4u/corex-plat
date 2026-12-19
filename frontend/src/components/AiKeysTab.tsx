import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { KeyRound, Trash2, PlugZap } from 'lucide-react'
import { ai, AiProvider, getErrorDetail } from '../services/api'
import { IconButton, Badge } from './ui'

interface AiCredential {
  id: number
  provider: AiProvider
  label: string | null
  key_last4: string | null
  default_model: string | null
  enabled: boolean
  last_used_at: string | null
}

interface ProviderInfo {
  id: AiProvider
  label: string
  default_model: string
}

const PERSONAL_PROVIDERS: AiProvider[] = [
  'openai', 'anthropic', 'google', 'xai', 'openrouter', 'mistral', 'deepseek', 'groq', 'oneminai',
]

export default function AiKeysTab() {
  const { t } = useTranslation(['profile', 'common'])
  const [creds, setCreds] = useState<AiCredential[]>([])
  const [providers, setProviders] = useState<ProviderInfo[]>([])
  const [allowed, setAllowed] = useState(true)
  const [chatEnabled, setChatEnabled] = useState(false)
  const [provider, setProvider] = useState<AiProvider>('openai')
  const [apiKey, setApiKey] = useState('')
  const [model, setModel] = useState('')
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  const load = () => {
    ai.myCredentials.list().then((r) => setCreds(r.data)).catch(() => setCreds([]))
    ai.status()
      .then((r) => {
        setAllowed(r.data.allow_user_keys)
        setChatEnabled(r.data.chat_enabled)
        setProviders(r.data.providers || [])
      })
      .catch(() => {})
  }

  useEffect(load, [])

  const defaultModel = providers.find((p) => p.id === provider)?.default_model || ''

  const save = async () => {
    setSaving(true)
    setMessage(null)
    try {
      await ai.myCredentials.upsert({ provider, api_key: apiKey.trim(), default_model: model.trim() || null })
      setApiKey('')
      setModel('')
      setMessage({ ok: true, text: t('profile:aiKeys.saved') })
      load()
      window.dispatchEvent(new CustomEvent('ai-settings-changed'))
    } catch (err) {
      setMessage({ ok: false, text: getErrorDetail(err, t('common:errors.saveFailed')) })
    } finally {
      setSaving(false)
    }
  }

  const test = async (id: number) => {
    setMessage(null)
    try {
      const r = await ai.myCredentials.test(id)
      setMessage({ ok: r.data.ok, text: r.data.ok ? t('profile:aiKeys.testOk', { detail: r.data.detail }) : r.data.detail })
    } catch (err) {
      setMessage({ ok: false, text: getErrorDetail(err, t('profile:aiKeys.testFailed')) })
    }
  }

  const remove = async (id: number) => {
    await ai.myCredentials.remove(id).catch(() => {})
    load()
    window.dispatchEvent(new CustomEvent('ai-settings-changed'))
  }

  return (
    <div className="space-y-4">
      <h3 className="text-lg font-semibold flex items-center gap-2">
        <KeyRound className="h-5 w-5 text-primary" /> {t('profile:aiKeys.title')}
      </h3>
      <p className="text-sm text-muted-foreground">{t('profile:aiKeys.description')}</p>
      {!chatEnabled && <p className="text-xs text-amber-400">{t('profile:aiKeys.chatDisabled')}</p>}

      {creds.length > 0 && (
        <div className="space-y-2">
          {creds.map((c) => (
            <div key={c.id} className="flex items-center gap-2 rounded-lg border border-border p-3 text-sm">
              <div className="flex-1 min-w-0">
                <p className="font-medium">{providers.find((p) => p.id === c.provider)?.label || c.provider}</p>
                <p className="text-xs text-muted-foreground font-mono truncate">
                  ••••{c.key_last4 || ''} · {c.default_model || t('profile:aiKeys.providerDefault')}
                </p>
              </div>
              {!c.enabled && <Badge size="sm">{t('profile:aiKeys.disabled')}</Badge>}
              <IconButton icon={PlugZap} aria-label={t('common:actions.test')} onClick={() => test(c.id)} />
              <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(c.id)} />
            </div>
          ))}
        </div>
      )}

      {allowed ? (
        <div className="rounded-lg border border-border bg-card p-4 shadow-sm space-y-3">
          <h4 className="text-sm font-semibold">{t('profile:aiKeys.addTitle')}</h4>
          <div>
            <label className="label" htmlFor="ai-key-provider">{t('profile:aiKeys.provider')}</label>
            <select
              id="ai-key-provider"
              className="input w-full"
              value={provider}
              onChange={(e) => setProvider(e.target.value as AiProvider)}
            >
              {PERSONAL_PROVIDERS.map((p) => (
                <option key={p} value={p}>{providers.find((x) => x.id === p)?.label || p}</option>
              ))}
            </select>
          </div>
          <div>
            <label className="label" htmlFor="ai-key-value">{t('profile:aiKeys.apiKey')}</label>
            <input
              id="ai-key-value"
              type="password"
              autoComplete="off"
              className="input w-full font-mono"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
            />
          </div>
          <div>
            <label className="label" htmlFor="ai-key-model">{t('profile:aiKeys.model')}</label>
            <input
              id="ai-key-model"
              className="input w-full font-mono"
              placeholder={defaultModel}
              value={model}
              onChange={(e) => setModel(e.target.value)}
            />
          </div>
          <p className="text-xs text-muted-foreground">{t('profile:aiKeys.storageNote')}</p>
          <button className="btn-primary" onClick={save} disabled={saving || !apiKey.trim()}>
            {saving ? t('common:actions.saving') : t('common:actions.save')}
          </button>
        </div>
      ) : (
        <p className="text-sm text-muted-foreground">{t('profile:aiKeys.notAllowed')}</p>
      )}
      {message && <p className={`text-sm ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>}
    </div>
  )
}
