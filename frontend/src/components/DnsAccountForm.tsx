import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { dns, getErrorDetail } from '../services/api'
import LabelWithTooltip from './LabelWithTooltip'

export interface DnsProviderField {
  name: string
  label: string
  type: string
  required?: boolean
  help?: string
  options?: string[]
}

export interface DnsProviderMeta {
  id: string
  name: string
  acme_sh?: { env?: DnsProviderField[]; custom_code?: boolean; custom_env?: boolean }
  certbot?: { credentials_keys?: DnsProviderField[]; custom_plugin?: boolean; custom_credentials?: boolean }
  lexicon_provider?: string | null
  record_management?: boolean
  record_fields?: DnsProviderField[]
  record_note?: string | null
}

interface Props {
  providers: DnsProviderMeta[]
  client: 'acme.sh' | 'certbot'
  accountId?: number
  initialProvider?: string
  initialName?: string
  submitLabel?: string
  onSaved: (account: any) => void
  onCancel?: () => void
}

function accountFields(provider: DnsProviderMeta | undefined): DnsProviderField[] {
  if (!provider) return []
  const base = provider.acme_sh?.env || []
  const extra = provider.record_fields || []
  const seen = new Set(base.map((f) => f.name))
  return [...base, ...extra.filter((f) => !seen.has(f.name))]
}

export default function DnsAccountForm({
  providers, client, accountId, initialProvider = '', initialName = '', submitLabel, onSaved, onCancel,
}: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [name, setName] = useState(initialName)
  const [providerId, setProviderId] = useState(initialProvider)
  const [values, setValues] = useState<Record<string, string>>({})
  const [customCode, setCustomCode] = useState('')
  const [customPlugin, setCustomPlugin] = useState('')
  const [customFields, setCustomFields] = useState<{ key: string; value: string }[]>([{ key: '', value: '' }])
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const provider = useMemo(() => providers.find((p) => p.id === providerId), [providers, providerId])
  const fields = accountFields(provider)
  const isCustom = providerId === 'custom'

  useEffect(() => {
    const next: Record<string, string> = {}
    for (const field of fields) next[field.name] = values[field.name] || ''
    setValues(next)
    // Reset when the provider changes; keep typed values for the same provider.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [providerId])

  const fillPublicIp = async (fieldName: string) => {
    try {
      const res = await dns.publicIp()
      const ip = res.data?.ipv4 || res.data?.ipv6
      if (!ip) {
        setError(t('pages:dns.errors.publicIpUnavailable'))
        return
      }
      setValues((prev) => ({ ...prev, [fieldName]: ip }))
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.publicIpUnavailable')))
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setSaving(true)
    setError('')
    const credentials: Record<string, string> = {}
    if (isCustom) {
      if (customCode.trim()) credentials._provider_code = customCode.trim()
      if (customPlugin.trim()) credentials._plugin = customPlugin.trim()
      for (const { key, value } of customFields) {
        if (key.trim() && value.trim()) credentials[key.trim()] = value.trim()
      }
      if (values._lexicon_provider?.trim()) credentials._lexicon_provider = values._lexicon_provider.trim()
    } else {
      for (const [k, v] of Object.entries(values)) {
        if (v.trim()) credentials[k] = v.trim()
      }
    }
    try {
      const payload = { name: name.trim() || providerId, provider: providerId, credentials }
      const res = accountId
        ? await dns.updateAccount(accountId, Object.keys(credentials).length ? payload : { name: payload.name, provider: payload.provider })
        : await dns.createAccount(payload)
      onSaved(res.data)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToSaveAccount')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={submit} className="space-y-3">
      <div>
        <label className="label" htmlFor="dns-account-name">{t('pages:dns.accountName')}</label>
        <input id="dns-account-name" className="input" value={name} onChange={(e) => setName(e.target.value)} required />
      </div>
      <div>
        <label className="label" htmlFor="dns-account-provider">{t('pages:dns.provider')}</label>
        <select id="dns-account-provider" className="input" value={providerId} onChange={(e) => setProviderId(e.target.value)} required>
          <option value="">{t('pages:certificates.modal.dnsProviderSelect')}</option>
          {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
        </select>
      </div>
      {provider?.record_note && <p className="text-xs text-muted-foreground">{provider.record_note}</p>}
      {accountId && <p className="text-xs text-muted-foreground">{t('pages:dns.credentialsKeepHint')}</p>}
      {isCustom ? (
        <div className="space-y-3">
          <div>
            <label className="label">{client === 'acme.sh' ? t('pages:certificates.modal.customCodeLabelAcmeSh') : t('pages:certificates.modal.customCodeLabelCertbot')}</label>
            {client === 'acme.sh' ? (
              <input className="input" value={customCode} onChange={(e) => setCustomCode(e.target.value)} placeholder="dns_example" />
            ) : (
              <input className="input" value={customPlugin} onChange={(e) => setCustomPlugin(e.target.value)} placeholder="example" />
            )}
          </div>
          {customFields.map((f, i) => (
            <div key={i} className="grid grid-cols-2 gap-2">
              <input className="input" placeholder={t('pages:certificates.modal.envVarKeyName')} value={f.key} onChange={(e) => {
                const next = [...customFields]; next[i] = { ...next[i], key: e.target.value }; setCustomFields(next)
              }} />
              <input className="input" type="password" placeholder={t('pages:certificates.modal.value')} value={f.value} onChange={(e) => {
                const next = [...customFields]; next[i] = { ...next[i], value: e.target.value }; setCustomFields(next)
              }} />
            </div>
          ))}
          <button type="button" className="text-primary hover:underline" onClick={() => setCustomFields([...customFields, { key: '', value: '' }])}>
            {t('pages:certificates.modal.addCredential')}
          </button>
          <div>
            <LabelWithTooltip tooltip={t('pages:dns.lexiconProviderHelp')}>{t('pages:dns.lexiconProvider')}</LabelWithTooltip>
            <input className="input" value={values._lexicon_provider || ''} onChange={(e) => setValues({ ...values, _lexicon_provider: e.target.value })} />
          </div>
        </div>
      ) : fields.map((field) => (
        <div key={field.name}>
          <LabelWithTooltip tooltip={field.help || field.label}>
            {field.label}{field.required && <span className="text-red-400 ms-1">*</span>}
          </LabelWithTooltip>
          <div className="flex gap-2">
            {field.type === 'select' && field.options ? (
              <select className="input" value={values[field.name] || ''} onChange={(e) => setValues({ ...values, [field.name]: e.target.value })}>
                <option value="">{t('pages:certificates.modal.selectEllipsis')}</option>
                {field.options.map((o) => <option key={o} value={o}>{o}</option>)}
              </select>
            ) : field.name === 'GOOGLE_SERVICE_ACCOUNT_JSON' ? (
              <textarea className="input font-mono text-xs" rows={4} value={values[field.name] || ''} onChange={(e) => setValues({ ...values, [field.name]: e.target.value })} />
            ) : (
              <input
                className="input"
                type={field.type === 'password' ? 'password' : 'text'}
                autoComplete="off"
                value={values[field.name] || ''}
                onChange={(e) => setValues({ ...values, [field.name]: e.target.value })}
              />
            )}
            {field.name === 'NAMECHEAP_SOURCEIP' && (
              <button type="button" className="btn btn-secondary whitespace-nowrap" onClick={() => fillPublicIp(field.name)}>
                {t('pages:dns.getPublicIp')}
              </button>
            )}
          </div>
          {field.help && <p className="text-xs text-muted-foreground mt-1">{field.help}</p>}
        </div>
      ))}
      {error && <p className="text-sm text-red-400">{error}</p>}
      <div className="flex gap-2">
        <button type="submit" className="btn btn-primary" disabled={saving || !providerId}>{submitLabel || t('pages:dns.saveAccount')}</button>
        {onCancel && <button type="button" className="btn btn-secondary" onClick={onCancel}>{t('common:actions.cancel')}</button>}
      </div>
    </form>
  )
}
