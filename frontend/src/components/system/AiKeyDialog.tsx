import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ai, AiProvider } from '../../services/api'
import FormDialog from '../FormDialog'
import ModelCombobox from '../ModelCombobox'
import { Field, Fields, Toggle } from '../pageProtect/formFields'

export interface AiKey {
  id: number
  provider: AiProvider
  label: string | null
  key_last4: string | null
  base_url: string | null
  default_model: string | null
  enabled: boolean
  last_used_at: string | null
}

export interface ProviderInfo {
  id: AiProvider
  label: string
  default_model: string
}

const PROVIDERS: AiProvider[] = ['openai', 'anthropic', 'google', 'xai', 'openrouter', 'mistral', 'deepseek', 'groq', 'oneminai', 'openai_compatible']

export type KeyData = Pick<AiKey, 'label' | 'base_url' | 'default_model' | 'enabled'> & { provider: AiProvider; api_key?: string }

interface Props {
  aiKey?: AiKey
  keys: AiKey[]
  providers: ProviderInfo[]
  onSave: (data: KeyData) => Promise<unknown>
  onClose: () => void
}

export default function AiKeyDialog({ aiKey, keys, providers, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const [provider, setProvider] = useState<AiProvider>(aiKey?.provider ?? 'openai')
  const [label, setLabel] = useState(aiKey?.label ?? '')
  const [apiKey, setApiKey] = useState('')
  const [baseUrl, setBaseUrl] = useState(aiKey?.base_url ?? '')
  const [model, setModel] = useState(aiKey?.default_model ?? '')
  const [enabled, setEnabled] = useState(aiKey?.enabled ?? true)
  const [models, setModels] = useState<string[]>([])

  // Only a stored key can be used to ask which models there are.
  const canAsk = keys.some((one) => one.provider === provider && one.enabled)
  useEffect(() => {
    setModels([])
    if (!canAsk) return
    let stale = false
    ai.models(provider).then(({ data }) => { if (!stale) setModels(data.models ?? []) }).catch(() => {})
    return () => { stale = true }
  }, [provider, canAsk])

  const needsUrl = provider === 'openai_compatible'
  const read = (): KeyData | string => {
    if (!aiKey && !apiKey.trim()) return t('system.ai.keyMissing')
    if (needsUrl && !baseUrl.trim()) return t('system.ai.baseUrlMissing')
    return {
      provider,
      label: label.trim() || null,
      base_url: needsUrl ? baseUrl.trim() : null,
      default_model: model.trim() || null,
      enabled,
      ...(apiKey.trim() && { api_key: apiKey.trim() }),
    }
  }

  return (
    <FormDialog title={t(aiKey ? 'system.ai.editKey' : 'system.ai.addKey')} read={read} onSave={onSave} onClose={onClose}>
      <Fields>
        <Field label={t('system.ai.provider')}>
          {(id) => (
            <select id={id} className="input" value={provider} disabled={!!aiKey} onChange={(e) => setProvider(e.target.value as AiProvider)}>
              {PROVIDERS.map((one) => <option key={one} value={one}>{providers.find((info) => info.id === one)?.label ?? one}</option>)}
            </select>
          )}
        </Field>
        <Field label={t('system.ai.label')} help={t('system.ai.labelHelp')}>
          {(id) => <input id={id} className="input" value={label} onChange={(e) => setLabel(e.target.value)} />}
        </Field>
      </Fields>
      <Field label={t('system.ai.key')} help={aiKey ? t('system.ai.keepKey') : undefined}>
        {(id) => <input id={id} type="password" autoComplete="off" dir="ltr" className="input font-mono" value={apiKey} onChange={(e) => setApiKey(e.target.value)} />}
      </Field>
      {needsUrl && (
        <Field label={t('system.ai.baseUrl')} help={t('system.ai.baseUrlHelp')}>
          {(id) => <input id={id} dir="ltr" className="input font-mono" placeholder="https://my-resource.openai.azure.com/openai/deployments/my-deployment" value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />}
        </Field>
      )}
      <Field label={t('system.ai.model')} help={t('system.ai.modelHelp')}>
        {(id) => <ModelCombobox id={id} inputClassName="font-mono" options={models} placeholder={providers.find((one) => one.id === provider)?.default_model ?? ''} value={model} onChange={setModel} />}
      </Field>
      <Toggle label={t('system.ai.enabled')} help={t('system.ai.enabledHelp')} checked={enabled} onChange={setEnabled} />
    </FormDialog>
  )
}
