import { FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Trash2 } from 'lucide-react'
import { apiArmor, getErrorDetail, listeners as listenersApi } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import { ArmorSettings, byteSize, canOptIn, DiscoverySettings, linesOf, optedIn } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { Field, Fields, NumberField, Section, Toggle } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'
import { SaveBar, TabProps } from './shared'

/** What differs from what is stored. */
function changesIn<T extends object>(edits: Partial<T>, stored: T): Partial<T> {
  return Object.fromEntries(Object.entries(edits).filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(stored[key as keyof T]))) as Partial<T>
}

export default function SettingsTab({ base, onSaved, onReset }: Pick<TabProps, 'base'> & {
  onSaved: () => Promise<unknown>
  /** The discovered endpoints and findings are gone. */
  onReset: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  // Only what was changed here, so that nothing is lost when the rest is loaded again.
  const [armorEdits, setArmorEdits] = useState<Partial<ArmorSettings>>({})
  const [discoveryEdits, setDiscoveryEdits] = useState<Partial<DiscoverySettings>>({})
  const [optEdits, setOptEdits] = useState<Record<number, boolean>>({})
  const [patternText, setPatternText] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const armor = { ...base.settings, ...armorEdits }
  const discovery = { ...base.discovery, ...discoveryEdits }
  const setArmor = (patch: Partial<ArmorSettings>) => setArmorEdits((prev) => ({ ...prev, ...patch }))
  const setDiscovery = (patch: Partial<DiscoverySettings>) => setDiscoveryEdits((prev) => ({ ...prev, ...patch }))

  const choices = base.listeners.filter(canOptIn)
  const isIn = (id: number) => optEdits[id] ?? choices.some((l) => l.id === id && optedIn(l))
  const switched = choices.filter((l) => isIn(l.id) !== optedIn(l))
  const armorChanges = changesIn(armorEdits, base.settings)
  const discoveryChanges = changesIn(discoveryEdits, base.discovery)
  const changed = switched.length > 0 || Object.keys(armorChanges).length > 0 || Object.keys(discoveryChanges).length > 0

  const discard = () => {
    setArmorEdits({})
    setDiscoveryEdits({})
    setOptEdits({})
    setPatternText(null)
    setError('')
  }

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:apiArmor.settings.${key}`, values)
  const { api_armor_scope: scope } = armor

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (scope === 'backend' && armor.api_armor_backend_ids.length === 0) return setError(t('pages:apiArmor.errors.backend'))
    if (scope === 'path' && armor.api_armor_path_patterns.length === 0) return setError(text('errors.paths'))
    setSaving(true)
    setError('')
    try {
      // The listeners first: switching over to them must not leave a gap.
      for (const { id } of switched) {
        const fresh = (await listenersApi.get(id)).data
        await listenersApi.update(id, { options: { ...(fresh.options ?? {}), api_armor: isIn(id) } })
      }
      if (Object.keys(armorChanges).length > 0) await apiArmor.settings.update(armorChanges)
      if (Object.keys(discoveryChanges).length > 0) await apiArmor.discovery.updateSettings(discoveryChanges)
      await onSaved()
      discard()
      addNotification({ type: 'success', title: text('title'), message: text('saved') })
      void notifyConfigChanged()
      if ('api_armor_enabled' in armorChanges) window.dispatchEvent(new Event('feature-flags-changed'))
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
      // Some of it may be stored.
      await onSaved()
    } finally {
      setSaving(false)
    }
  }

  const patterns = (
    <Field label={text(scope === 'path' ? 'patterns' : 'patternsOptional')} help={text('patternsHelp')}>
      {(id) => (
        <textarea
          id={id}
          className="input font-mono !text-xs"
          rows={4}
          spellCheck={false}
          placeholder={'^/api/v1/\n^/graphql$'}
          value={patternText ?? base.settings.api_armor_path_patterns.join('\n')}
          onChange={(e) => { setPatternText(e.target.value); setArmor({ api_armor_path_patterns: linesOf(e.target.value) }) }}
        />
      )}
    </Field>
  )

  const checklist = (options: { id: number; name: string }[], isOn: (id: number) => boolean, onChange: (id: number, on: boolean) => void, label: string, none: string) => (
    <fieldset>
      <legend className="label">{label}</legend>
      <div className="flex max-h-40 flex-wrap gap-x-5 gap-y-2 overflow-y-auto text-sm">
        {options.length === 0 && <span className="text-muted-foreground">{none}</span>}
        {options.map((option) => (
          <label key={option.id} className="flex items-center gap-2">
            <input type="checkbox" checked={isOn(option.id)} onChange={(e) => onChange(option.id, e.target.checked)} />
            {option.name}
          </label>
        ))}
      </div>
    </fieldset>
  )

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} />
      <form onSubmit={(e) => void save(e)} className="space-y-4">
        <Section title="API Armor" help={text('generalHelp')}>
          <Toggle label={text('enabled')} help={text('enabledHelp')} checked={armor.api_armor_enabled} onChange={(v) => setArmor({ api_armor_enabled: v })} />
          <Fields>
            <NumberField label={text('maxBody')} help={text('maxBodyHelp', { size: byteSize(armor.api_armor_max_body_bytes) })} min={1024} value={armor.api_armor_max_body_bytes} onChange={(v) => setArmor({ api_armor_max_body_bytes: v })} />
          </Fields>
        </Section>

        <Section title={text('scope')} help={text('scopeHelp')}>
          <fieldset className="space-y-2">
            <legend className="sr-only">{text('scope')}</legend>
            {(['listener', 'backend', 'path'] as const).map((value) => (
              <label key={value} className="flex cursor-pointer items-start gap-3 text-sm">
                <input type="radio" name="armor-scope" className="mt-1" checked={scope === value} onChange={() => { setArmor({ api_armor_scope: value }); setError('') }} />
                <span>
                  <span className="font-medium">{text(`scopes.${value}`)}</span>
                  <span className="block text-xs text-muted-foreground">{text(`scopesHelp.${value}`)}</span>
                </span>
              </label>
            ))}
          </fieldset>
          {scope === 'listener' && checklist(choices, isIn, (id, on) => setOptEdits((prev) => ({ ...prev, [id]: on })), t('pages:apiArmor.scope.listenersField'), t('pages:apiArmor.scope.noListeners'))}
          {scope === 'backend' && checklist(
            base.backends,
            (id) => armor.api_armor_backend_ids.includes(id),
            (id, on) => setArmor({ api_armor_backend_ids: on ? [...armor.api_armor_backend_ids, id] : armor.api_armor_backend_ids.filter((other) => other !== id) }),
            t('pages:apiArmor.scope.backendsField'),
            t('pages:apiArmor.scope.noBackends'),
          )}
          {scope !== 'listener' && patterns}
        </Section>

        <Section title={text('learning')} help={text('learningHelp')}>
          <Toggle label={text('schemas')} help={text('schemasHelp')} checked={armor.api_armor_schema_learning_enabled} onChange={(v) => setArmor({ api_armor_schema_learning_enabled: v })} />
          <Toggle label={text('profiles')} help={text('profilesHelp')} checked={armor.api_armor_profiling_learning_enabled} onChange={(v) => setArmor({ api_armor_profiling_learning_enabled: v })} />
          <Fields>
            <NumberField label={text('profileRetention')} help={text('profileRetentionHelp')} min={1} value={armor.api_armor_profile_retention_days} onChange={(v) => setArmor({ api_armor_profile_retention_days: v })} />
          </Fields>
        </Section>

        <Section title={text('discovery')} help={text('discoveryHelp')}>
          <Toggle label={text('discover')} help={text('discoverHelp')} checked={discovery.enabled} onChange={(v) => setDiscovery({ enabled: v })} />
          <Field label={text('discoveryScope')}>
            {(id) => (
              <select id={id} className="input" value={discovery.scope} onChange={(e) => setDiscovery({ scope: e.target.value as DiscoverySettings['scope'] })}>
                <option value="armor">{text('discoveryScopes.armor')}</option>
                <option value="all">{text('discoveryScopes.all')}</option>
              </select>
            )}
          </Field>
          <Toggle label={text('piiRequest')} help={text('piiRequestHelp')} checked={discovery.pii_request} onChange={(v) => setDiscovery({ pii_request: v })} />
          <Toggle label={text('piiResponse')} help={text('piiResponseHelp')} checked={discovery.pii_response} onChange={(v) => setDiscovery({ pii_response: v })} />
          <Fields>
            <NumberField label={text('sampleRate')} help={text('sampleRateHelp')} min={0} max={100} value={Math.round(discovery.pii_sample_rate * 100)} onChange={(v) => setDiscovery({ pii_sample_rate: v / 100 })} />
            <NumberField label={text('retention')} help={text('retentionHelp')} min={1} max={3650} value={discovery.retention_days} onChange={(v) => setDiscovery({ retention_days: v })} />
            <NumberField label={text('dormant')} help={text('dormantHelp')} min={1} max={3650} value={discovery.dormant_days} onChange={(v) => setDiscovery({ dormant_days: v })} />
          </Fields>
          <Button variant="ghost" size="sm" className="-ms-3 text-red-400" icon={Trash2} onClick={() => void confirmDelete(text('confirmReset'), apiArmor.discovery.reset, onReset)}>{text('reset')}</Button>
        </Section>

        <SaveBar changed={changed} saving={saving} error={error} onDiscard={discard} />
      </form>
    </div>
  )
}
