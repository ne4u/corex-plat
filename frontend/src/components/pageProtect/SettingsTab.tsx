import React, { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { pageProtect, getErrorDetail, settings as settingsApi } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { notifyConfigChanged } from '../../lib/configStatus'
import { cn } from '../../lib/utils'
import { Button } from '../ui'
import AlertsCard from './AlertsCard'
import { Field, Fields, NumberField, Section, TextField, Toggle } from './formFields'
import { TabHeader, Warning } from './layout'

export interface PageProtectSettings {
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

interface SettingsTabProps {
  /** What is stored; null until loaded. */
  saved: PageProtectSettings | null
  onSaved: () => Promise<void>
}

export default function SettingsTab({ saved, onSaved }: SettingsTabProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  /** Only what was changed here, so nothing is lost when `saved` is loaded again. */
  const [edits, setEdits] = useState<Partial<PageProtectSettings>>({})
  const [saving, setSaving] = useState(false)
  const [respTransformEnabled, setRespTransformEnabled] = useState(false)

  useEffect(() => {
    settingsApi.get('resp_transform_enabled')
      .then(r => setRespTransformEnabled(['true', '1', 'yes'].includes(String(r.data?.value).toLowerCase())))
      .catch(() => setRespTransformEnabled(false))
  }, [])

  if (!saved) return <div className="text-muted-foreground">{t('pages:pageProtect.dashboard.loading')}</div>

  const s: PageProtectSettings = { ...saved, ...edits }
  const set = (patch: Partial<PageProtectSettings>) => setEdits(prev => ({ ...prev, ...patch }))
  const changed = (Object.keys(edits) as (keyof PageProtectSettings)[]).some(k => edits[k] !== saved[k])

  const save = async (e: React.FormEvent) => {
    e.preventDefault()
    const title = t('pages:pageProtect.settings.title')
    setSaving(true)
    try {
      await pageProtect.settings.update({
        ...s,
        client_hash_enabled: s.client_hash_enabled && s.beacon_injection_enabled && s.beacon_trust_enabled,
      })
      await onSaved()
      setEdits({})
      addNotification({ type: 'success', title, message: t('pages:pageProtect.settings.settingsSavedAlert') })
      notifyConfigChanged()
    } catch (err) {
      addNotification({ type: 'error', title, message: getErrorDetail(err) })
    } finally {
      setSaving(false)
    }
  }

  const label = (key: string) => t(`pages:pageProtect.settings.${key}`)
  const beaconAvailable = respTransformEnabled && s.monitoring_enabled
  const beaconOn = beaconAvailable && (s.beacon_injection_enabled || s.beacon_trust_enabled)
  const clientHashAvailable = beaconAvailable && s.beacon_injection_enabled && s.beacon_trust_enabled

  return (
    <div className="space-y-4">
      <TabHeader title={label('title')} />
      <AlertsCard changeDetection={saved.change_detection_enabled} autoAnalysis={saved.analysis_mode === 'auto'} />
      <form onSubmit={save} className="space-y-4">

      <Section title={label('monitoringSection')} help={label('monitoringSectionHelp')}>
        <Toggle label={label('monitoringEnabled')} help={label('monitoringEnabledHelp')} checked={s.monitoring_enabled} onChange={v => set({ monitoring_enabled: v })} />
        <Fields>
          <NumberField label={label('reportRetention')} help={label('reportRetentionHelp')} min={1} value={s.report_retention_days} onChange={v => set({ report_retention_days: v })} />
          <TextField label={label('reportPath')} help={label('reportPathHelp')} value={s.report_path} onChange={v => set({ report_path: v })} />
        </Fields>
      </Section>

      <Section title={label('beaconSectionTitle')} help={label('beaconSectionHelp')}>
        {!beaconAvailable && (
          <Warning>{label(respTransformEnabled ? 'beaconRequiresMonitoring' : 'beaconRequiresRespTransform')}</Warning>
        )}
        <Toggle label={label('inventoryBeacon')} help={label('inventoryBeaconHelp')} disabled={!beaconAvailable} checked={s.beacon_injection_enabled} onChange={v => set({ beacon_injection_enabled: v })} />
        <Toggle label={label('beaconTrust')} help={label('beaconTrustHelp')} disabled={!beaconAvailable} checked={s.beacon_trust_enabled} onChange={v => set({ beacon_trust_enabled: v })} />
        <Toggle
          label={label('clientHash')}
          help={label('clientHashHelp')}
          note={!clientHashAvailable ? label('clientHashRequiresTrust') : undefined}
          disabled={!clientHashAvailable}
          checked={s.client_hash_enabled}
          onChange={v => set({ client_hash_enabled: v })}
        />
        {clientHashAvailable && s.client_hash_enabled && (
          <Fields className="ps-7">
            <NumberField label={label('clientHashSamplePercent')} help={label('clientHashSamplePercentHelp')} min={0} max={100} value={s.client_hash_sample_percent} onChange={v => set({ client_hash_sample_percent: v })} />
            <NumberField label={label('clientMinReporters')} help={label('clientMinReportersHelp')} min={2} max={100} value={s.client_min_reporters} onChange={v => set({ client_min_reporters: v })} />
            <NumberField label={label('clientUploadMaxBytes')} help={label('clientUploadMaxBytesHelp')} min={0} max={2097152} value={s.client_upload_max_bytes} onChange={v => set({ client_upload_max_bytes: v })} />
            <NumberField label={label('clientTicketsPerIp')} help={label('clientTicketsPerIpHelp')} min={1} max={1000} value={s.client_tickets_per_ip_per_hour} onChange={v => set({ client_tickets_per_ip_per_hour: v })} />
          </Fields>
        )}
        {beaconOn && (
          <details>
            <summary className="cursor-pointer text-sm font-medium">{label('beaconAdvanced')}</summary>
            <Fields className="mt-3">
              <TextField label={label('beaconEndpointPath')} help={label('beaconEndpointPathHelp')} value={s.beacon_path} onChange={v => set({ beacon_path: v })} />
              <TextField label={label('beaconScriptPath')} help={label('beaconScriptPathHelp')} value={s.beacon_script_path} onChange={v => set({ beacon_script_path: v })} />
              <TextField label={label('beaconContentTypes')} help={label('beaconContentTypesHelp')} value={s.beacon_content_types} onChange={v => set({ beacon_content_types: v })} />
              <TextField label={label('beaconPathPatterns')} help={label('beaconPathPatternsHelp')} value={s.beacon_path_patterns} onChange={v => set({ beacon_path_patterns: v })} />
            </Fields>
          </details>
        )}
      </Section>

      <Section title={label('inventorySection')} help={label('inventorySectionHelp')}>
        <Toggle label={label('codeChangeDetection')} help={label('codeChangeDetectionHelp')} checked={s.change_detection_enabled} onChange={v => set({ change_detection_enabled: v })} />
        {s.change_detection_enabled && (
          <Fields className="ps-7">
            <NumberField label={label('changeDetectionInterval')} min={1} value={s.change_detection_interval_hours} onChange={v => set({ change_detection_interval_hours: v })} />
          </Fields>
        )}
        <Toggle label={t('pages:pageProtect.grouping.groupToggle')} help={t('pages:pageProtect.grouping.groupToggleHelp')} checked={s.group_dynamic_urls ?? true} onChange={v => set({ group_dynamic_urls: v })} />
        <Fields>
          <NumberField label={label('autoPruneStale')} help={label('autoPruneStaleHelp')} min={0} value={s.auto_prune_stale_days} onChange={v => set({ auto_prune_stale_days: v })} />
        </Fields>
      </Section>

      <Section title={t('pages:pageProtect.analysis.settingsTitle')} help={t('pages:pageProtect.analysis.settingsHelp')}>
        <Fields>
          <Field label={t('pages:pageProtect.analysis.mode')}>
            {id => (
              <select id={id} className="input" value={s.analysis_mode || 'manual'} onChange={e => set({ analysis_mode: e.target.value as PageProtectSettings['analysis_mode'] })}>
                {(['off', 'manual', 'auto'] as const).map(m => <option key={m} value={m}>{t(`pages:pageProtect.analysis.modes.${m}`)}</option>)}
              </select>
            )}
          </Field>
        </Fields>
        {s.analysis_mode !== 'off' && (
          <>
            <Toggle label={t('pages:pageProtect.analysis.llmEnabled')} help={t('pages:pageProtect.analysis.llmEnabledHelp')} checked={s.analysis_llm_enabled ?? true} onChange={v => set({ analysis_llm_enabled: v })} />
            {(s.analysis_llm_enabled ?? true) && (
              <Fields className="ps-7">
                <NumberField label={t('pages:pageProtect.analysis.llmLimit')} min={0} value={s.analysis_llm_max_per_hour ?? 30} onChange={v => set({ analysis_llm_max_per_hour: v })} />
              </Fields>
            )}
          </>
        )}
      </Section>

      {/* Within reach as soon as there is something to save. */}
      <div className={cn('flex items-center justify-end gap-2 rounded-lg border bg-card px-4 py-3', changed ? 'sticky bottom-0 z-10 border-amber-500/40 shadow-lg' : 'border-border shadow-sm')}>
        {changed && <span className="me-auto text-sm text-amber-400">{label('unsaved')}</span>}
        <Button variant="ghost" onClick={() => setEdits({})} disabled={!changed || saving}>{label('discard')}</Button>
        <Button type="submit" disabled={!changed || saving}>{label(saving ? 'saving' : 'saveSettings')}</Button>
      </div>
      </form>
    </div>
  )
}
