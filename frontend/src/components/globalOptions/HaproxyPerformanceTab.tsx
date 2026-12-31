import { FormEvent, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { notifyConfigChanged } from '../../lib/configStatus'
import { getErrorDetail, settings } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Section } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'

const FIELDS = [
  { key: 'haproxy_nbthread', label: 'nbthread' },
  { key: 'haproxy_timeout_connect', label: 'timeoutConnect' },
  { key: 'haproxy_timeout_client', label: 'timeoutClient' },
  { key: 'haproxy_timeout_server', label: 'timeoutServer' },
  { key: 'haproxy_tune_bufsize', label: 'tuneBufsize' },
] as const

export default function HaproxyPerformanceTab() {
  const { t } = useTranslation(['pages', 'common'])
  const p = (key: string) => t(`pages:globalOptions.haproxyPerformance.${key}`)
  const [stored, setStored] = useState<Record<string, string | null>>({})
  const [defaults, setDefaults] = useState<Record<string, string>>({})
  const [draft, setDraft] = useState<Record<string, string>>({})
  const [loadError, setLoadError] = useState('')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [saved, setSaved] = useState(false)
  const [ready, setReady] = useState(false)

  const load = useCallback(async () => {
    try {
      const { data } = await settings.haproxyTuning()
      const nextStored = data.stored ?? {}
      const nextDefaults = data.defaults ?? {}
      setStored(nextStored)
      setDefaults(nextDefaults)
      const nextDraft: Record<string, string> = {}
      for (const field of FIELDS) nextDraft[field.key] = nextStored[field.key] || nextDefaults[field.key] || ''
      setDraft(nextDraft)
      setLoadError('')
      setReady(true)
    } catch (err) {
      setLoadError(getErrorDetail(err, t('common:errors.loadFailed')))
    }
  }, [t])
  useEffect(() => { void load() }, [load])

  const changed = FIELDS.some((field) => (draft[field.key] ?? '') !== (stored[field.key] || defaults[field.key] || ''))

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (saving || !changed) return
    setSaving(true)
    setError('')
    try {
      const values: Record<string, string | null> = {}
      for (const field of FIELDS) {
        const value = (draft[field.key] ?? '').trim()
        values[field.key] = value === (defaults[field.key] ?? '') ? null : value
      }
      const { data } = await settings.updateHaproxyTuning(values)
      setStored(data.stored ?? {})
      setDefaults(data.defaults ?? {})
      setSaved(true)
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  if (!ready) return <LoadState loaded={false} error={loadError} onRetry={() => { void load() }} />

  return (
    <form onSubmit={save} className="space-y-4">
      <TabHeader title={p('title')} description={p('description')} />
      <Section title={p('section')} help={p('description')}>
        <div className="grid gap-4 sm:grid-cols-2">
          {FIELDS.map((field) => (
            <div key={field.key}>
              <label htmlFor={field.key} className="label">{p(`fields.${field.label}`)}</label>
              <input
                id={field.key}
                className="input"
                dir="ltr"
                value={draft[field.key] ?? ''}
                placeholder={defaults[field.key] || ''}
                onChange={(e) => { setDraft({ ...draft, [field.key]: e.target.value }); setSaved(false) }}
              />
            </div>
          ))}
        </div>
      </Section>
      {saved && <p role="status" className="text-sm text-green-400">{p('saved')}</p>}
      <SaveBar changed={changed} saving={saving} error={error} onDiscard={() => { void load() }} />
    </form>
  )
}
