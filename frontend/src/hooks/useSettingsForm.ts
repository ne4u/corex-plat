import { FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail } from '../services/api'
import useLoad from './useLoad'

/**
 * A form on the page: what is stored, the changes to it, and saving them. Without the stored values there is nothing to
 * show or save. Neither argument may change between renders.
 */
export default function useSettingsForm<T extends object>(load: () => Promise<T>, save: (after: T, before: T) => Promise<unknown>) {
  const { t } = useTranslation('common')
  const { data: stored, error: loadError, reload } = useLoad(load)
  const [changes, setChanges] = useState<Partial<T>>({})
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)

  const values = stored && { ...stored, ...changes }
  const changed = !!stored && !!values && (Object.keys(changes) as (keyof T)[]).some((key) => JSON.stringify(values[key]) !== JSON.stringify(stored[key]))

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (!stored || !values || !changed || saving) return
    setSaving(true)
    setError('')
    let failed = ''
    try {
      await save(values, stored)
    } catch (err) {
      failed = getErrorDetail(err, t('errors.saveFailed'))
    }
    // Also after a failure: a part can be saved.
    await reload()
    if (!failed) setChanges({})
    setError(failed)
    setSaving(false)
  }

  return {
    stored,
    values,
    set: (patch: Partial<T>) => setChanges((before) => ({ ...before, ...patch })),
    submit,
    load: { loaded: !!stored, error: loadError, onRetry: () => void reload() },
    bar: { changed, saving, error, onDiscard: () => { setChanges({}); setError('') } },
  }
}
