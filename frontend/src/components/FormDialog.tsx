import { FormEvent, ReactNode, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail } from '../services/api'
import Modal from './Modal'
import { Button } from './ui'

interface Props<T> {
  title: string
  /** What to save, or why it cannot be saved. */
  read: () => T | string
  onSave: (data: T) => Promise<unknown>
  /** Empties the fields for another one, and says what was saved. Without it, the dialog closes after saving. */
  onNext?: (saved: T) => string
  onClose: () => void
  /** Text on the main button, instead of "Save". */
  submitLabel?: string
  /** The main button deletes something. */
  danger?: boolean
  children: ReactNode
}

/** A dialog with a form that stays open, and says why, if it cannot be saved. */
export default function FormDialog<T extends object>({ title, read, onSave, onNext, onClose, submitLabel, danger, children }: Props<T>) {
  const { t } = useTranslation('common')
  const formRef = useRef<HTMLFormElement>(null)
  const [error, setError] = useState('')
  const [added, setAdded] = useState('')
  const [saving, setSaving] = useState(false)

  const focusFirst = () => formRef.current?.querySelector<HTMLElement>('input[type="text"], input:not([type]), select, textarea')?.focus()
  // Ready to type at once.
  useEffect(focusFirst, [])

  const save = async (another: boolean) => {
    if (saving) return
    setAdded('')
    const data = read()
    if (typeof data === 'string') return setError(data)
    setError('')
    setSaving(true)
    try {
      await onSave(data)
    } catch (err) {
      setError(getErrorDetail(err, t('errors.saveFailed')))
      setSaving(false)
      return
    }
    if (!another || !onNext) return onClose()
    setSaving(false)
    setAdded(onNext(data))
    focusFirst()
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    void save(false)
  }

  return (
    <Modal open onClose={onClose} title={title}>
      <form ref={formRef} onSubmit={submit} className="space-y-5">
        {children}

        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {added && <p role="status" className="text-sm text-green-400">{added}</p>}

        <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('actions.cancel')}</Button>
          {onNext && <Button variant="secondary" disabled={saving} onClick={() => void save(true)}>{t('actions.saveAndAdd')}</Button>}
          <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={saving}>
            {submitLabel ?? t(saving ? 'actions.saving' : 'actions.save')}
          </Button>
        </div>
      </form>
    </Modal>
  )
}
