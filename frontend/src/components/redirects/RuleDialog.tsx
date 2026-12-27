import { FormEvent, ReactNode, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail } from '../../services/api'
import { Field } from '../businessLogic/fields'
import Modal from '../Modal'
import { Button } from '../ui'
import ListenerField, { ListenerOption } from './ListenerField'

export type RuleData = Record<string, unknown>

interface Props {
  title: string
  isNew: boolean
  initialName: string
  /** For a rule that is saved without one. */
  suggestedName: string
  initialListeners: number[]
  listeners: ListenerOption[]
  /** The fields of the rule, or why they cannot be saved. */
  read: () => RuleData | string
  onSave: (data: RuleData) => Promise<unknown>
  /** Empties the fields for another rule. */
  onNext: () => void
  onClose: () => void
  children: ReactNode
}

/** What the dialogs of redirects and rewrites have in common. */
export default function RuleDialog({ title, isNew, initialName, suggestedName, initialListeners, listeners, read, onSave, onNext, onClose, children }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const formRef = useRef<HTMLFormElement>(null)
  const [name, setName] = useState(initialName)
  const [listenerIds, setListenerIds] = useState(initialListeners.length > 0 ? initialListeners : null)
  const [error, setError] = useState('')
  const [added, setAdded] = useState('')
  const [saving, setSaving] = useState(false)

  const focusFirst = () => formRef.current?.querySelector<HTMLInputElement>('input[type="text"], input:not([type])')?.focus()
  // Ready to type at once.
  useEffect(focusFirst, [])

  const save = async (another: boolean) => {
    if (saving) return
    setAdded('')
    const fields = read()
    if (typeof fields === 'string') return setError(fields)
    if (listenerIds?.length === 0) return setError(t('pages:redirects.errors.listenerMissing'))
    const saved = name.trim() || suggestedName
    setError('')
    setSaving(true)
    try {
      // `listener_id` is from before a rule could have several. Left alone, it would undo "all listeners".
      await onSave({ ...fields, name: saved, listener_id: null, listener_ids: listenerIds ?? [] })
    } catch (err) {
      setError(getErrorDetail(err, t('pages:redirects.failedToSave')))
      setSaving(false)
      return
    }
    if (!another) return onClose()
    setSaving(false)
    setName('')
    setAdded(t('pages:redirects.added', { name: saved }))
    onNext()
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
        <div className="grid gap-5 border-t border-border pt-5 sm:grid-cols-2">
          <ListenerField listeners={listeners} value={listenerIds} onChange={setListenerIds} />
          <Field label={t('pages:redirects.modal.name')} htmlFor={`${id}-name`} hint={t('pages:redirects.modal.nameHelp')}>
            <input id={`${id}-name`} type="text" className="input" placeholder={suggestedName} value={name} onChange={(e) => setName(e.target.value)} />
          </Field>
        </div>

        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {added && <p role="status" className="text-sm text-green-400">{added}</p>}

        <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('common:actions.cancel')}</Button>
          {isNew && (
            <Button variant="secondary" disabled={saving} onClick={() => void save(true)}>{t('pages:redirects.modal.saveAndAdd')}</Button>
          )}
          <Button type="submit" disabled={saving}>{t(saving ? 'common:actions.saving' : 'common:actions.save')}</Button>
        </div>
      </form>
    </Modal>
  )
}
