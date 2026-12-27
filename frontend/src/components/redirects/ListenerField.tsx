import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { SegmentedControl } from '../ui'

export interface ListenerOption {
  id: number
  name: string
  protocol?: string
  mode?: string
}

/** Which listeners a rule is for; null stands for all of them, also for those that are added later. */
export default function ListenerField({ listeners, value, onChange }: {
  listeners: ListenerOption[]
  value: number[] | null
  onChange: (value: number[] | null) => void
}) {
  const { t } = useTranslation('pages')
  const id = useId()
  // The rules are only for HTTP. One that has a TCP listener already keeps it in the list, so that it can be removed.
  const choices = listeners.filter((l) => (l.protocol !== 'tcp' && l.mode !== 'tcp') || value?.includes(l.id))
  return (
    <div>
      <span className="label" id={id}>{t('redirects.modal.listeners')}</span>
      <SegmentedControl
        aria-labelledby={id}
        options={[
          { value: 'all', label: t('redirects.modal.allListeners') },
          { value: 'some', label: t('redirects.modal.someListeners') },
        ]}
        value={value ? 'some' : 'all'}
        onChange={(choice) => onChange(choice === 'all' ? null : value ?? [])}
      />
      {value && (
        <div className="mt-2 flex max-h-32 flex-wrap gap-x-5 gap-y-2 overflow-y-auto text-sm">
          {choices.map((l) => (
            <label key={l.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={value.includes(l.id)}
                onChange={(e) => onChange(e.target.checked ? [...value, l.id] : value.filter((other) => other !== l.id))}
              />
              {l.name}
            </label>
          ))}
          {choices.length === 0 && <span className="text-muted-foreground">{t('redirects.modal.noListeners')}</span>}
        </div>
      )}
    </div>
  )
}
