import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { SegmentedControl } from './ui'

interface Props {
  label: string
  options: { id: number; name: string }[]
  /** The ones that something is for; null stands for all of them, also for those that are added later. */
  value: number[] | null
  onChange: (value: number[] | null) => void
  /** Shown instead of an empty list. */
  none: string
  hint?: string
}

// A longer list can be searched.
const MANY = 12

export default function ScopeField({ label, options, value, onChange, none, hint }: Props) {
  const { t } = useTranslation('common')
  const id = useId()
  const [search, setSearch] = useState('')
  const shown = options.filter(({ name }) => name.toLowerCase().includes(search.trim().toLowerCase()))
  return (
    <div>
      <span className="label" id={id}>{label}</span>
      <SegmentedControl
        aria-labelledby={id}
        options={[{ value: 'all', label: t('scope.all') }, { value: 'some', label: t('scope.some') }]}
        value={value ? 'some' : 'all'}
        onChange={(choice) => onChange(choice === 'all' ? null : value ?? [])}
      />
      {value && options.length > MANY && (
        <input
          type="search"
          className="input mt-2"
          aria-label={t('scope.search', { label })}
          placeholder={t('actions.search')}
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      )}
      {value && (
        <div className="mt-2 flex max-h-32 flex-wrap gap-x-5 gap-y-2 overflow-y-auto text-sm">
          {shown.map((option) => (
            <label key={option.id} className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={value.includes(option.id)}
                onChange={(e) => onChange(e.target.checked ? [...value, option.id] : value.filter((other) => other !== option.id))}
              />
              {option.name}
            </label>
          ))}
          {shown.length === 0 && <span className="text-muted-foreground">{options.length === 0 ? none : t('table.noResults')}</span>}
        </div>
      )}
      {hint && <p className="mt-2 text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}
