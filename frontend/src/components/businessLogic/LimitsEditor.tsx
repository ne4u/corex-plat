import { useTranslation } from 'react-i18next'
import { DurationInput, Field } from './fields'
import { Limits } from './model'

const MAX_LIMIT = 10000

/** How many different IDs a user may open or be refused, and what a refusal looks like. */
export default function LimitsEditor({ value, onChange }: { value: Limits; onChange: (change: Partial<Limits>) => void }) {
  const { t } = useTranslation('pages')
  const limit = (key: 'max_objects' | 'max_denied', name: string) => (
    <Field label={t(`businessLogic.limits.${name}`)} htmlFor={`bl-${key}`} hint={t(`businessLogic.limits.${name}Hint`)}>
      <input
        id={`bl-${key}`}
        className="input"
        type="number"
        min={0}
        max={MAX_LIMIT}
        placeholder="0"
        value={value[key] || ''}
        onChange={(e) => onChange({ [key]: Number(e.target.value) })}
      />
    </Field>
  )
  return (
    <div className="space-y-4">
      <div className="grid grid-cols-2 gap-4">
        <Field label={t('businessLogic.limits.countBy')} htmlFor="bl-count-by" hint={t('businessLogic.limits.countByHint')}>
          <select id="bl-count-by" className="input" value={value.count_by} onChange={(e) => onChange({ count_by: e.target.value as Limits['count_by'] })}>
            {(['login', 'token'] as const).map((k) => <option key={k} value={k}>{t(`businessLogic.limits.by.${k}`)}</option>)}
          </select>
        </Field>
        <Field label={t('businessLogic.limits.window')} htmlFor="bl-window" hint={t('businessLogic.limits.windowHint')}>
          <DurationInput id="bl-window" value={value.window_seconds} onChange={(window_seconds) => onChange({ window_seconds })} />
        </Field>
        {limit('max_objects', 'maxObjects')}
        {limit('max_denied', 'maxDenied')}
      </div>
      {value.max_denied > 0 && (
        <div className="grid grid-cols-2 gap-4">
          <div className="space-y-4">
            <Field label={t('businessLogic.limits.deniedStatuses')} htmlFor="bl-denied-statuses" hint={t('businessLogic.limits.deniedStatusesHint')}>
              <input id="bl-denied-statuses" className="input font-mono" value={value.denied_statuses} onChange={(e) => onChange({ denied_statuses: e.target.value })} />
            </Field>
            <Field label={t('businessLogic.limits.deniedLocation')} htmlFor="bl-denied-location" hint={t('businessLogic.limits.deniedLocationHint')}>
              <input id="bl-denied-location" className="input font-mono" value={value.denied_location} onChange={(e) => onChange({ denied_location: e.target.value })} />
            </Field>
          </div>
          <Field label={t('businessLogic.limits.deniedTexts')} htmlFor="bl-denied-texts" hint={t('businessLogic.limits.deniedTextsHint')}>
            <textarea id="bl-denied-texts" className="input text-xs !h-20" value={value.denied_texts} onChange={(e) => onChange({ denied_texts: e.target.value })} />
          </Field>
        </div>
      )}
    </div>
  )
}
