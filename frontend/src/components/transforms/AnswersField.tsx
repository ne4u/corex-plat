import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { ANSWER_NAMES, Answers } from '../../lib/transforms'
import { SegmentedControl } from '../ui'

interface Props {
  /** Null stands for all of them. */
  value: Answers | null
  usual: Answers
  onChange: (value: Answers | null) => void
}

/** Which answers of the backend are looked at, by their content type. */
export default function AnswersField({ value, usual, onChange }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  return (
    <div>
      <span className="label" id={id}>{t('pages:responseTransforms.answers.label')}</span>
      <SegmentedControl
        aria-labelledby={id}
        options={[{ value: 'all', label: t('common:scope.all') }, { value: 'some', label: t('common:scope.some') }]}
        value={value ? 'some' : 'all'}
        onChange={(choice) => onChange(choice === 'all' ? null : value ?? usual)}
      />
      {value ? (
        <div className="mt-2 space-y-2">
          <div className="flex flex-wrap gap-x-5 gap-y-2 text-sm">
            {ANSWER_NAMES.map((name) => (
              <label key={name} className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={value.chosen.includes(name)}
                  onChange={(e) => onChange({ ...value, chosen: e.target.checked ? [...value.chosen, name] : value.chosen.filter((other) => other !== name) })}
                />
                {t(`pages:responseTransforms.answers.names.${name}`)}
              </label>
            ))}
          </div>
          <input
            type="text"
            className="input font-mono"
            aria-label={t('pages:responseTransforms.answers.other')}
            placeholder={t('pages:responseTransforms.answers.otherPlaceholder')}
            value={value.other}
            onChange={(e) => onChange({ ...value, other: e.target.value })}
          />
        </div>
      ) : (
        <p className="mt-2 text-xs text-muted-foreground">{t('pages:responseTransforms.answers.allHelp')}</p>
      )}
    </div>
  )
}
