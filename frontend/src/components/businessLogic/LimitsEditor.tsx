import { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Button, SegmentedControl } from '../ui'
import { DurationInput, Field } from './fields'
import { Limits, RuleUsage, Usage, WINDOW } from './model'

const MAX_LIMIT = 10000

/** How far normal use goes, and the limit that would fit. */
function UsageHint({ usage, rule, limit, onUse }: { usage: Usage; rule: RuleUsage; limit: number; onUse: (limit: number) => void }) {
  const { t, i18n } = useTranslation('pages')
  const { formatDate } = useDateTime()
  const number = (n: number | null) => new Intl.NumberFormat(i18n.language).format(n || 0)
  const { usual, suggested } = usage
  const text = suggested ? 'usual' : usage.windows < rule.windows_needed ? 'few' : 'over'
  return (
    <div className="flex items-start gap-2 text-xs mt-1">
      <p className={text === 'over' ? 'text-amber-400' : 'text-muted-foreground'}>
        {t(`businessLogic.usage.${text}`, {
          usual: number(usual),
          windows: number(usage.windows),
          over: number(usage.over),
          needed: number(rule.windows_needed),
          since: rule.since ? formatDate(`${rule.since}T00:00:00Z`) : '',
        })}
      </p>
      {!!suggested && suggested !== limit && (
        <Button size="sm" variant="secondary" className="shrink-0 whitespace-nowrap" onClick={() => onUse(suggested)}>
          {t('businessLogic.usage.use', { limit: number(suggested) })}
        </Button>
      )}
    </div>
  )
}

/** How many different IDs a user may open or be refused, and what a refusal looks like. */
export default function LimitsEditor({ value, usage, logins, onChange }: {
  value: Limits
  usage?: RuleUsage | null
  /** Where the logins are chosen, if users are recognized by them. */
  logins: ReactNode
  onChange: (change: Partial<Limits>) => void
}) {
  const { t } = useTranslation('pages')
  const limit = (key: 'max_objects' | 'max_denied', name: string, counted?: Usage | null) => (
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
      {usage && counted && <UsageHint usage={counted} rule={usage} limit={value[key]} onUse={(n) => onChange({ [key]: n })} />}
    </Field>
  )
  return (
    <div className="space-y-4">
      <div>
        <span className="label" id="bl-count-by">{t('businessLogic.limits.countBy')}</span>
        <SegmentedControl
          aria-labelledby="bl-count-by"
          options={(['login', 'token'] as const).map((k) => ({ value: k, label: t(`businessLogic.limits.by.${k}`) }))}
          value={value.count_by}
          onChange={(count_by) => onChange({ count_by })}
        />
        <p className="mt-1 text-xs text-muted-foreground">{t('businessLogic.limits.countByHint')}</p>
      </div>
      {value.count_by === 'login' && logins}
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('businessLogic.limits.window')} htmlFor="bl-window" hint={t('businessLogic.limits.windowHint')}>
          <DurationInput id="bl-window" {...WINDOW} value={value.window_seconds} onChange={(window_seconds) => onChange({ window_seconds })} />
        </Field>
      </div>
      <div className="grid gap-4 sm:grid-cols-2">
        {limit('max_objects', 'maxObjects', usage?.objects)}
        {limit('max_denied', 'maxDenied', usage?.denied)}
      </div>
      {value.max_denied > 0 && (
        <div className="grid gap-4 sm:grid-cols-2">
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
