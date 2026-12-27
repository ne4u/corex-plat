import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Problem, Warning } from '../pageProtect/layout'
import type { CatalogEntry, CatalogResponse, StarterAction } from './CatalogTab'

export interface Subscription {
  interval_hours: number
  auto_apply: boolean
  starter_rule: StarterAction
}

interface Props {
  entry: CatalogEntry
  scoringInactive: CatalogResponse['risk_scoring_inactive_reason']
  onSubscribe: (data: Subscription) => Promise<unknown>
  onClose: () => void
}

export default function SubscribeDialog({ entry, scoringInactive, onSubscribe, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [hours, setHours] = useState(String(entry.default_interval_hours))
  const [autoApply, setAutoApply] = useState(true)
  const [starter, setStarter] = useState<StarterAction>('none')

  return (
    <FormDialog
      title={t('securityLists.catalog.subscribeTitle', { name: entry.name })}
      read={(): Subscription => ({ interval_hours: Number(hours), auto_apply: autoApply, starter_rule: starter })}
      onSave={onSubscribe}
      submitLabel={t('securityLists.catalog.subscribe')}
      onClose={onClose}
    >
      <p className="text-sm text-muted-foreground">{t('securityLists.catalog.subscribeHelp', { list: entry.list_name })}</p>
      {entry.caution && <Warning>{entry.caution}</Warning>}
      <div>
        <Field label={t('securityLists.catalog.starterRule')} htmlFor={`${id}-starter`} hint={t(`securityLists.catalog.actionHelp.${starter}`)}>
          <select id={`${id}-starter`} className="input" value={starter} onChange={(e) => setStarter(e.target.value as StarterAction)}>
            {entry.allowed_actions.map((action) => (
              <option key={action} value={action}>
                {t(`securityLists.catalog.actions.${action}`)}{action === entry.recommended_use ? ` (${t('securityLists.catalog.recommendedShort')})` : ''}
              </option>
            ))}
          </select>
        </Field>
        {starter !== 'none' && <code className="mt-1 block break-all font-mono text-xs">{entry.starter_expression}</code>}
        {starter === 'score' && scoringInactive && <Problem>{t(`securityLists.catalog.scoringInactive.${scoringInactive}`)}</Problem>}
      </div>
      <Field label={t('securityLists.feeds.updateInterval')} htmlFor={`${id}-hours`}>
        <input id={`${id}-hours`} type="number" min={1} max={720} required className="input" value={hours} onChange={(e) => setHours(e.target.value)} />
      </Field>
      <label className="flex cursor-pointer items-start gap-3 text-sm">
        <input type="checkbox" className="mt-1" checked={autoApply} onChange={(e) => setAutoApply(e.target.checked)} />
        <span>
          {t('securityLists.feeds.autoApply')}
          <span className="block text-xs text-muted-foreground">{t('securityLists.feeds.autoApplyHelp')}</span>
        </span>
      </label>
    </FormDialog>
  )
}
