import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { cn } from '../../lib/utils'
import { DETECTORS, Draft, isToken, maskExample, MASKS } from '../../lib/transforms'
import { DurationInput, Field } from '../businessLogic/fields'

interface Props {
  draft: Draft
  onChange: (change: Partial<Draft>) => void
}

/** What is hidden, and what visitors see instead. */
export default function MaskFields({ draft, onChange }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const { what, shown } = draft
  return (
    <>
      <Field label={t('responseTransforms.mask.what')} htmlFor={`${id}-what`} hint={t(`responseTransforms.mask.finds.${what}`)}>
        <select id={`${id}-what`} className="input" value={what} onChange={(e) => onChange({ what: e.target.value as Draft['what'] })}>
          {[...DETECTORS, 'own' as const].map((name) => <option key={name} value={name}>{t(`responseTransforms.mask.names.${name}`)}</option>)}
        </select>
      </Field>
      {what === 'own' && (
        <Field label={t('responseTransforms.pattern')} htmlFor={`${id}-pattern`} hint={t('responseTransforms.mask.patternHelp')}>
          <input
            id={`${id}-pattern`}
            type="text"
            className="input font-mono"
            autoComplete="off"
            spellCheck={false}
            placeholder="CUST-\d{6}"
            value={draft.pattern}
            onChange={(e) => onChange({ pattern: e.target.value })}
          />
        </Field>
      )}

      <fieldset>
        <legend className="label">{t('responseTransforms.mask.shown')}</legend>
        <div className="space-y-2">
          {MASKS.map((mode) => (
            <label
              key={mode}
              className={cn('flex cursor-pointer items-start gap-3 rounded-lg border px-3 py-2.5', shown === mode ? 'border-primary bg-primary/5' : 'border-border hover:bg-muted/50')}
            >
              <input type="radio" name={`${id}-shown`} className="mt-1" checked={shown === mode} onChange={() => onChange({ shown: mode })} aria-describedby={`${id}-${mode}`} />
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-baseline justify-between gap-x-3">
                  <span className="text-sm font-medium">{t(`responseTransforms.mask.modes.${mode}`)}</span>
                  <span className="min-w-0 truncate font-mono text-xs text-muted-foreground">{maskExample(what, mode, shown === mode ? draft.prefix.trim() : '')}</span>
                </span>
                <span id={`${id}-${mode}`} className="block text-xs text-muted-foreground">{t(`responseTransforms.mask.modeHelp.${mode}`)}</span>
              </span>
            </label>
          ))}
        </div>
      </fieldset>

      {isToken(shown) && (
        <div className="space-y-5 rounded-lg border border-border bg-background p-4">
          <p className="text-xs text-muted-foreground">{t('responseTransforms.mask.tokenHelp')}</p>
          {shown === 'tokenize' && (
            <Field label={t('responseTransforms.mask.ttl')} htmlFor={`${id}-ttl`} hint={t('responseTransforms.mask.ttlHelp')}>
              <DurationInput id={`${id}-ttl`} value={draft.ttl} onChange={(ttl) => onChange({ ttl })} />
            </Field>
          )}
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-1" checked={draft.query} onChange={(e) => onChange({ query: e.target.checked })} />
            <span>
              {t('responseTransforms.mask.query')}
              <span className="block text-xs text-muted-foreground">{t('responseTransforms.mask.queryHelp')}</span>
            </span>
          </label>
        </div>
      )}
    </>
  )
}
