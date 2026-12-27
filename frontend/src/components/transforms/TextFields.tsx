import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Draft, PLACES, POSITIONS, withSyntax } from '../../lib/transforms'
import { Field } from '../businessLogic/fields'
import { SegmentedControl } from '../ui'

interface Props {
  draft: Draft
  onChange: (change: Partial<Draft>) => void
}

function FindField({ draft, onChange, label, example }: Props & { label: string; example: string }) {
  const { t } = useTranslation('pages')
  const id = useId()
  return (
    <div>
      <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
        <label className="label !mb-0" htmlFor={id}>{label}</label>
        <SegmentedControl
          aria-label={t('responseTransforms.syntax.label')}
          className="!h-7 [&_button]:!text-xs"
          options={(['text', 'pattern'] as const).map((value) => ({ value, label: t(`responseTransforms.syntax.${value}`) }))}
          value={draft.syntax}
          onChange={(syntax) => onChange(withSyntax(draft, syntax))}
        />
      </div>
      <textarea
        id={id}
        rows={draft.find.length > 90 || draft.find.includes('\n') ? 4 : 1}
        className="input font-mono"
        spellCheck={false}
        placeholder={draft.syntax === 'text' ? example : '<title>(.*?)</title>'}
        value={draft.find}
        onChange={(e) => onChange({ find: e.target.value })}
      />
      <p className="mt-1 text-xs text-muted-foreground">{t(`responseTransforms.syntax.${draft.syntax}Help`)}</p>
    </div>
  )
}

export function ReplaceFields({ draft, onChange }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  return (
    <>
      <FindField draft={draft} onChange={onChange} label={t('responseTransforms.replace.find')} example="http://old.example.com" />
      <Field
        label={t('responseTransforms.replace.with')}
        htmlFor={id}
        hint={t(draft.syntax === 'text' ? 'responseTransforms.replace.withHelp' : 'responseTransforms.replace.withGroups')}
      >
        <textarea
          id={id}
          rows={draft.replacement.length > 90 || draft.replacement.includes('\n') ? 4 : 1}
          className="input font-mono"
          spellCheck={false}
          placeholder={draft.syntax === 'text' ? 'https://www.example.com' : '<title>$1 | Shop</title>'}
          value={draft.replacement}
          onChange={(e) => onChange({ replacement: e.target.value })}
        />
      </Field>
    </>
  )
}

export function InsertFields({ draft, onChange }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  return (
    <>
      <Field label={t('responseTransforms.insert.text')} htmlFor={`${id}-text`}>
        <textarea
          id={`${id}-text`}
          rows={4}
          className="input font-mono"
          spellCheck={false}
          placeholder={'<script src="/js/banner.js"></script>'}
          value={draft.insert}
          onChange={(e) => onChange({ insert: e.target.value })}
        />
      </Field>
      <Field label={t('responseTransforms.insert.where')} htmlFor={`${id}-where`}>
        <select id={`${id}-where`} className="input" value={draft.place} onChange={(e) => onChange({ place: e.target.value as Draft['place'] })}>
          {[...PLACES, 'own' as const].map((name) => <option key={name} value={name}>{t(`responseTransforms.insert.places.${name}`)}</option>)}
        </select>
      </Field>
      {draft.place === 'own' && (
        <>
          <div>
            <span className="label" id={`${id}-position`}>{t('responseTransforms.insert.position')}</span>
            <SegmentedControl
              aria-labelledby={`${id}-position`}
              options={POSITIONS.map((value) => ({ value, label: t(`responseTransforms.insert.positions.${value}`) }))}
              value={draft.position}
              onChange={(position) => onChange({ position })}
            />
          </div>
          <FindField draft={draft} onChange={onChange} label={t('responseTransforms.insert.anchor')} example={'<footer>'} />
        </>
      )}
    </>
  )
}
