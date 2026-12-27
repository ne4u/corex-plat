import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  backendIds, Draft, freeName, isToken, Kind, KINDS, PAGE_SAMPLE, PREFIXES, readAnswers, SAMPLES, sizeName, SIZES, toDraft, toFields, Transform,
  usualAnswers, writeAnswers,
} from '../../lib/transforms'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'
import { SegmentedControl } from '../ui'
import AnswersField from './AnswersField'
import MaskFields from './MaskFields'
import Preview from './Preview'
import { InsertFields, ReplaceFields } from './TextFields'

export type TransformData = Record<string, unknown>

interface Props {
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: Transform
  isNew: boolean
  backends: { id: number; name: string }[]
  /** Names of the other transforms. */
  taken: string[]
  onSave: (data: TransformData) => Promise<unknown>
  onClose: () => void
}

export default function TransformDialog({ rule, isNew, backends, taken, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [draft, setDraft] = useState(() => toDraft(rule))
  const [name, setName] = useState(isNew ? '' : rule?.name ?? '')
  const [answers, setAnswers] = useState(() => (rule ? readAnswers(rule.content_types) : usualAnswers('mask')))
  const [scope, setScope] = useState(() => {
    const ids = rule ? backendIds(rule) : []
    return ids.length > 0 ? ids : null
  })
  const [size, setSize] = useState(rule?.max_body_size ?? SIZES[0])

  const change = (fields: Partial<Draft>) => setDraft((prev) => ({ ...prev, ...fields }))
  const choose = (kind: Kind) => {
    // A choice of the user stays.
    if (answers && writeAnswers(answers) === writeAnswers(usualAnswers(draft.kind))) setAnswers(usualAnswers(kind))
    change({ kind })
  }

  const suggested = () => {
    if (draft.kind === 'mask') return t(`responseTransforms.suggest.mask.${draft.what}`)
    if (draft.kind === 'inject') return t(`responseTransforms.suggest.insert.${draft.place}`)
    const text = draft.find.trim().replace(/\s+/g, ' ')
    return text ? t('responseTransforms.suggest.replace', { text: text.length > 40 ? `${text.slice(0, 40)}…` : text }) : ''
  }
  const suggestedName = freeName(suggested(), taken)
  const fields = toFields(draft)

  const read = (): TransformData | string => {
    if (typeof fields === 'string') return t(`responseTransforms.errors.${fields}`)
    const types = writeAnswers(answers)
    if (answers && !types) return t('responseTransforms.errors.answers')
    if (scope?.length === 0) return t('responseTransforms.errors.backend')
    return {
      ...fields,
      name: name.trim() || suggestedName,
      content_types: types || null,
      max_body_size: size,
      // `backend_id` is from before a rule could have several. Left alone, it would undo "all backends".
      backend_id: null,
      backend_ids: scope ?? [],
    }
  }

  const next = (saved: TransformData) => {
    setName('')
    change({ pattern: '', find: '', replacement: '', insert: '' })
    return t('responseTransforms.added', { name: saved.name })
  }

  const sample = draft.kind === 'inject' ? PAGE_SAMPLE
    : draft.kind === 'mask' ? (draft.what === 'own' ? '' : SAMPLES[draft.what])
      : draft.syntax === 'text' ? draft.find : ''

  return (
    <FormDialog
      title={t(isNew ? 'responseTransforms.modal.addTitle' : 'responseTransforms.modal.editTitle')}
      read={read}
      onSave={onSave}
      onNext={isNew ? next : undefined}
      onClose={onClose}
    >
      <div>
        <span className="label" id={`${id}-kind`}>{t('responseTransforms.kind.label')}</span>
        <SegmentedControl
          aria-labelledby={`${id}-kind`}
          options={KINDS.map((value) => ({ value, label: t(`responseTransforms.kind.${value}`) }))}
          value={draft.kind}
          onChange={choose}
        />
        <p className="mt-1 text-xs text-muted-foreground">{t(`responseTransforms.kind.${draft.kind}Help`)}</p>
      </div>

      {draft.kind === 'mask' && <MaskFields draft={draft} onChange={change} />}
      {draft.kind === 'replace' && <ReplaceFields draft={draft} onChange={change} />}
      {draft.kind === 'inject' && <InsertFields draft={draft} onChange={change} />}

      <Preview fields={typeof fields === 'string' ? null : fields} example={sample} />

      <div className="space-y-5 border-t border-border pt-5">
        <div>
          <AnswersField value={answers} usual={usualAnswers(draft.kind)} onChange={setAnswers} />
          {draft.kind === 'mask' && <p className="mt-2 text-xs text-muted-foreground">{t('responseTransforms.size.maskNotice', { size: sizeName(size) })}</p>}
        </div>
        <ScopeField label={t('responseTransforms.backends')} options={backends} value={scope} onChange={setScope} none={t('responseTransforms.noBackends')} />
        <Field label={t('responseTransforms.modal.name')} htmlFor={`${id}-name`} hint={t('responseTransforms.modal.nameHelp')}>
          <input id={`${id}-name`} type="text" className="input" placeholder={suggestedName} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
      </div>

      <details className="rounded-lg border border-border">
        <summary className="cursor-pointer px-4 py-2.5 text-sm font-medium">{t('responseTransforms.more')}</summary>
        <div className="space-y-5 border-t border-border p-4">
          <Field label={t('responseTransforms.size.label')} htmlFor={`${id}-size`} hint={t('responseTransforms.size.help')}>
            <select id={`${id}-size`} className="input" value={size} onChange={(e) => setSize(Number(e.target.value))}>
              {[...new Set([...SIZES, rule?.max_body_size ?? SIZES[0]])].sort((a, b) => a - b).map((bytes) => <option key={bytes} value={bytes}>{sizeName(bytes)}</option>)}
            </select>
          </Field>
          {draft.kind === 'mask' && isToken(draft.shown) && (
            <Field label={t('responseTransforms.mask.prefix')} htmlFor={`${id}-prefix`} hint={t('responseTransforms.mask.prefixHelp')}>
              <input
                id={`${id}-prefix`}
                type="text"
                className="input font-mono"
                autoComplete="off"
                spellCheck={false}
                placeholder={PREFIXES[draft.shown]}
                value={draft.prefix}
                onChange={(e) => change({ prefix: e.target.value })}
              />
            </Field>
          )}
          {draft.kind === 'mask' && draft.shown === 'encrypt' && (
            <Field label={t('responseTransforms.mask.key')} htmlFor={`${id}-key`} hint={t('responseTransforms.mask.keyHelp')}>
              <input
                id={`${id}-key`}
                type="text"
                className="input font-mono"
                autoComplete="off"
                spellCheck={false}
                placeholder="RESP_TRANSFORM_KEY"
                value={draft.key}
                onChange={(e) => change({ key: e.target.value })}
              />
            </Field>
          )}
        </div>
      </details>
    </FormDialog>
  )
}
