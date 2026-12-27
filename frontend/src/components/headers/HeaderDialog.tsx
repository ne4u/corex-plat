import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  backendIds, HeaderBackend, HeaderKind, HeaderRule, HSTS, isHsts, isHttp, listenerIds, Preset, presetFor, PRESETS, readWhen, writeWhen,
} from '../../lib/headers'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Warning } from '../pageProtect/layout'
import ScopeField from '../ScopeField'
import { Button, SegmentedControl } from '../ui'
import ConditionField from './ConditionField'

export type HeaderData = Record<string, unknown>

interface Props {
  kind: HeaderKind
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: HeaderRule
  isNew: boolean
  backends: HeaderBackend[]
  /** The backends behind some listeners, for a rule from before it was for backends. */
  behind: (listeners: number[]) => number[]
  listenerNames: (listeners: number[]) => string
  onSave: (data: HeaderData) => Promise<unknown>
  /** Opens the settings for Strict-Transport-Security. */
  onHsts: () => void
  onClose: () => void
}

const ACTIONS = ['override', 'add', 'del'] as const
type Action = typeof ACTIONS[number]

export default function HeaderDialog({ kind, rule, isNew, backends, behind, listenerNames, onSave, onHsts, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const response = kind === 'response'
  const [header, setHeader] = useState(rule?.header ?? '')
  const [action, setAction] = useState<Action>(ACTIONS.find((name) => name === rule?.action) ?? 'override')
  const [value, setValue] = useState(rule?.value ?? '')
  const [when, setWhen] = useState(() => readWhen(rule ?? { condition: null, condition_text: null }))
  const [scope, setScope] = useState(() => {
    const ids = rule ? backendIds(rule) : []
    return ids.length > 0 ? ids : null
  })
  const [limit, setLimit] = useState(rule ? listenerIds(rule) : [])

  // One that the rule has already stays in the list, so that it can be removed.
  const choices = backends.filter((backend) => isHttp(backend) || scope?.includes(backend.id))
  const preset = response ? presetFor(header) : undefined

  const use = (chosen: Preset) => {
    setHeader(chosen.header)
    setAction(chosen.action)
    setValue(chosen.value)
  }

  const read = (): HeaderData | string => {
    if (!header.trim()) return t('pages:headers.errors.header')
    // A long value can be pasted with line breaks.
    const line = value.trim().replace(/\s*\n\s*/g, ' ')
    if (action !== 'del' && !line) return t('pages:headers.errors.empty')
    const condition = writeWhen(when)
    if (typeof condition === 'string') return t(`pages:headers.errors.${condition}`)
    if (scope?.length === 0) return t('pages:headers.errors.backend')
    return {
      header: header.trim(), action, value: action === 'del' ? '' : line, ...condition, backend_ids: scope ?? [],
      // From before there were lists. Left alone, they would undo "all backends".
      ...(response ? { listener_id: null, listener_ids: limit } : { backend_id: null }),
    }
  }

  const next = (saved: HeaderData) => {
    setHeader('')
    setValue('')
    return t('pages:headers.added', { header: saved.header })
  }

  const useBackends = () => {
    const found = behind(limit)
    setScope(choices.every((backend) => found.includes(backend.id)) ? null : found)
    setLimit([])
  }

  return (
    <FormDialog
      title={t(`pages:headers.modal.${isNew ? 'add' : 'edit'}${response ? 'Response' : 'Request'}Title`)}
      read={read}
      onSave={onSave}
      onNext={isNew ? next : undefined}
      onClose={onClose}
    >
      {isNew && response && !header && (
        <div>
          <span className="label" id={`${id}-presets`}>{t('pages:headers.presets')}</span>
          <div className="flex flex-wrap gap-2" role="group" aria-labelledby={`${id}-presets`}>
            {[...PRESETS.filter((p) => p.action !== 'del'), null, ...PRESETS.filter((p) => p.action === 'del')].map((p) => (
              <button
                key={p?.header ?? HSTS}
                type="button"
                className="rounded-full border border-border px-3 py-1 text-xs hover:bg-muted"
                onClick={() => (p ? use(p) : onHsts())}
              >
                {p?.action === 'del' ? t('pages:headers.removePreset', { header: p.header }) : p?.header ?? HSTS}
              </button>
            ))}
          </div>
        </div>
      )}

      <div className="grid gap-5 sm:grid-cols-2">
        <Field
          label={t('pages:headers.modal.header')}
          htmlFor={`${id}-header`}
          hint={preset && t(`pages:headers.about.${preset.header}`)}
        >
          <input id={`${id}-header`} type="text" className="input font-mono" autoComplete="off" spellCheck={false} placeholder="X-Example" value={header} onChange={(e) => setHeader(e.target.value)} />
        </Field>
        <div>
          <span className="label" id={`${id}-action`}>{t('pages:headers.modal.action')}</span>
          <SegmentedControl
            aria-labelledby={`${id}-action`}
            options={ACTIONS.map((name) => ({ value: name, label: t(`pages:headers.actions.${name}`) }))}
            value={action}
            onChange={setAction}
          />
          <p className="mt-1 text-xs text-muted-foreground">{t(`pages:headers.actionHelp.${kind}.${action}`)}</p>
        </div>
      </div>

      {isNew && response && isHsts(header) && (
        <Warning action={<Button size="sm" variant="secondary" onClick={onHsts}>{t('pages:headers.hsts.open')}</Button>}>
          {t('pages:headers.hsts.hasSettings')}
        </Warning>
      )}

      {action !== 'del' && (
        <Field label={t('pages:headers.modal.value')} htmlFor={`${id}-value`}>
          <textarea id={`${id}-value`} rows={value.length > 90 ? 4 : 2} className="input font-mono" spellCheck={false} value={value} onChange={(e) => setValue(e.target.value)} />
          {preset?.values && (
            <div className="mt-1 flex flex-wrap gap-x-3 gap-y-1 text-xs">
              {preset.values.map((other) => (
                <button key={other} type="button" className="font-mono text-primary hover:underline" onClick={() => setValue(other)}>{other}</button>
              ))}
            </div>
          )}
        </Field>
      )}

      <ConditionField value={when} response={response} onChange={setWhen} />

      <div className="space-y-3 border-t border-border pt-5">
        <ScopeField label={t('pages:headers.backends')} options={choices} value={scope} onChange={setScope} none={t('pages:headers.noBackends')} />
        {limit.length > 0 && (
          <Warning action={<Button size="sm" variant="secondary" onClick={useBackends}>{t('pages:headers.limit.useBackends')}</Button>}>
            {t('pages:headers.limit.explain', { names: listenerNames(limit) })}
          </Warning>
        )}
      </div>
    </FormDialog>
  )
}
