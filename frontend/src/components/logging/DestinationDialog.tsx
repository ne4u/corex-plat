import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Stethoscope } from 'lucide-react'
import {
  Destination, DestinationData, DESTINATIONS, fieldsFor, isOn, isRequired, LOG_SOURCES, LogSource, nameTaken, OptionField, Options, otherOptions, problemOf, savedOptions, SECRET_MASK, startOptions,
} from '../../lib/logDestinations'
import { getErrorDetail, vector } from '../../services/api'
import FormDialog from '../FormDialog'
import { Button } from '../ui'
import CheckResult, { Checked } from './CheckResult'

interface Props {
  /** Not set for a new one. */
  destination?: Destination
  others: Destination[]
  onSave: (data: DestinationData) => Promise<unknown>
  onClose: () => void
}

export default function DestinationDialog({ destination, others, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [name, setName] = useState(destination?.name ?? '')
  const [type, setType] = useState(destination?.type ?? 'elasticsearch')
  const [source, setSource] = useState(destination?.source || 'corex')
  const [enabled, setEnabled] = useState(destination?.enabled ?? true)
  // One set for each type, so that a look at another type loses nothing.
  const [all, setAll] = useState<Record<string, Options>>(destination ? { [destination.type]: startOptions(destination) } : {})
  const [checking, setChecking] = useState(false)
  const [checked, setChecked] = useState<Checked | null>(null)

  const options = all[type] ?? {}
  const set = (key: string, value: unknown) => {
    setAll({ ...all, [type]: { ...options, [key]: value } })
    // It was about something else.
    setChecked(null)
  }
  const stored = destination?.type === type ? destination.options : {}
  const fields = fieldsFor(type, options)
  const labelOf = (field: OptionField) => t(`pages:logs.options.${field.label ?? field.key}`)
  const other = otherOptions(type, options)

  /** What is wrong, in words. */
  const problem = (on: boolean) => {
    const found = problemOf(type, options, on)
    return found && t(`pages:logs.forwarding.problems.${found.kind}`, { field: labelOf(found.field) })
  }
  const read = (): DestinationData | string => {
    if (!name.trim()) return t('pages:logs.forwarding.problems.missing', { field: t('common:table.name') })
    if (nameTaken({ name, source }, others)) return t('pages:logs.forwarding.problems.nameTaken')
    return problem(enabled) ?? { name: name.trim(), type, source, options: savedOptions(type, options), enabled }
  }

  const check = async () => {
    const wrong = problem(true)
    if (wrong) return setChecked({ ok: false, output: wrong })
    setChecking(true)
    setChecked(null)
    try {
      const { data } = await vector.testSink({ name: name.trim() || 'test', type, source, options: savedOptions(type, options), ...(destination && { sink_id: destination.id }) })
      setChecked({ ok: data.ok, output: data.output ?? '' })
    } catch (err) {
      setChecked({ ok: false, output: getErrorDetail(err, t('common:errors.requestFailed')) })
    } finally {
      setChecking(false)
    }
  }

  const input = (field: OptionField) => {
    const { key, kind, choices = [], words, placeholder } = field
    const own = `${id}-${key}`
    const value = String(options[key] ?? '')
    const more = { id: own, 'aria-describedby': field.hint ? `${own}-hint` : undefined }
    const example = typeof placeholder === 'object' ? placeholder[source as LogSource] : placeholder
    if (kind === 'select') {
      const known = value || choices[0]
      return (
        <select {...more} className="input" value={known} onChange={(e) => set(key, e.target.value)}>
          {choices.map((one) => <option key={one} value={one}>{words ? t(`pages:logs.choices.${one || 'elasticsearch'}`) : one}</option>)}
          {!choices.includes(known) && <option value={known}>{known}</option>}
        </select>
      )
    }
    if (kind === 'headers') return <textarea {...more} dir="ltr" className="input font-mono" rows={3} placeholder={example} value={value} onChange={(e) => set(key, e.target.value)} />
    if (kind === 'secret') {
      const kept = value === SECRET_MASK
      return (
        <div className="flex items-center gap-2">
          <input
            {...more}
            type="password"
            autoComplete="new-password"
            className="input"
            placeholder={kept ? t('pages:logs.forwarding.keepSecret') : example}
            value={kept ? '' : value}
            onChange={(e) => set(key, e.target.value || (stored[key] ? SECRET_MASK : ''))}
          />
          {kept && !isRequired(field, {}) && (
            <Button size="sm" variant="ghost" aria-label={`${t('common:actions.remove')}: ${labelOf(field)}`} onClick={() => set(key, '')}>{t('common:actions.remove')}</Button>
          )}
        </div>
      )
    }
    return <input {...more} type="text" dir="ltr" className="input" placeholder={example} value={value} onChange={(e) => set(key, e.target.value)} />
  }

  const row = (field: OptionField) => {
    const { key, kind, hint } = field
    const own = `${id}-${key}`
    const help = hint && <p id={`${own}-hint`} className="mt-1 text-xs text-muted-foreground">{t(`pages:logs.optionHints.${hint}`)}</p>
    if (kind === 'check') {
      return (
        <div key={key} className="flex items-start gap-2 text-sm sm:col-span-2">
          <input id={own} type="checkbox" className="mt-1" aria-describedby={hint ? `${own}-hint` : undefined} checked={isOn(options[key])} onChange={(e) => set(key, e.target.checked)} />
          <div><label htmlFor={own}>{labelOf(field)}</label>{help}</div>
        </div>
      )
    }
    return (
      <div key={key} className={kind === 'headers' || kind === 'urls' ? 'sm:col-span-2' : undefined}>
        <label className="label" htmlFor={own}>{labelOf(field)}</label>
        {input(field)}
        {help}
      </div>
    )
  }

  const rare = fields.filter(({ more }) => more)
  return (
    <FormDialog title={t(destination ? 'pages:logs.forwarding.edit' : 'pages:logs.forwarding.add')} read={read} onSave={onSave} onClose={onClose}>
      <div className="grid gap-4 sm:grid-cols-2">
        <div>
          <label className="label" htmlFor={`${id}-name`}>{t('common:table.name')}</label>
          <input id={`${id}-name`} type="text" className="input" maxLength={120} value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <div>
          <label className="label" htmlFor={`${id}-source`}>{t('pages:logs.forwarding.source')}</label>
          <select id={`${id}-source`} className="input" value={source} onChange={(e) => setSource(e.target.value)}>
            {LOG_SOURCES.map((one) => <option key={one} value={one}>{t(`pages:logs.sources.${one}`)}</option>)}
          </select>
        </div>
        <div className="sm:col-span-2">
          <label className="label" htmlFor={`${id}-type`}>{t('pages:logs.forwarding.type')}</label>
          <select id={`${id}-type`} className="input" value={type} onChange={(e) => { setType(e.target.value); setChecked(null) }}>
            {Object.entries(DESTINATIONS).map(([key, one]) => <option key={key} value={key}>{one.name}</option>)}
          </select>
        </div>
        {fields.filter(({ more }) => !more).map(row)}
      </div>

      {rare.length > 0 && (
        <details className="rounded-lg border border-border">
          <summary className="cursor-pointer px-4 py-3 text-sm font-medium">{t('pages:logs.forwarding.more')}</summary>
          <div className="grid gap-4 border-t border-border p-4 sm:grid-cols-2">{rare.map(row)}</div>
        </details>
      )}
      {other.length > 0 && <p className="text-xs text-muted-foreground">{t('pages:logs.forwarding.otherOptions')} <bdi dir="ltr" className="font-mono">{other.join(', ')}</bdi></p>}

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> {t('pages:logs.forwarding.enabled')}
      </label>

      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <Button size="sm" variant="secondary" icon={Stethoscope} disabled={checking} onClick={() => void check()}>{t(checking ? 'pages:logs.forwarding.checking' : 'pages:logs.forwarding.check')}</Button>
          <span className="text-xs text-muted-foreground">{t('pages:logs.forwarding.checkHint')}</span>
        </div>
        {checked && <CheckResult result={checked} onDismiss={() => setChecked(null)} />}
      </div>
    </FormDialog>
  )
}
