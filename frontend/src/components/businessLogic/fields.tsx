import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import { IconButton } from '../ui'
import { Condition, Endpoint, ObjectRef, Scope, Source, Unit, UNIT_NAMES, unitOf, UNITS } from './model'

const METHODS = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']
const CONDITION_SOURCES: Source[] = ['param', 'query', 'form', 'cookie']
export const TABLE = 'w-full text-sm text-start [&_th]:pe-4 [&_th]:whitespace-nowrap [&_td]:pe-4 [&_td]:py-2'

export function Field({ label, htmlFor, hint, children }: { label: string; htmlFor?: string; hint?: string; children: ReactNode }) {
  return (
    <div>
      <label className="label" htmlFor={htmlFor}>{label}</label>
      {children}
      {hint && <p className="text-xs text-muted-foreground mt-1">{hint}</p>}
    </div>
  )
}

/** Rows of "source + name", with a value column for conditions. */
export function RefRows<T extends ObjectRef>({ rows, sources, blank, label, addLabel, min = 0, onChange }: {
  rows: T[]
  sources: Source[]
  blank: T
  label: string
  addLabel: string
  min?: number
  onChange: (rows: T[]) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const patch = (i: number, change: Partial<Condition>) =>
    onChange(rows.map((r, n) => (n === i ? { ...r, ...change } : r)))
  return (
    <fieldset className="space-y-2">
      <legend className="label">{label}</legend>
      {rows.map((row, i) => (
        <div key={i} className="flex items-center gap-2">
          <select
            className="input !w-52 shrink-0"
            aria-label={`${label}: ${t('pages:businessLogic.form.source')}`}
            value={row.source}
            onChange={(e) => patch(i, { source: e.target.value as Source })}
          >
            {sources.map((s) => <option key={s} value={s}>{t(`pages:businessLogic.sources.${s}`)}</option>)}
          </select>
          <input
            className="input font-mono"
            aria-label={`${label}: ${t('pages:businessLogic.form.field')}`}
            placeholder={t('pages:businessLogic.form.field')}
            value={row.name}
            required
            onChange={(e) => patch(i, { name: e.target.value })}
          />
          {'value' in row && (
            <>
              <span className="text-muted-foreground">=</span>
              <input
                className="input font-mono"
                aria-label={`${label}: ${t('pages:businessLogic.form.value')}`}
                placeholder={t('pages:businessLogic.form.value')}
                value={String(row.value)}
                required
                onChange={(e) => patch(i, { value: e.target.value })}
              />
            </>
          )}
          <IconButton
            icon={X}
            aria-label={t('common:actions.remove')}
            disabled={rows.length <= min}
            onClick={() => onChange(rows.filter((_, n) => n !== i))}
          />
        </div>
      ))}
      {rows.length < 10 && (
        <button type="button" className="text-xs text-primary hover:underline flex items-center gap-1" onClick={() => onChange([...rows, blank])}>
          <Plus className="h-3 w-3" /> {addLabel}
        </button>
      )}
    </fieldset>
  )
}

export function ScopeSelect({ id, options, value, required, onChange }: {
  id: string
  options: Scope[]
  value: number[]
  required?: boolean
  onChange: (ids: number[]) => void
}) {
  // A saved id that is gone stays listed so it can be deselected: dropping it
  // silently could widen the rule to everything.
  const stale = value.filter((v) => !options.some((o) => o.id === v))
  return (
    <select
      id={id}
      multiple
      required={required}
      className="input !h-24"
      value={value.map(String)}
      onChange={(e) => onChange(Array.from(e.target.selectedOptions).map((o) => Number(o.value)))}
    >
      {options.map((o) => <option key={o.id} value={o.id}>{o.name}</option>)}
      {stale.map((v) => <option key={`stale-${v}`} value={v}>#{v}</option>)}
    </select>
  )
}

/** Methods, path and conditions of a page or API call. */
export function EndpointFields({ id, value, pathHint, conditionsHint, onChange }: {
  id: string
  value: Endpoint
  pathHint?: string
  conditionsHint?: string
  onChange: (change: Partial<Endpoint>) => void
}) {
  const { t } = useTranslation('pages')
  return (
    <>
      <Field label={t('businessLogic.form.path')} htmlFor={`${id}-path`} hint={pathHint}>
        <input id={`${id}-path`} className="input font-mono" required value={value.path} onChange={(e) => onChange({ path: e.target.value })} />
      </Field>
      <fieldset>
        <legend className="label">{t('businessLogic.form.methods')}</legend>
        <div className="flex flex-wrap gap-x-4 gap-y-1">
          {METHODS.map((m) => (
            <label key={m} className="flex items-center gap-1.5 text-xs font-mono">
              <input
                type="checkbox"
                checked={value.methods.includes(m)}
                onChange={(e) => onChange({ methods: e.target.checked ? [...value.methods, m] : value.methods.filter((x) => x !== m) })}
              />
              {m}
            </label>
          ))}
        </div>
      </fieldset>
      <div>
        <RefRows
          rows={value.conditions}
          sources={CONDITION_SOURCES}
          blank={{ source: 'param', name: '', value: '' }}
          label={t('businessLogic.form.conditions')}
          addLabel={t('businessLogic.form.addCondition')}
          onChange={(conditions) => onChange({ conditions })}
        />
        {conditionsHint && <p className="text-xs text-muted-foreground mt-1">{conditionsHint}</p>}
      </div>
    </>
  )
}

export function EndpointSummary({ methods, path, conditions }: { methods: string[] | null; path: string; conditions: Condition[] | null }) {
  const { t } = useTranslation('pages')
  return (
    <>
      {!!methods?.length && <span className="text-muted-foreground">{methods.join(', ')} </span>}
      {path}
      {(conditions || []).map((c, i) => (
        <div key={i} className="text-muted-foreground">{t(`businessLogic.sources.${c.source}`)} {c.name}={c.value}</div>
      ))}
    </>
  )
}

/** A number of seconds, entered in a unit that suits it. Optional means 0 may be left out. */
export function DurationInput({ id, value, optional, onChange }: { id: string; value: number; optional?: boolean; onChange: (seconds: number) => void }) {
  const { t } = useTranslation('pages')
  const [chosen, setChosen] = useState(() => unitOf(value))
  const unit = value % UNITS[chosen] === 0 ? chosen : unitOf(value)
  return (
    <div className="flex gap-2">
      <input
        id={id}
        className="input"
        type="number"
        min={optional ? 0 : 1}
        step="any"
        required={!optional}
        value={value ? value / UNITS[unit] : ''}
        onChange={(e) => onChange(Math.round(Number(e.target.value) * UNITS[unit]))}
      />
      <select
        className="input !w-32 shrink-0"
        aria-label={t('businessLogic.units.label')}
        value={unit}
        onChange={(e) => {
          const next = e.target.value as Unit
          setChosen(next)
          onChange((value / UNITS[unit]) * UNITS[next])
        }}
      >
        {[...UNIT_NAMES].reverse().map((u) => <option key={u} value={u}>{t(`businessLogic.units.${u}`)}</option>)}
      </select>
    </div>
  )
}
