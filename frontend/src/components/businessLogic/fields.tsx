import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import ScopeField from '../ScopeField'
import { Button, IconButton } from '../ui'
import { Condition, Endpoint, METHODS, ObjectRef, Scope, Source, splitAddress, Unit, UNIT_NAMES, unitOf, UNITS, withMissing } from './model'

const CONDITION_SOURCES: Source[] = ['param', 'query', 'form', 'cookie']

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
export function RefRows<T extends ObjectRef>({ rows, sources, blank, label, addLabel, hint, params = [], min = 0, onChange }: {
  rows: T[]
  sources: Source[]
  blank: T
  label: string
  addLabel: string
  hint?: string
  /** Names of the variable parts of the path, to choose from. */
  params?: string[]
  min?: number
  onChange: (rows: T[]) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const patch = (i: number, change: Partial<Condition>) =>
    onChange(rows.map((r, n) => (n === i ? { ...r, ...change } : r)))
  const nameLabel = `${label}: ${t('pages:businessLogic.form.field')}`
  return (
    <fieldset className="space-y-2">
      <legend className="label">{label}</legend>
      {rows.map((row, i) => (
        <div key={i} className="flex items-start gap-1">
          <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">
            <select
              className="input !w-auto min-w-60 flex-1"
              aria-label={`${label}: ${t('pages:businessLogic.form.source')}`}
              value={row.source}
              onChange={(e) => {
                const source = e.target.value as Source
                patch(i, { source, ...(source === 'path' && params.length > 0 && !params.includes(row.name) && { name: params[params.length - 1] }) })
              }}
            >
              {sources.map((s) => <option key={s} value={s}>{t(`pages:businessLogic.sources.${s}`)}</option>)}
            </select>
            {row.source === 'path' && params.includes(row.name) ? (
              <select className="input !w-auto min-w-32 flex-1 font-mono" aria-label={nameLabel} value={row.name} onChange={(e) => patch(i, { name: e.target.value })}>
                {params.map((name) => <option key={name}>{name}</option>)}
              </select>
            ) : (
              <input
                className="input !w-auto min-w-32 flex-1 font-mono"
                aria-label={nameLabel}
                placeholder={t('pages:businessLogic.form.field')}
                value={row.name}
                required
                maxLength={128}
                onChange={(e) => patch(i, { name: e.target.value })}
              />
            )}
            {'value' in row && (
              <>
                <span className="text-muted-foreground">=</span>
                <input
                  className="input !w-auto min-w-32 flex-1 font-mono"
                  aria-label={`${label}: ${t('pages:businessLogic.form.value')}`}
                  placeholder={t('pages:businessLogic.form.value')}
                  value={String(row.value)}
                  required
                  maxLength={256}
                  onChange={(e) => patch(i, { value: e.target.value })}
                />
              </>
            )}
          </div>
          {rows.length > min && (
            <IconButton icon={X} className="mt-2" aria-label={t('common:actions.remove')} onClick={() => onChange(rows.filter((_, n) => n !== i))} />
          )}
        </div>
      ))}
      {rows.length < 10 && (
        <button type="button" className="text-xs text-primary hover:underline flex items-center gap-1" onClick={() => onChange([...rows, blank])}>
          <Plus className="h-3 w-3" /> {addLabel}
        </button>
      )}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </fieldset>
  )
}

export function MethodsField({ value, onChange }: { value: string[]; onChange: (methods: string[]) => void }) {
  const { t } = useTranslation('pages')
  return (
    <fieldset>
      <legend className="label">{t('businessLogic.form.methods')}</legend>
      <div className="flex flex-wrap gap-x-4 gap-y-1">
        {METHODS.map((m) => (
          <label key={m} className="flex items-center gap-1.5 text-xs font-mono">
            <input
              type="checkbox"
              checked={value.includes(m)}
              onChange={(e) => onChange(e.target.checked ? [...value, m] : value.filter((x) => x !== m))}
            />
            {m}
          </label>
        ))}
      </div>
    </fieldset>
  )
}

/** Path and conditions of a page or API call. An address copied from the browser is taken apart. */
export function PageFields({ id, value, pathHint, conditionsHint, usedIds, onUseAsId, onPathDone, onChange }: {
  id: string
  value: Pick<Endpoint, 'path' | 'conditions'>
  pathHint?: string
  conditionsHint?: string
  /** Fields that are checked already, and what checks another one. */
  usedIds?: string[]
  onUseAsId?: (name: string) => void
  /** The path was entered, and is ready to be read. */
  onPathDone?: (path: string) => void
  onChange: (change: Partial<Endpoint>) => void
}) {
  const { t } = useTranslation('pages')
  const [fields, setFields] = useState<{ name: string; value: string }[]>([])
  const left = fields.filter(({ name }) => !usedIds?.includes(name) && !value.conditions.some((c) => c.name === name))

  const tidy = () => {
    const address = splitAddress(value.path)
    if (address.path !== value.path) {
      onChange({ path: address.path })
      setFields(address.fields)
    }
    onPathDone?.(address.path)
  }

  return (
    <>
      <div>
        <Field label={t('businessLogic.form.path')} htmlFor={`${id}-path`} hint={pathHint}>
          <input
            id={`${id}-path`}
            className="input font-mono"
            dir="ltr"
            required
            spellCheck={false}
            autoComplete="off"
            value={value.path}
            onChange={(e) => onChange({ path: e.target.value })}
            onBlur={tidy}
          />
        </Field>
        {left.length > 0 && (
          <div role="status" className="mt-2 space-y-2 rounded-lg border border-border bg-muted/30 p-3 text-xs">
            <p>{t('businessLogic.form.fromAddress')}</p>
            {left.map((field) => (
              <div key={field.name} className="flex flex-wrap items-center gap-2">
                <code className="me-auto [overflow-wrap:anywhere]">{field.name}={field.value}</code>
                {onUseAsId && (
                  <Button size="sm" variant="secondary" aria-label={`${t('businessLogic.form.useAsId')}: ${field.name}`} onClick={() => onUseAsId(field.name)}>
                    {t('businessLogic.form.useAsId')}
                  </Button>
                )}
                <Button
                  size="sm"
                  variant="secondary"
                  aria-label={`${t('businessLogic.form.useAsCondition')}: ${field.name}`}
                  onClick={() => onChange({ conditions: [...value.conditions, { source: 'param', ...field }] })}
                >
                  {t('businessLogic.form.useAsCondition')}
                </Button>
              </div>
            ))}
          </div>
        )}
      </div>
      <RefRows
        rows={value.conditions}
        sources={CONDITION_SOURCES}
        blank={{ source: 'param', name: '', value: '' }}
        label={t('businessLogic.form.conditions')}
        addLabel={t('businessLogic.form.addCondition')}
        hint={conditionsHint}
        onChange={(conditions) => onChange({ conditions })}
      />
    </>
  )
}

export function EndpointSummary({ methods, path, conditions }: { methods: string[] | null; path: string; conditions: Condition[] | null }) {
  const { t } = useTranslation('pages')
  return (
    <div className="font-mono text-xs [overflow-wrap:anywhere]">
      {!!methods?.length && <span className="text-muted-foreground">{methods.join(', ')} </span>}
      <span dir="ltr">{path}</span>
      {(conditions || []).map((c, i) => (
        <div key={i} className="mt-0.5 text-muted-foreground">
          <span className="font-sans">{t('businessLogic.form.conditions')}</span> {c.name}={c.value}
          {/* Without a word, it may be in any of the usual places. */}
          {c.source !== 'param' && <span className="font-sans"> ({t(`businessLogic.sources.${c.source}`)})</span>}
        </div>
      ))}
    </div>
  )
}

/** The listeners and backends that a rule or login is for. */
export function ScopeSummary({ listeners, backends, listenerIds, backendIds }: {
  listeners: Scope[]
  backends: Scope[]
  listenerIds: number[] | null
  backendIds: number[] | null
}) {
  const { t } = useTranslation(['pages', 'common'])
  const names = (all: Scope[], ids: number[]) => ids.map((id) => all.find((one) => one.id === id)?.name ?? `#${id}`).join(', ')
  return (
    <div className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">
      <div>{t('pages:businessLogic.form.listeners')}: {listenerIds?.length ? names(listeners, listenerIds) : t('common:scope.all')}</div>
      {!!backendIds?.length && <div>{t('pages:businessLogic.form.backends')}: {names(backends, backendIds)}</div>}
    </div>
  )
}

/** A titled part of a dialog. */
export function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <fieldset className="min-w-0 rounded-lg border border-border p-4 pt-2">
      <legend className="px-1 text-sm font-semibold">{title}</legend>
      <div className="space-y-4">{children}</div>
    </fieldset>
  )
}

/** Options that few need. They start open if one of them is in use, and what is typed never folds them up. */
export function MoreOptions({ title, used, children }: { title: string; used: boolean; children: ReactNode }) {
  const [open] = useState(used)
  return (
    // The browser can't point at a wrong value that is hidden, and saving would do nothing without a word.
    <details open={open} onInvalidCapture={(e) => { e.currentTarget.open = true }} className="rounded-lg border border-border p-4">
      <summary className="cursor-pointer text-sm font-medium">{title}</summary>
      <div className="mt-4 space-y-4">{children}</div>
    </details>
  )
}

/** Where a rule or login applies, and what that means for uploads there. */
export function ScopeFields({ listeners, backends, value, readsBodies, onChange }: {
  listeners: Scope[]
  backends: Scope[]
  value: { listener_ids: number[] | null; backend_ids: number[] | null }
  readsBodies: boolean
  onChange: (change: { listener_ids?: number[] | null; backend_ids?: number[] | null }) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  return (
    <Section title={t('pages:businessLogic.sections.scope')}>
      <div className="grid gap-4 sm:grid-cols-2">
        <ScopeField
          label={t('pages:businessLogic.form.listeners')}
          options={withMissing(listeners, value.listener_ids)}
          value={value.listener_ids}
          onChange={(listener_ids) => onChange({ listener_ids })}
          none={t('common:table.empty')}
        />
        <ScopeField
          label={t('pages:businessLogic.form.backends')}
          options={withMissing(backends, value.backend_ids)}
          value={value.backend_ids}
          onChange={(backend_ids) => onChange({ backend_ids })}
          none={t('common:table.empty')}
          hint={value.listener_ids && value.backend_ids ? t('pages:businessLogic.form.bothScopes') : undefined}
        />
      </div>
      {readsBodies && <p className="text-xs text-muted-foreground">{t('pages:businessLogic.form.bodyHint')}</p>}
    </Section>
  )
}

/** A number of seconds, entered in a unit that suits it. Optional means 0 may be left out. */
export function DurationInput({ id, value, optional, min = 1, max, onChange }: {
  id: string
  value: number
  optional?: boolean
  /** Both in seconds. */
  min?: number
  max?: number
  onChange: (seconds: number) => void
}) {
  const { t } = useTranslation('pages')
  const [chosen, setChosen] = useState(() => unitOf(value))
  const unit = value % UNITS[chosen] === 0 ? chosen : unitOf(value)
  return (
    <div className="flex gap-2">
      <input
        id={id}
        className="input"
        type="number"
        min={optional ? 0 : Math.max(1, min / UNITS[unit])}
        max={max && max / UNITS[unit]}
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
