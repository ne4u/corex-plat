import { FormEvent, useCallback, useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RotateCcw } from 'lucide-react'
import {
  BUFFER_SIZE_KEY,
  BUFFERS_KEY,
  BUSY_BUFFERS_KEY,
  checkBufferGroup,
  isTrue,
  NEXT_UPSTREAM_CONDITIONS,
  NEXT_UPSTREAM_DEFAULT,
  NEXT_UPSTREAM_KEY,
  normalizeWhitespace,
  parseNextUpstream,
  serializeNextUpstream,
  TOGGLE_FIELDS,
  TUNING_SECTIONS,
  validateTuningValue,
} from '../../lib/angieTuning'
import { notifyConfigChanged } from '../../lib/configStatus'
import { useProxyEngine } from '../../hooks/useProxyEngine'
import { getErrorDetail, settings } from '../../services/api'
import HaproxyPerformanceTab from './HaproxyPerformanceTab'
import { LoadState, SaveBar } from '../apiArmor/shared'
import { Section, Toggle } from '../pageProtect/formFields'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'

type Values = Record<string, string>
type Stored = Record<string, string | null>

const TEXT_FIELDS = TUNING_SECTIONS.flatMap((s) => s.fields)
const TOGGLE_KEYS: string[] = TOGGLE_FIELDS.map((t) => t.key)
const ALL_KEYS = [...TEXT_FIELDS.map((f) => f.key), NEXT_UPSTREAM_KEY, ...TOGGLE_KEYS]

/** Built-in defaults, used only when the API omits a deployment default. */
function builtInDefaults(): Values {
  const out: Values = { [NEXT_UPSTREAM_KEY]: NEXT_UPSTREAM_DEFAULT }
  for (const f of TEXT_FIELDS) out[f.key] = f.defaultValue
  for (const key of TOGGLE_KEYS) out[key] = 'false'
  return out
}

function normalize(key: string, value: string): string {
  if (key === NEXT_UPSTREAM_KEY) return serializeNextUpstream(parseNextUpstream(value))
  if (TOGGLE_KEYS.includes(key)) return isTrue(value) ? 'true' : 'false'
  return normalizeWhitespace(value)
}

interface FormState {
  stored: Stored
  defaults: Values
  draft: Values
  /** Keys the operator explicitly reset — a matching draft deletes the override. */
  reset: Set<string>
}

function fromApi(data: { stored?: Stored; defaults?: Values } | undefined): FormState {
  const defaults = { ...builtInDefaults(), ...(data?.defaults ?? {}) }
  const stored: Stored = {}
  const draft: Values = {}
  for (const key of ALL_KEYS) {
    stored[key] = data?.stored?.[key] ?? null
    draft[key] = normalize(key, stored[key] ?? defaults[key] ?? '')
  }
  return { stored, defaults, draft, reset: new Set() }
}

/**
 * Value to persist for *key*: null deletes the override (deployment default
 * applies), '' keeps/sets an explicit blank (directive omitted).
 */
function desired(state: FormState, key: string): string | null {
  const value = normalize(key, state.draft[key] ?? '')
  const fallback = normalize(key, state.defaults[key] ?? '')
  const stored = state.stored[key]
  if (value === fallback && (stored === null || state.reset.has(key))) return null
  if (value === '') {
    // No retry conditions selected is a deliberate choice (Angie's own
    // `error timeout`), so it is stored rather than reverting to the default.
    if (key === NEXT_UPSTREAM_KEY) return ''
    return stored === '' && !state.reset.has(key) ? '' : null
  }
  return value
}

function isChanged(state: FormState, key: string): boolean {
  const want = desired(state, key)
  const stored = state.stored[key]
  if (want === null) return stored !== null
  if (stored === null) return true
  return normalize(key, stored) !== want
}

/** What the generator will see for *key*: null when the directive is omitted. */
function effective(state: FormState, key: string): string | null {
  const want = desired(state, key)
  const value = want === null ? state.defaults[key] ?? '' : want
  return value === '' ? null : value
}

export default function PerformanceTab() {
  const engine = useProxyEngine()
  if (engine === 'haproxy') return <HaproxyPerformanceTab />
  return <AngiePerformanceTab />
}

function AngiePerformanceTab() {
  const { t } = useTranslation(['pages', 'common'])
  const p = useCallback((key: string, opts?: Record<string, unknown>) => t(`pages:globalOptions.performance.${key}`, { ...opts }), [t])

  const [state, setState] = useState<FormState | null>(null)
  const [loadError, setLoadError] = useState('')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [saved, setSaved] = useState(false)

  const load = useCallback(async () => {
    try {
      setState(fromApi((await settings.angieTuning()).data))
      setLoadError('')
    } catch (err) {
      setLoadError(getErrorDetail(err, t('common:errors.loadFailed')))
    }
  }, [t])
  useEffect(() => { void load() }, [load])

  const errors = useMemo(() => {
    const out: Record<string, string> = {}
    if (!state) return out
    for (const f of TEXT_FIELDS) {
      const err = validateTuningValue(f.kind, state.draft[f.key] ?? '')
      if (err) out[f.key] = p(`errors.${err}`)
    }
    if (![BUFFER_SIZE_KEY, BUFFERS_KEY, BUSY_BUFFERS_KEY].some((k) => out[k])) {
      const group = checkBufferGroup(
        effective(state, BUFFER_SIZE_KEY),
        effective(state, BUFFERS_KEY),
        effective(state, BUSY_BUFFERS_KEY),
      )
      if (group) out[group.field] = p(`errors.${group.error}`, group.params)
    }
    return out
  }, [state, p])

  if (!state) {
    return (
      <div className="space-y-4">
        <TabHeader title={p('title')} description={p('description')} />
        <LoadState loaded={false} error={loadError} onRetry={() => void load()} />
      </div>
    )
  }

  const changedKeys = ALL_KEYS.filter((k) => isChanged(state, k))
  const invalid = TEXT_FIELDS.find(({ key }) => errors[key])
  const edit = (next: FormState) => {
    setSaved(false)
    setError('')
    setState(next)
  }
  const setValue = (key: string, value: string) => edit({ ...state, draft: { ...state.draft, [key]: value } })
  const resetToDefaults = () => edit({
    ...state,
    draft: Object.fromEntries(ALL_KEYS.map((key) => [key, normalize(key, state.defaults[key] ?? '')])),
    reset: new Set(ALL_KEYS),
  })

  const selectedConditions = new Set(parseNextUpstream(state.draft[NEXT_UPSTREAM_KEY] ?? ''))
  const toggleCondition = (condition: string, on: boolean) => {
    const selected = new Set(selectedConditions)
    if (on) selected.add(condition)
    else selected.delete(condition)
    setValue(NEXT_UPSTREAM_KEY, serializeNextUpstream(selected))
  }

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (saving || changedKeys.length === 0) return
    if (invalid) {
      setError(`${p(`fields.${invalid.label}`)}: ${errors[invalid.key]}`)
      document.getElementById(invalid.key)?.focus()
      return
    }
    setSaving(true)
    setError('')
    try {
      const { data } = await settings.updateAngieTuning(Object.fromEntries(changedKeys.map((key) => [key, desired(state, key)])))
      setState(fromApi(data))
      setSaved(true)
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form onSubmit={save} className="space-y-4">
      <TabHeader title={p('title')} description={p('description')}>
        <Button size="sm" variant="secondary" icon={RotateCcw} disabled={saving} onClick={resetToDefaults}>{p('resetToDefaults')}</Button>
      </TabHeader>

      {TUNING_SECTIONS.map((section) => (
        <Section key={section.id} title={p(`sections.${section.title}`)} help={p(`sectionHelp.${section.title}`)}>
          {section.id === 'retries' && (
            <fieldset className="space-y-2">
              <legend className="label">{p('fields.nextUpstream')}</legend>
              <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
                {NEXT_UPSTREAM_CONDITIONS.map((condition) => (
                  <label key={condition} className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={selectedConditions.has(condition)} onChange={(e) => toggleCondition(condition, e.target.checked)} />
                    <code>{condition}</code>
                  </label>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">{p('help.nextUpstream')}</p>
              {selectedConditions.has('non_idempotent') && <p className="text-xs text-amber-400">{p('help.nonIdempotent')}</p>}
            </fieldset>
          )}

          <div className="grid gap-4 sm:grid-cols-2">
            {section.fields.map((field) => {
              const fallback = state.defaults[field.key] ?? ''
              const omitted = desired(state, field.key) === '' && fallback !== ''
              const help = omitted ? p('help.omitted') : [
                p(field.help ? `help.${field.help}` : `tooltips.${field.label}`),
                fallback && p('defaultHint', { value: fallback }),
              ].filter(Boolean).join(' ')
              return (
                <div key={field.key}>
                  <label htmlFor={field.key} className="label">{p(`fields.${field.label}`)}</label>
                  <input
                    id={field.key}
                    className="input"
                    dir="ltr"
                    value={state.draft[field.key] ?? ''}
                    placeholder={fallback || p('noDefault')}
                    aria-invalid={errors[field.key] ? true : undefined}
                    aria-describedby={`${field.key}-help`}
                    onChange={(e) => setValue(field.key, e.target.value)}
                  />
                  <p id={`${field.key}-help`} className={errors[field.key] ? 'mt-1 text-xs text-red-400' : 'mt-1 text-xs text-muted-foreground'}>{errors[field.key] ?? help}</p>
                </div>
              )
            })}
          </div>
        </Section>
      ))}

      <Section title={p('sections.optIn')} help={p('optInDescription')}>
        {TOGGLE_FIELDS.map((toggle) => (
          <Toggle
            key={toggle.key}
            label={p(`fields.${toggle.label}`)}
            help={p(`help.${toggle.help}`)}
            checked={state.draft[toggle.key] === 'true'}
            onChange={(on) => setValue(toggle.key, on ? 'true' : 'false')}
          />
        ))}
      </Section>

      {saved && <p role="status" className="text-sm text-green-400">{p('saved')}</p>}
      <SaveBar changed={changedKeys.length > 0} saving={saving} error={error} onDiscard={() => edit(fromApi(state))} />
    </form>
  )
}
