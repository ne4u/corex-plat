import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Gauge } from 'lucide-react'
import InfoTooltip from '../components/InfoTooltip'
import { getConfigStatus, settings } from '../services/api'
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
} from './angieTuning'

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

export default function GlobalPerformance() {
  const { t } = useTranslation(['pages', 'common'])
  const p = (key: string, opts?: Record<string, unknown>) =>
    opts
      ? t(`pages:globalOptions.performance.${key}`, opts)
      : t(`pages:globalOptions.performance.${key}`)

  const [state, setState] = useState<FormState>(() => fromApi(undefined))
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    settings
      .angieTuning()
      .then((r) => setState(fromApi(r.data)))
      .catch(() => setMessage({ ok: false, text: p('loadFailed') }))
      .finally(() => setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const errors = useMemo(() => {
    const out: Record<string, string> = {}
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
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [state])

  const changedKeys = ALL_KEYS.filter((k) => isChanged(state, k))
  const hasErrors = Object.keys(errors).length > 0

  const setValue = (key: string, value: string) => {
    setMessage(null)
    setState((s) => ({ ...s, draft: { ...s.draft, [key]: value } }))
  }

  const resetToDefaults = () => {
    setMessage(null)
    setState((s) => {
      const draft: Values = {}
      for (const key of ALL_KEYS) draft[key] = normalize(key, s.defaults[key] ?? '')
      return { ...s, draft, reset: new Set(ALL_KEYS) }
    })
  }

  const toggleCondition = (condition: string, on: boolean) => {
    const selected = new Set(parseNextUpstream(state.draft[NEXT_UPSTREAM_KEY] ?? ''))
    if (on) selected.add(condition)
    else selected.delete(condition)
    setValue(NEXT_UPSTREAM_KEY, serializeNextUpstream(selected))
  }

  const save = async () => {
    setSaving(true)
    setMessage(null)
    try {
      const values: Record<string, string | null> = {}
      for (const key of changedKeys) values[key] = desired(state, key)
      const r = await settings.updateAngieTuning(values)
      setState(fromApi(r.data))
      let unapplied = true
      try {
        const sr = await getConfigStatus()
        unapplied = sr.data.unapplied
      } catch {
        // Status check failed — assume unapplied so the banner shows.
        unapplied = true
      }
      window.dispatchEvent(new CustomEvent('config-status-changed', { detail: { unapplied } }))
      setMessage({ ok: true, text: p('saved') })
    } catch (err: any) {
      setMessage({ ok: false, text: err?.response?.data?.detail || p('saveFailed') })
    } finally {
      setSaving(false)
    }
  }

  const selectedConditions = new Set(parseNextUpstream(state.draft[NEXT_UPSTREAM_KEY] ?? ''))

  return (
    <div className="space-y-6 max-w-3xl">
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-2">
        <h2 className="text-lg font-semibold flex items-center gap-2">
          <Gauge className="h-5 w-5 text-primary" /> {p('title')}
        </h2>
        <p className="text-sm text-muted-foreground">{p('description')}</p>
      </div>

      {TUNING_SECTIONS.map((section) => (
        <div key={section.id} className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-4">
          <h3 className="text-base font-semibold">{p(`sections.${section.title}`)}</h3>

          {section.id === 'retries' && (
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium inline-flex items-center gap-1.5">
                {p('fields.nextUpstream')}
                <InfoTooltip content={p('help.nextUpstream')} />
              </legend>
              <p className="text-xs text-muted-foreground">{p('help.nextUpstream')}</p>
              <div className="grid grid-cols-2 sm:grid-cols-3 gap-2">
                {NEXT_UPSTREAM_CONDITIONS.map((condition) => (
                  <label key={condition} className="flex items-center gap-2 text-sm">
                    <input
                      type="checkbox"
                      checked={selectedConditions.has(condition)}
                      disabled={loading}
                      onChange={(e) => toggleCondition(condition, e.target.checked)}
                    />
                    <code>{condition}</code>
                  </label>
                ))}
              </div>
              {selectedConditions.has('non_idempotent') && (
                <p className="text-xs text-yellow-400">{p('help.nonIdempotent')}</p>
              )}
            </fieldset>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            {section.fields.map((field) => {
              const fallback = state.defaults[field.key] ?? ''
              const omitted = desired(state, field.key) === '' && fallback !== ''
              return (
                <div key={field.key} className="space-y-1">
                  <div className="flex items-center gap-1.5">
                    <label htmlFor={field.key} className="text-sm font-medium">
                      {p(`fields.${field.label}`)}
                    </label>
                    <InfoTooltip content={field.help ? p(`help.${field.help}`) : p(`tooltips.${field.label}`)} />
                  </div>
                  <input
                    id={field.key}
                    className="input"
                    value={state.draft[field.key] ?? ''}
                    placeholder={fallback || p('noDefault')}
                    disabled={loading}
                    aria-invalid={errors[field.key] ? true : undefined}
                    onChange={(e) => setValue(field.key, e.target.value)}
                  />
                  {errors[field.key] ? (
                    <p className="text-xs text-red-400">{errors[field.key]}</p>
                  ) : (
                    <p className="text-xs text-muted-foreground">
                      {omitted
                        ? p('help.omitted')
                        : `${field.help ? `${p(`help.${field.help}`)} ` : ''}${
                            fallback ? p('defaultHint', { value: fallback }) : ''
                          }`}
                    </p>
                  )}
                </div>
              )
            })}
          </div>
        </div>
      ))}

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <h3 className="text-base font-semibold">{p('sections.optIn')}</h3>
        <p className="text-sm text-muted-foreground">{p('optInDescription')}</p>
        {TOGGLE_FIELDS.map((toggle) => (
          <div key={toggle.key} className="space-y-1">
            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={state.draft[toggle.key] === 'true'}
                disabled={loading}
                onChange={(e) => setValue(toggle.key, e.target.checked ? 'true' : 'false')}
              />
              <span className="text-sm font-medium">{p(`fields.${toggle.label}`)}</span>
              <InfoTooltip content={p(`help.${toggle.help}`)} />
            </label>
            <p className="text-xs text-muted-foreground ml-6">{p(`help.${toggle.help}`)}</p>
          </div>
        ))}
      </div>

      <div className="flex items-center gap-3">
        <button className="btn-primary" onClick={save} disabled={saving || loading || hasErrors || changedKeys.length === 0}>
          {saving ? t('common:actions.saving') : p('save')}
        </button>
        <button className="btn-secondary" onClick={resetToDefaults} disabled={saving || loading}>
          {p('resetToDefaults')}
        </button>
        {message && <p className={`text-sm ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>}
      </div>
    </div>
  )
}
