import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Gauge } from 'lucide-react'
import { getConfigStatus, settings } from '../services/api'
import {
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

const TEXT_FIELDS = TUNING_SECTIONS.flatMap((s) => s.fields)

function defaults(): Values {
  const out: Values = { [NEXT_UPSTREAM_KEY]: NEXT_UPSTREAM_DEFAULT }
  for (const f of TEXT_FIELDS) out[f.key] = f.defaultValue
  for (const t of TOGGLE_FIELDS) out[t.key] = 'false'
  return out
}

/** Effective values: a stored row wins, otherwise the backend default. */
function fromRows(rows: { key: string; value: string | null }[]): Values {
  const out = defaults()
  for (const row of rows) {
    if (row.key in out && row.value !== null && row.value !== undefined) out[row.key] = row.value
  }
  for (const t of TOGGLE_FIELDS) out[t.key] = isTrue(out[t.key]) ? 'true' : 'false'
  return out
}

/** What gets persisted for a field: empty text falls back to its default. */
function persisted(key: string, value: string): string {
  if (key === NEXT_UPSTREAM_KEY) return serializeNextUpstream(parseNextUpstream(value))
  const field = TEXT_FIELDS.find((f) => f.key === key)
  if (!field) return value
  const normalized = normalizeWhitespace(value)
  return normalized === '' ? field.defaultValue : normalized
}

export default function GlobalPerformance() {
  const { t } = useTranslation(['pages', 'common'])
  const p = (key: string, opts?: Record<string, unknown>) => t(`pages:globalOptions.performance.${key}`, opts)

  const [initial, setInitial] = useState<Values>(defaults)
  const [values, setValues] = useState<Values>(defaults)
  const [loading, setLoading] = useState(true)
  const [saving, setSaving] = useState(false)
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null)

  useEffect(() => {
    settings
      .list()
      .then((r) => {
        const loaded = fromRows(Array.isArray(r.data) ? r.data : [])
        setInitial(loaded)
        setValues(loaded)
      })
      .catch(() => setMessage({ ok: false, text: p('loadFailed') }))
      .finally(() => setLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const errors = useMemo(() => {
    const out: Record<string, string> = {}
    for (const f of TEXT_FIELDS) {
      const err = validateTuningValue(f.kind, values[f.key] ?? '')
      if (err) out[f.key] = err
    }
    return out
  }, [values])

  const changedKeys = Object.keys(values).filter((k) => persisted(k, values[k]) !== persisted(k, initial[k]))
  const hasErrors = Object.keys(errors).length > 0

  const setValue = (key: string, value: string) => {
    setMessage(null)
    setValues((v) => ({ ...v, [key]: value }))
  }

  const toggleCondition = (condition: string, on: boolean) => {
    const selected = new Set(parseNextUpstream(values[NEXT_UPSTREAM_KEY]))
    if (on) selected.add(condition)
    else selected.delete(condition)
    setValue(NEXT_UPSTREAM_KEY, serializeNextUpstream(selected))
  }

  const save = async () => {
    setSaving(true)
    setMessage(null)
    try {
      for (const key of changedKeys) {
        await settings.update(key, { value: persisted(key, values[key]) })
      }
      const next: Values = { ...values }
      for (const key of changedKeys) next[key] = persisted(key, values[key])
      setValues(next)
      setInitial(next)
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

  const selectedConditions = new Set(parseNextUpstream(values[NEXT_UPSTREAM_KEY]))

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
              <legend className="text-sm font-medium">{p('fields.nextUpstream')}</legend>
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
            {section.fields.map((field) => (
              <div key={field.key} className="space-y-1">
                <label htmlFor={field.key} className="text-sm font-medium">
                  {p(`fields.${field.label}`)}
                </label>
                <input
                  id={field.key}
                  className="input"
                  value={values[field.key] ?? ''}
                  placeholder={field.defaultValue || p('noDefault')}
                  disabled={loading}
                  aria-invalid={errors[field.key] ? true : undefined}
                  onChange={(e) => setValue(field.key, e.target.value)}
                />
                {errors[field.key] ? (
                  <p className="text-xs text-red-400">{p(`errors.${errors[field.key]}`)}</p>
                ) : (
                  <p className="text-xs text-muted-foreground">
                    {field.help ? `${p(`help.${field.help}`)} ` : ''}
                    {field.defaultValue ? p('defaultHint', { value: field.defaultValue }) : ''}
                  </p>
                )}
              </div>
            ))}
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
                checked={values[toggle.key] === 'true'}
                disabled={loading}
                onChange={(e) => setValue(toggle.key, e.target.checked ? 'true' : 'false')}
              />
              <span className="text-sm font-medium">{p(`fields.${toggle.label}`)}</span>
            </label>
            <p className="text-xs text-muted-foreground ml-6">{p(`help.${toggle.help}`)}</p>
          </div>
        ))}
      </div>

      <div className="flex items-center gap-3">
        <button className="btn-primary" onClick={save} disabled={saving || loading || hasErrors || changedKeys.length === 0}>
          {saving ? t('common:actions.saving') : p('save')}
        </button>
        <button className="btn-secondary" onClick={() => setValues(defaults())} disabled={saving || loading}>
          {p('resetToDefaults')}
        </button>
        {message && <p className={`text-sm ${message.ok ? 'text-green-400' : 'text-red-400'}`}>{message.text}</p>}
      </div>
    </div>
  )
}
