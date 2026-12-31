import { useTranslation } from 'react-i18next'
import { useProxyEngine } from '../../hooks/useProxyEngine'
import { Field, Toggle } from '../pageProtect/formFields'

type Options = Record<string, unknown>

const EFFORTS = ['fast', 'balanced', 'smallest'] as const
/** What decides on the algorithms and their levels. */
const KEYS = ['compression_algorithm', 'compression_effort', 'compression_level', 'compression_quality', 'compression_window']
const BEFORE = 'before'

const known = (effort: unknown) => EFFORTS.find((e) => e === effort)
/** As in the backend: an effort is enough, and only "none" counts more. */
const algorithmOf = (options: Options) => String(options.compression_algorithm || (known(options.compression_effort) ? 'zstd' : 'none')).toLowerCase()
const isOn = (options: Options) => algorithmOf(options) !== 'none'

/** Nothing for a backend that was set up when each algorithm had levels of its own. */
const effortOf = (options: Options) => {
  if (!isOn(options)) return undefined
  return known(options.compression_effort) ?? (algorithmOf(options) === 'zstd' && Number(options.compression_level || 3) === 3 ? 'balanced' : undefined)
}

/** The algorithm and level of such a backend, as Angie gets them. */
const setBefore = (options: Options) => {
  const algorithm = algorithmOf(options)
  if (algorithm === 'brotli') return { algorithm: 'Brotli', level: Math.min(11, Number(options.compression_quality) || 5) }
  const zstd = algorithm === 'zstd'
  return { algorithm: zstd ? 'Zstd' : 'Gzip', level: Math.min(zstd ? 19 : 9, Number(options.compression_level) || 3) }
}

export default function CompressionFields({ options, before, onChange }: {
  options: Options
  /** What is stored for the backend. */
  before: Options
  onChange: (options: Options) => void
}) {
  const { t } = useTranslation('pages')
  const c = (key: string, values: Record<string, unknown> = {}) => t(`backends.compression.${key}`, values)
  const wasSet = isOn(before) && !effortOf(before)
  const effort = effortOf(options) ?? BEFORE
  const haproxy = useProxyEngine() === 'haproxy'

  const choose = (value: string) => {
    const picked = value === BEFORE
      ? Object.fromEntries(Object.entries(before).filter(([key]) => KEYS.includes(key)))
      : { compression_algorithm: 'zstd', compression_effort: value }
    onChange({ ...Object.fromEntries(Object.entries(options).filter(([key]) => !KEYS.includes(key))), ...picked })
  }
  const toggle = (on: boolean) => {
    if (on) choose(known(options.compression_effort) ?? (wasSet ? BEFORE : 'balanced'))
    else onChange({ ...options, compression_algorithm: 'none' })
  }

  return (
    <div className="space-y-3 border-t border-border pt-3">
      <h3 className="text-sm font-semibold text-secondary-foreground">{c('title')}</h3>
      <Toggle label={c('enable')} help={c('enableHelp')} checked={isOn(options)} onChange={toggle} />
      {isOn(options) && (
        <>
          <Field label={c('effort')} help={c(`effortHelp.${effort}`)}>
            {(id) => (
              <select id={id} className="input" value={effort} onChange={(e) => choose(e.target.value)}>
                {wasSet && <option value={BEFORE}>{c('before', setBefore(before))}</option>}
                {EFFORTS.map((e) => <option key={e} value={e}>{c(`efforts.${e}`)}</option>)}
              </select>
            )}
          </Field>
          {haproxy && <p className="text-xs text-muted-foreground">{c('oneGzipLevel')}</p>}
          <Field label={c('contentTypes')} help={c('contentTypesHelp')}>
            {(id) => (
              <input
                id={id}
                className="input"
                placeholder="text/,application/json"
                value={String(options.compression_content_types ?? '')}
                onChange={(e) => onChange({ ...options, compression_content_types: e.target.value })}
              />
            )}
          </Field>
          <Toggle
            label={c('offload')}
            help={c('offloadHelp')}
            checked={!!options.compression_offload}
            onChange={(on) => onChange({ ...options, compression_offload: on })}
          />
        </>
      )}
    </div>
  )
}
