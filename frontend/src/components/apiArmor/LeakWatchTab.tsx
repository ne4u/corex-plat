import { FormEvent, useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail, leakWatch } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import useLoad from '../../hooks/useLoad'
import { ArmorBase, byteSize, isHttp, LeakWatch, linesOf } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { Field, Fields, NumberField, Section, Toggle } from '../pageProtect/formFields'
import { TabHeader, Warning } from '../pageProtect/layout'
import ScopeField from '../ScopeField'
import { SegmentedControl } from '../ui'
import { LoadState, SaveBar } from './shared'

type Edits = Partial<Omit<LeakWatch, 'available_detectors'>>

export default function LeakWatchTab({ base }: { base: ArmorBase }) {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const { data: stored, error: loadError, reload } = useLoad(useCallback(async () => (await leakWatch.settings()).data as LeakWatch, []))
  const [edits, setEdits] = useState<Edits>({})
  const [phraseText, setPhraseText] = useState<string | null>(null)
  /** "Only some" was chosen; without any, the API would take it for all. */
  const [some, setSome] = useState<boolean | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:apiArmor.leakWatch.${key}`, values)
  const title = <TabHeader title={text('title')} description={text('about')} />
  if (!stored) return <div className="space-y-4">{title}<LoadState loaded={false} error={loadError} onRetry={() => void reload()} /></div>

  const s = { ...stored, ...edits }
  const set = (patch: Edits) => setEdits((prev) => ({ ...prev, ...patch }))
  const changes = Object.fromEntries(Object.entries(edits).filter(([key, value]) => JSON.stringify(value) !== JSON.stringify(stored[key as keyof LeakWatch]))) as Edits
  const limited = some ?? s.listener_ids.length > 0
  const changed = Object.keys(changes).length > 0 || (limited && s.listener_ids.length === 0)

  // One that is no longer an HTTP listener stays in the list, so that it can be removed. Without it, the others could become all.
  const choices = [
    ...base.listeners.filter(isHttp),
    ...stored.listener_ids.filter((id) => !base.listeners.some((l) => l.id === id && isHttp(l))).map((id) => ({ id, name: text('goneListener', { id }) })),
  ]

  const discard = () => {
    setEdits({})
    setPhraseText(null)
    setSome(null)
    setError('')
  }

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (s.enabled && s.phrases.length === 0 && s.detectors.length === 0) return setError(text('errors.nothing'))
    if (limited && s.listener_ids.length === 0) return setError(t('pages:apiArmor.errors.listener'))
    setSaving(true)
    setError('')
    try {
      await leakWatch.updateSettings(changes)
      await reload()
      discard()
      addNotification({ type: 'success', title: text('title'), message: t('pages:apiArmor.settings.saved') })
      void notifyConfigChanged()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <div className="space-y-4">
      {title}
      <LoadState loaded error={loadError} onRetry={() => void reload()} />
      <form onSubmit={(e) => void save(e)} className="space-y-4">
        <Section title={text('what')} help={text('whatHelp')}>
          <Toggle label={text('enabled')} help={text('enabledHelp')} checked={s.enabled} onChange={(enabled) => set({ enabled })} />
          <fieldset>
            <legend className="label">{text('detectors')}</legend>
            <div className="grid gap-2 text-sm sm:grid-cols-2">
              {s.available_detectors.map((name) => (
                <label key={name} className="flex items-center gap-2">
                  <input type="checkbox" checked={s.detectors.includes(name)} onChange={(e) => set({ detectors: s.available_detectors.filter((one) => (one === name ? e.target.checked : s.detectors.includes(one))) })} />
                  {t(`pages:apiArmor.data.${name}`, name)}
                </label>
              ))}
            </div>
          </fieldset>
          <Field label={text('phrases')} help={text('phrasesHelp')}>
            {(id) => (
              <textarea
                id={id}
                className="input font-mono !text-xs"
                rows={5}
                spellCheck={false}
                placeholder={'Traceback (most recent call last)\nYou have an error in your SQL syntax\nORA-00933'}
                value={phraseText ?? stored.phrases.join('\n')}
                onChange={(e) => { setPhraseText(e.target.value); set({ phrases: linesOf(e.target.value) }) }}
              />
            )}
          </Field>
          <Toggle label={text('anyCase')} help={text('anyCaseHelp')} checked={s.phrases_icase} onChange={(phrases_icase) => set({ phrases_icase })} />
        </Section>

        <Section title={text('where')} help={text('whereHelp')}>
          <ScopeField
            label={t('pages:apiArmor.scope.listenersField')}
            options={choices}
            value={limited ? s.listener_ids : null}
            onChange={(ids) => { setSome(ids !== null); set({ listener_ids: ids ?? [] }) }}
            none={t('pages:apiArmor.scope.noListeners')}
          />
          <Fields>
            <NumberField label={text('maxDecoded')} help={text('maxDecodedHelp', { size: byteSize(s.max_decoded) })} min={1024} max={262144} value={s.max_decoded} onChange={(max_decoded) => set({ max_decoded })} />
          </Fields>
        </Section>

        <Section title={text('hit')} help={text('hitHelp')}>
          <div>
            <span className="label" id="leak-action">{text('action')}</span>
            <SegmentedControl aria-labelledby="leak-action" options={(['log', 'deny'] as const).map((value) => ({ value, label: text(`actions.${value}`) }))} value={s.action} onChange={(action) => set({ action })} />
            <p className="mt-1 text-xs text-muted-foreground">{text(`actionHelp.${s.action}`)}</p>
          </div>
          <Fields>
            {s.action === 'deny' && <NumberField label={text('denyStatus')} min={400} max={599} value={s.deny_status} onChange={(deny_status) => set({ deny_status })} />}
            <NumberField label={text('contextBytes')} help={text('contextBytesHelp')} min={0} max={4096} value={s.context_bytes} onChange={(context_bytes) => set({ context_bytes })} />
          </Fields>
          {s.context_bytes > 0 && <Warning>{text('contextWarning')}</Warning>}
        </Section>

        <SaveBar changed={changed} saving={saving} error={error} onDiscard={discard} />
      </form>
    </div>
  )
}
