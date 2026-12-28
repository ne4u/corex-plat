import { FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CapAssets, CapKey, CaptchaSettings, changesOf, Draft, draftOf, isReady, problemOf, PROVIDERS } from '../../lib/captcha'
import { cn } from '../../lib/utils'
import { getErrorDetail } from '../../services/api'
import { SaveBar } from '../apiArmor/shared'
import { DurationInput } from '../businessLogic/fields'
import { Field, Section } from '../pageProtect/formFields'
import { Badge } from '../ui'
import { CheckKeys, KeyPair } from './fields'
import NativeSection from './NativeSection'
import WidgetFields from './WidgetFields'

interface Props {
  saved: CaptchaSettings
  keys: { data: CapKey[] | null; error: string }
  assets: CapAssets | null
  /** Some rules ask for an invisible challenge, which is always a native one. */
  invisible: boolean
  busy: boolean
  /** The key is one that Cap knows, so nobody has to type its secret. */
  onSave: (change: Partial<Draft>, key?: string) => Promise<unknown>
  /** Creates a key and uses it. Switching means that the native provider is chosen, but not saved. */
  onSetUp: (switching: boolean) => void
  onRetry: () => void
}

export default function SettingsTab({ saved, keys, assets, invisible, busy, onSave, onSetUp, onRetry }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const group = useId()
  // Only what was edited, so that the rest follows when the settings change meanwhile, as with a new key.
  const [edits, setEdits] = useState<Partial<Draft>>({})
  const [byHand, setByHand] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const base = draftOf(saved)
  const draft = { ...base, ...edits }
  const provider = draft.captcha_provider
  const native = provider === 'cap' || invisible
  const changes = changesOf(draft, base, native)
  const typed = byHand || !keys.data

  const change = (part: Partial<Draft>) => { setError(''); setEdits((old) => ({ ...old, ...part })) }
  const discard = () => { setError(''); setEdits({}); setByHand(false) }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const problem = problemOf(draft, saved, native, typed)
    if (problem) return setError(t(`pages:captcha.problems.${problem}`))
    setSaving(true)
    setError('')
    try {
      const { cap_site_key: key, ...rest } = changes
      if (key && !typed) await onSave(rest, key)
      else await onSave(changes)
      discard()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="space-y-4" onSubmit={(e) => void submit(e)}>
      <Section title={t('pages:captcha.provider.title')} help={t('pages:captcha.provider.help')}>
        <div role="radiogroup" aria-label={t('pages:captcha.provider.title')} className="space-y-2">
          {PROVIDERS.map((one) => (
            <label key={one} className={cn('flex cursor-pointer items-start gap-3 rounded-lg border p-3 transition-colors', one === provider ? 'border-primary bg-primary/5' : 'border-border hover:bg-muted/40')}>
              <input type="radio" name={group} className="mt-1 shrink-0" checked={one === provider} aria-describedby={`${group}-${one}`} onChange={() => change({ captcha_provider: one })} />
              <span className="min-w-0 flex-1">
                <span className="flex flex-wrap items-center gap-2 text-sm font-medium">
                  {t(`pages:captcha.provider.${one}.name`)}
                  {one === saved.captcha_provider && <Badge size="sm" variant="info">{t('pages:captcha.provider.inUse')}</Badge>}
                  {isReady(saved, one, keys.data)
                    ? <Badge size="sm" variant="success">{t('pages:captcha.provider.ready')}</Badge>
                    : one === saved.captcha_provider && <Badge size="sm" variant="warning">{t('pages:captcha.provider.notReady')}</Badge>}
                </span>
                <span id={`${group}-${one}`} className="mt-0.5 block text-xs text-muted-foreground">{t(`pages:captcha.provider.${one}.text`)}</span>
              </span>
            </label>
          ))}
        </div>
      </Section>

      {provider !== 'cap' && (
        <Section title={t(`pages:captcha.provider.${provider}.name`)} help={t(`pages:captcha.provider.${provider}.help`)}>
          <KeyPair provider={provider} saved={saved} draft={draft} onChange={change} />
          {provider === 'recaptcha' && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t('pages:captcha.version')}>
                {(id) => (
                  <select id={id} className="input" value={draft.recaptcha_version} onChange={(e) => change({ recaptcha_version: e.target.value })}>
                    <option value="v2">{t('pages:captcha.v2')}</option>
                    <option value="v3">{t('pages:captcha.v3')}</option>
                  </select>
                )}
              </Field>
              {draft.recaptcha_version === 'v3' && (
                <Field label={t('pages:captcha.minScore')} help={t('pages:captcha.minScoreHelp')}>
                  {(id) => (
                    <input
                      id={id}
                      type="number"
                      className="input"
                      min={0}
                      max={1}
                      step={0.1}
                      required
                      value={Number.isNaN(draft.recaptcha_min_score) ? '' : draft.recaptcha_min_score}
                      onChange={(e) => change({ recaptcha_min_score: e.target.valueAsNumber })}
                    />
                  )}
                </Field>
              )}
            </div>
          )}
          <CheckKeys provider={provider} siteKey={draft[`${provider}_site_key`]} secret={draft[`${provider}_secret`]} />
        </Section>
      )}

      {native && (
        <>
          <NativeSection
            saved={saved}
            draft={draft}
            keys={keys.data}
            error={keys.error}
            byHand={byHand}
            busy={busy}
            onChange={change}
            onByHand={setByHand}
            onSetUp={() => onSetUp(provider !== saved.captcha_provider)}
            onRetry={onRetry}
          />
          <WidgetFields saved={saved} draft={draft} served={!!assets?.enabled} onChange={change} />
        </>
      )}

      <Section title={t('pages:captcha.validity.title')} help={t('pages:captcha.validity.help')}>
        <div className="max-w-sm">
          <Field label={t('pages:captcha.validity.label')}>
            {/* With less than a minute, visitors would be asked again and again. */}
            {(id) => <DurationInput id={id} min={60} value={draft.captcha_valid_seconds} onChange={(captcha_valid_seconds) => change({ captcha_valid_seconds })} />}
          </Field>
        </div>
      </Section>

      <SaveBar changed={Object.keys(changes).length > 0} saving={saving} error={error} onDiscard={discard} />
    </form>
  )
}
