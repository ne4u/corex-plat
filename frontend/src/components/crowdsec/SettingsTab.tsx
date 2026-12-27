import { FormEvent, ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, XCircle } from 'lucide-react'
import type { CrowdsecSettings } from '../../lib/crowdsec'
import { crowdsec, getErrorDetail } from '../../services/api'
import { SaveBar } from '../apiArmor/shared'
import { Field } from '../businessLogic/fields'
import { Button } from '../ui'

const SCOPES = ['ip', 'range'] as const
const REASONS = ['url', 'keyMissing', 'keyAgain', 'key', 'notLapi', 'certificate', 'unreachable', 'quota']

/** A saved key is never shown. Empty means it stays as it is, null that it goes. */
type Key = string | null

interface Draft {
  enabled: boolean
  url: string
  key: Key
  tls: boolean
  scopes: string[]
  cti: boolean
  ctiKey: Key
}

const draftOf = (saved: CrowdsecSettings): Draft => ({
  enabled: saved.enabled, url: saved.lapi_url, key: '', tls: saved.tls_verify, scopes: saved.scopes, cti: saved.cti_enabled, ctiKey: '',
})

/** Without a scheme, nothing could be reached. */
const withScheme = (url: string) => {
  const own = url.trim()
  return !own || own.includes('://') ? own : `http://${own}`
}

/** The same server with and without a slash at the end. */
const plain = (url: string) => url.replace(/\/+$/, '')

function Card({ title, text, children }: { title: string; text: string; children: ReactNode }) {
  return (
    <section className="space-y-4 rounded-lg border border-border bg-card p-4 shadow-sm">
      <div className="space-y-1">
        <h3 className="text-lg font-semibold">{title}</h3>
        <p className="max-w-3xl text-sm text-muted-foreground">{text}</p>
      </div>
      {children}
    </section>
  )
}

function Check({ label, hint, checked, onChange }: { label: string; hint?: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}{hint && <span className="block text-xs text-muted-foreground">{hint}</span>}</span>
    </label>
  )
}

function KeyField({ label, saved, value, onChange, children }: { label: string; saved: boolean; value: Key; onChange: (value: Key) => void; children: ReactNode }) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  return (
    <div>
      <label className="label" htmlFor={id}>{label}</label>
      {value === null ? (
        <div className="flex flex-wrap items-center gap-3 text-sm text-amber-400">
          {t('pages:crowdsec.settings.keyGoes')}
          <Button size="sm" variant="secondary" onClick={() => onChange('')}>{t('pages:crowdsec.settings.keepKey')}</Button>
        </div>
      ) : (
        <div className="flex items-center gap-2">
          <input id={id} type="password" className="input" dir="ltr" autoComplete="new-password" placeholder={saved ? t('pages:crowdsec.settings.keySaved') : ''} value={value} onChange={(e) => onChange(e.target.value)} />
          {saved && !value && <Button size="sm" variant="ghost" aria-label={`${t('common:actions.remove')}: ${label}`} onClick={() => onChange(null)}>{t('common:actions.remove')}</Button>}
        </div>
      )}
      <p className="mt-1 text-xs text-muted-foreground">{children}</p>
    </div>
  )
}

/** Tries what is in the form, saved or not, and says how it went next to the button. */
function TestButton({ label, request, done }: { label: string; request: () => Promise<{ data: { ok: boolean; reason?: string; error?: string } }>; done: string }) {
  const { t } = useTranslation(['pages', 'common'])
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<{ ok: boolean; text: string; detail?: string } | null>(null)
  const test = async () => {
    setBusy(true)
    setResult(null)
    try {
      const { data: { ok, reason = '', error } } = await request()
      const known = REASONS.includes(reason)
      setResult(ok ? { ok, text: done } : { ok, text: known ? t(`pages:crowdsec.problems.${reason}`) : error ?? '', detail: known ? error : undefined })
    } catch (err) {
      setResult({ ok: false, text: getErrorDetail(err, t('common:errors.requestFailed')) })
    } finally {
      setBusy(false)
    }
  }
  const Icon = result?.ok ? CheckCircle2 : XCircle
  return (
    <div className="flex flex-wrap items-start gap-3">
      <Button size="sm" variant="secondary" disabled={busy} onClick={() => void test()}>{busy ? t('pages:crowdsec.settings.testing') : label}</Button>
      {result && (
        <div role={result.ok ? 'status' : 'alert'} className={`flex min-w-0 flex-1 items-start gap-1.5 py-1 text-sm ${result.ok ? 'text-green-400' : 'text-red-400'}`}>
          <Icon className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{result.text}{result.detail && <span dir="ltr" className="block font-mono text-xs opacity-80 [overflow-wrap:anywhere]">{result.detail}</span>}</span>
        </div>
      )}
    </div>
  )
}

/** Starts anew with other settings: give it a key that changes with them. */
export default function SettingsTab({ saved, onSave }: { saved: CrowdsecSettings; onSave: (change: Record<string, unknown>) => Promise<unknown> }) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [draft, setDraft] = useState(() => draftOf(saved))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const change = (part: Partial<Draft>) => { setError(''); setDraft((old) => ({ ...old, ...part })) }
  const changed = JSON.stringify(draft) !== JSON.stringify(draftOf(saved))
  const has = (key: Key, configured: boolean) => (key === '' ? configured : key !== null)
  const url = plain(withScheme(draft.url))
  // The saved key is only sent to the saved address.
  const elsewhere = saved.api_key_configured && !!url && url !== plain(saved.lapi_url)

  const problem = () => {
    if (draft.enabled && !draft.url.trim()) return 'url'
    if (elsewhere && draft.key === '') return 'keyAgain'
    if (draft.enabled && !has(draft.key, saved.api_key_configured)) return 'key'
    if (draft.scopes.length === 0) return 'scopes'
    return draft.cti && !has(draft.ctiKey, saved.cti_api_key_configured) ? 'ctiKey' : null
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const wrong = problem()
    if (wrong) return setError(t(wrong === 'keyAgain' ? 'pages:crowdsec.problems.keyAgain' : `pages:crowdsec.errors.${wrong}`))
    setSaving(true)
    setError('')
    try {
      await onSave({
        enabled: draft.enabled, lapi_url: withScheme(draft.url), tls_verify: draft.tls, scopes: draft.scopes, cti_enabled: draft.cti,
        ...(draft.key !== '' && { api_key: draft.key ?? '' }),
        ...(draft.ctiKey !== '' && { cti_api_key: draft.ctiKey ?? '' }),
      })
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.saveFailed')))
    } finally {
      setSaving(false)
    }
  }

  return (
    <form className="space-y-4" onSubmit={(e) => void submit(e)}>
      <Card title={t('pages:crowdsec.settings.server')} text={t('pages:crowdsec.settings.serverText')}>
        <Check label={t('pages:crowdsec.settings.enabled')} checked={draft.enabled} onChange={(enabled) => change({ enabled })} />
        <div className="grid gap-4 md:grid-cols-2">
          <Field label={t('pages:crowdsec.settings.url')} htmlFor={`${id}-url`} hint={t('pages:crowdsec.settings.urlHint')}>
            <input id={`${id}-url`} type="text" className="input" dir="ltr" autoComplete="off" spellCheck={false} placeholder="http://crowdsec:8080" value={draft.url} onChange={(e) => change({ url: e.target.value })} onBlur={() => draft.url !== withScheme(draft.url) && change({ url: withScheme(draft.url) })} />
          </Field>
          <KeyField label={t('pages:crowdsec.settings.key')} saved={saved.api_key_configured && !elsewhere} value={draft.key} onChange={(key) => change({ key })}>
            {t('pages:crowdsec.settings.keyHint')} <code dir="ltr" className="whitespace-nowrap rounded bg-muted px-1 py-0.5">cscli bouncers add corex</code>
          </KeyField>
        </div>
        <Check label={t('pages:crowdsec.settings.tls')} hint={t('pages:crowdsec.settings.tlsHint')} checked={draft.tls} onChange={(tls) => change({ tls })} />
        <fieldset>
          <legend className="label">{t('pages:crowdsec.settings.scopes')}</legend>
          <div className="flex flex-wrap gap-x-6 gap-y-2">
            {SCOPES.map((scope) => (
              <Check
                key={scope}
                label={t(`pages:crowdsec.settings.${scope}`)}
                checked={draft.scopes.includes(scope)}
                onChange={(on) => change({ scopes: SCOPES.filter((one) => (one === scope ? on : draft.scopes.includes(one))) })}
              />
            ))}
          </div>
        </fieldset>
        <TestButton
          label={t('pages:crowdsec.settings.test')}
          done={t('pages:crowdsec.settings.testOk')}
          request={() => crowdsec.test({ lapi_url: withScheme(draft.url), tls_verify: draft.tls, ...(draft.key && { api_key: draft.key }) })}
        />
      </Card>

      <Card title={t('pages:crowdsec.reputation.title')} text={t('pages:crowdsec.reputation.text')}>
        <Check label={t('pages:crowdsec.reputation.enabled')} hint={t('pages:crowdsec.reputation.privacy')} checked={draft.cti} onChange={(cti) => change({ cti })} />
        <div className="max-w-xl">
          <KeyField label={t('pages:crowdsec.reputation.key')} saved={saved.cti_api_key_configured} value={draft.ctiKey} onChange={(ctiKey) => change({ ctiKey })}>
            {t('pages:crowdsec.reputation.keyHint')}
          </KeyField>
        </div>
        <TestButton
          label={t('pages:crowdsec.reputation.test')}
          done={t('pages:crowdsec.reputation.testOk')}
          request={() => crowdsec.testCti(draft.ctiKey ? { cti_api_key: draft.ctiKey } : {})}
        />
      </Card>

      <SaveBar changed={changed} saving={saving} error={error} onDiscard={() => { setError(''); setDraft(draftOf(saved)) }} />
    </form>
  )
}
