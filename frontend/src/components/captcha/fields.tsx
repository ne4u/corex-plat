import { useTranslation } from 'react-i18next'
import { ExternalLink } from 'lucide-react'
import { CaptchaSettings, Draft, Provider, siteKeyOf } from '../../lib/captcha'
import { captcha } from '../../services/api'
import { Field } from '../pageProtect/formFields'
import TestButton from '../TestButton'

export type Change = (part: Partial<Draft>) => void

const KEY_PAGES = {
  recaptcha: { name: 'Google', url: 'https://www.google.com/recaptcha/admin' },
  turnstile: { name: 'Cloudflare', url: 'https://dash.cloudflare.com/?to=/:account/turnstile' },
}
const REASONS = ['siteKey', 'secret', 'wrongKey', 'wrongSecret', 'unreachable', 'unclear']

/** Asks the provider about the keys in the form. An empty secret stands for the saved one. */
export function CheckKeys({ provider, siteKey, secret }: { provider: Provider; siteKey: string; secret: string }) {
  const { t } = useTranslation('pages')
  const name = provider === 'cap' ? 'Cap' : KEY_PAGES[provider].name
  return (
    <TestButton
      // The answer is about other keys as soon as something is typed.
      key={`${siteKey} ${secret}`}
      label={t('captcha.check.button')}
      test={async () => {
        const { data: { ok, reason, error } } = await captcha.check({ provider, site_key: siteKey, secret })
        if (ok) return { ok, text: t(provider === 'cap' ? 'captcha.check.capOk' : 'captcha.check.ok', { name }) }
        return { ok, text: t(`captcha.problems.${REASONS.includes(reason) ? reason : 'unclear'}`, { name }), detail: error ?? undefined }
      }}
    />
  )
}

/** Site key and secret, as the provider shows them. */
export function KeyPair({ provider, saved, draft, onChange }: { provider: Provider; saved: CaptchaSettings; draft: Draft; onChange: Change }) {
  const { t } = useTranslation('pages')
  const siteKey = draft[`${provider}_site_key`]
  const secret = draft[`${provider}_secret`]
  const page = provider === 'cap' ? null : KEY_PAGES[provider]
  return (
    <>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('captcha.siteKey')}>
          {(id) => (
            <input id={id} type="text" className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} value={siteKey} onChange={(e) => onChange({ [`${provider}_site_key`]: e.target.value.trim() })} />
          )}
        </Field>
        <Field label={t('captcha.secret')}>
          {(id) => (
            <input
              id={id}
              type="password"
              className="input"
              dir="ltr"
              autoComplete="new-password"
              placeholder={siteKey && siteKey === siteKeyOf(saved, provider) ? t('captcha.secretSaved') : ''}
              value={secret}
              onChange={(e) => onChange({ [`${provider}_secret`]: e.target.value.trim() })}
            />
          )}
        </Field>
      </div>
      {page && (
        <a href={page.url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 text-sm text-primary hover:underline">
          {t('captcha.getKeys', { name: page.name })} <ExternalLink className="h-3 w-3" />
        </a>
      )}
    </>
  )
}
