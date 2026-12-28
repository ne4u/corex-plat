import { useTranslation } from 'react-i18next'
import { capName, CapKey, CaptchaSettings, Draft, siteKeyOf } from '../../lib/captcha'
import { Field, Section } from '../pageProtect/formFields'
import { Problem, Warning } from '../pageProtect/layout'
import { Button } from '../ui'
import { Change, CheckKeys, KeyPair } from './fields'

const BY_HAND = 'by hand'

interface Props {
  saved: CaptchaSettings
  draft: Draft
  /** Null as long as Cap does not tell. */
  keys: CapKey[] | null
  /** Why it does not. */
  error: string
  /** The key is typed in instead of chosen. */
  byHand: boolean
  busy: boolean
  onChange: Change
  onByHand: (byHand: boolean) => void
  onSetUp: () => void
  onRetry: () => void
}

/** The site key of Cap that challenges are made with. coreX creates it, and gets the secret by itself. */
export default function NativeSection({ saved, draft, keys, error, byHand, busy, onChange, onByHand, onSetUp, onRetry }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const siteKey = draft.cap_site_key
  const isSaved = !!siteKey && siteKey === siteKeyOf(saved, 'cap')
  const known = keys?.some((key) => key.siteKey === siteKey)
  return (
    <Section title={t('pages:captcha.native.title')} help={t('pages:captcha.native.help')}>
      {error && (
        <Warning action={<Button size="sm" variant="secondary" onClick={onRetry}>{t('common:actions.retry')}</Button>}>
          <p>{t('pages:captcha.native.offline')}</p>
          <p dir="ltr" className="mt-1 font-mono text-xs text-muted-foreground [overflow-wrap:anywhere]">{error}</p>
        </Warning>
      )}
      {!keys && !error && <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>}

      {keys && !siteKey && !byHand && (
        <div className="space-y-3 rounded-lg border border-primary/40 bg-primary/5 p-4">
          <p className="text-sm">{t('pages:captcha.native.setupText')}</p>
          <div className="flex flex-wrap gap-2">
            <Button disabled={busy} onClick={onSetUp}>{t(busy ? 'pages:captcha.native.settingUp' : 'pages:captcha.native.setup')}</Button>
            {keys.length === 0 && <Button variant="ghost" disabled={busy} onClick={() => onByHand(true)}>{t('pages:captcha.native.byHand')}</Button>}
          </div>
        </div>
      )}

      {keys && (keys.length > 0 || !!siteKey || byHand) && (
        <Field label={t(siteKey || byHand ? 'pages:captcha.native.key' : 'pages:captcha.native.existing')}>
          {(id) => (
            <>
              <select
                id={id}
                className="input"
                value={byHand ? BY_HAND : siteKey}
                onChange={(e) => {
                  onByHand(e.target.value === BY_HAND)
                  onChange({ cap_site_key: e.target.value === BY_HAND ? '' : e.target.value, cap_secret: '' })
                }}
              >
                {(!siteKey || byHand) && <option value="">{t('pages:captcha.native.choose')}</option>}
                {siteKey && !known && !byHand && <option value={siteKey}>{siteKey}</option>}
                {keys.map((key) => <option key={key.siteKey} value={key.siteKey}>{capName(key)}{key.name && key.name !== key.siteKey ? ` (${key.siteKey})` : ''}</option>)}
                <option value={BY_HAND}>{t('pages:captcha.native.byHand')}</option>
              </select>
              {siteKey && !known && !byHand && <Problem>{t('pages:captcha.native.gone')}</Problem>}
            </>
          )}
        </Field>
      )}
      {(byHand || (!keys && !!error)) && <KeyPair provider="cap" saved={saved} draft={draft} onChange={onChange} />}
      {/* The secret of a key that was only just chosen is not here yet. */}
      {siteKey && (isSaved || draft.cap_secret) && <CheckKeys provider="cap" siteKey={siteKey} secret={draft.cap_secret} />}
    </Section>
  )
}
