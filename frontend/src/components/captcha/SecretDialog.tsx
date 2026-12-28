import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy } from 'lucide-react'
import Modal from '../Modal'
import { Button } from '../ui'

export interface NewSecret { name: string; siteKey: string; secret: string; used: boolean }

/** Shows a secret once. Only its button closes it, as the secret is gone after that. */
export default function SecretDialog({ value: { name, siteKey, secret, used }, onClose }: { value: NewSecret; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [copied, setCopied] = useState('')
  const copy = async (text: string) => {
    await navigator.clipboard.writeText(text)
    setCopied(text)
  }
  return (
    <Modal open showClose={false} onClose={onClose} title={t('pages:captcha.keys.secretOf', { name })}>
      <div className="space-y-5">
        <p className="text-sm text-amber-400">{t(used ? 'pages:captcha.keys.secretUsed' : 'pages:captcha.keys.secretOnce')}</p>
        <dl className="space-y-4">
          {[[t('pages:captcha.siteKey'), siteKey], [t('pages:captcha.secret'), secret]].map(([label, text]) => (
            <div key={label}>
              <dt className="label">{label}</dt>
              <dd className="flex items-center gap-2">
                <code dir="ltr" className="min-w-0 flex-1 select-all rounded-lg border border-border bg-background px-3 py-2 text-sm [overflow-wrap:anywhere]">{text}</code>
                {/* Browsers have no clipboard on plain HTTP. A click selects the text there. */}
                {navigator.clipboard && (
                  <Button size="sm" variant="secondary" icon={copied === text ? Check : Copy} aria-label={`${t('pages:captcha.keys.copy')}: ${label}`} onClick={() => void copy(text)}>
                    {t(copied === text ? 'pages:captcha.keys.copied' : 'pages:captcha.keys.copy')}
                  </Button>
                )}
              </dd>
            </div>
          ))}
        </dl>
        <div className="flex justify-end border-t border-border pt-4"><Button onClick={onClose}>{t('common:actions.done')}</Button></div>
      </div>
    </Modal>
  )
}
