import { FormEvent, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, CircleHelp, CircleMinus, LucideIcon, XCircle } from 'lucide-react'
import { getErrorDetail, verifiedBots } from '../../services/api'
import { cn } from '../../lib/utils'
import { CheckResult, headersOf, sampleVisit, VerifiedBot } from '../../lib/verifiedBots'
import Modal from '../Modal'
import { Field } from '../pageProtect/formFields'
import { Button } from '../ui'

type Finding = 'yes' | 'no' | 'unclear' | 'unneeded'

const LOOKS: Record<Finding, { icon: LucideIcon; color: string }> = {
  yes: { icon: CheckCircle2, color: 'text-green-400' },
  no: { icon: XCircle, color: 'text-red-400' },
  unclear: { icon: CircleHelp, color: 'text-amber-400' },
  unneeded: { icon: CircleMinus, color: 'text-muted-foreground' },
}

/** Answers whether a visit from the log is really from the bot that it claims to be. */
export default function CheckDialog({ bot, onClose }: { bot?: VerifiedBot; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [sample] = useState(() => sampleVisit(bot))
  const [userAgent, setUserAgent] = useState(sample.userAgent)
  const [ip, setIp] = useState('')
  const [headers, setHeaders] = useState(sample.headers)
  const [checking, setChecking] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<CheckResult | null>(null)

  // The answer is about another visit as soon as something is typed.
  const typed = (set: (value: string) => void) => (value: string) => {
    set(value)
    setResult(null)
    setError('')
  }

  const check = async (e: FormEvent) => {
    e.preventDefault()
    if (checking) return
    setResult(null)
    if (!ip.trim()) return setError(t('pages:verifiedBots.check.needsIp'))
    setError('')
    setChecking(true)
    try {
      const { data } = await verifiedBots.test({ user_agent: userAgent.trim(), ip: ip.trim(), headers: headersOf(headers), include_disabled: true })
      setResult(data)
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    } finally {
      setChecking(false)
    }
  }

  return (
    <Modal open onClose={onClose} title={t('pages:verifiedBots.check.title')}>
      <form onSubmit={(e) => void check(e)} className="space-y-4">
        <p className="text-sm text-muted-foreground">{t('pages:verifiedBots.check.description')}</p>
        <Field label={t('pages:verifiedBots.check.ip')}>
          {(id) => <input id={id} autoFocus type="text" className="input font-mono sm:!w-80" dir="ltr" autoComplete="off" spellCheck={false} maxLength={64} placeholder="66.249.66.1" value={ip} onChange={(e) => typed(setIp)(e.target.value)} />}
        </Field>
        <Field label={t('pages:verifiedBots.check.userAgent')}>
          {(id) => <input id={id} type="text" className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} maxLength={2048} placeholder="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" value={userAgent} onChange={(e) => typed(setUserAgent)(e.target.value)} />}
        </Field>
        <details open={!!sample.headers}>
          <summary className="cursor-pointer text-sm text-muted-foreground hover:text-foreground">{t('pages:verifiedBots.check.moreHeaders')}</summary>
          <div className="mt-3">
            <Field label={t('pages:verifiedBots.check.headers')} help={t('pages:verifiedBots.check.headersHelp')}>
              {(id) => <textarea id={id} className="input font-mono" dir="ltr" rows={2} spellCheck={false} placeholder={'Signature-Agent: "https://chatgpt.com"'} value={headers} onChange={(e) => typed(setHeaders)(e.target.value)} />}
            </Field>
          </div>
        </details>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {result && <Answer result={result} />}
        <div className="flex justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('common:actions.close')}</Button>
          <Button type="submit" disabled={checking}>{t(checking ? 'pages:verifiedBots.check.running' : 'pages:verifiedBots.check.run')}</Button>
        </div>
      </form>
    </Modal>
  )
}

function Answer({ result }: { result: CheckResult }) {
  const { t } = useTranslation('pages')
  const { verdict, name, enabled, checks: { ip_feed: list, rdns, web_bot_auth: signature } } = result
  if (!verdict) {
    return (
      <div role="status" className="flex items-start gap-2 rounded-lg border border-border bg-muted/30 p-4 text-sm">
        <CircleMinus className="mt-0.5 h-4 w-4 shrink-0 text-muted-foreground" /> {t('verifiedBots.check.none')}
      </div>
    )
  }

  const lines: [Finding, string][] = []
  if (list?.matched_list) lines.push(['yes', t('verifiedBots.check.list.found', { list: list.matched_list })])
  else if (list && !list.loaded) lines.push(['unclear', t(enabled ? 'verifiedBots.check.list.notLoaded' : 'verifiedBots.check.list.notLoadedOff')])
  else if (list?.lists.length) lines.push(['no', t('verifiedBots.check.list.notFound')])
  if (rdns?.suffixes.length) {
    const { host, suffixes, confirmed, answered } = rdns
    const names = suffixes.join(', ')
    if (confirmed) lines.push(['yes', t('verifiedBots.check.dns.confirmed', { host })])
    else if (!answered) lines.push(['unclear', t('verifiedBots.check.dns.noAnswer')])
    else if (!host) lines.push(['no', t('verifiedBots.check.dns.noName', { names })])
    else if (suffixes.some((suffix) => host.endsWith(suffix))) lines.push(['no', t('verifiedBots.check.dns.notConfirmed', { host })])
    else lines.push(['no', t('verifiedBots.check.dns.other', { host, names })])
  }
  if (signature) lines.push(signature.signature_present ? ['unclear', t('verifiedBots.check.signature.present')] : ['no', t('verifiedBots.check.signature.missing')])

  const main = LOOKS[verdict === 'verified' ? 'yes' : verdict === 'failed' ? 'no' : 'unclear']
  return (
    <div role="status" className="space-y-3 rounded-lg border border-border bg-muted/30 p-4 text-sm">
      <p className="flex items-start gap-2 text-base font-semibold">
        <main.icon className={cn('mt-0.5 h-5 w-5 shrink-0', main.color)} /> {t(`verifiedBots.check.verdict.${verdict}`, { name })}
      </p>
      <ul className="space-y-1.5">
        {lines.map(([finding, text]) => {
          // One proof is enough. What did not prove it as well is nothing to worry about.
          const { icon: Icon, color } = LOOKS[verdict === 'verified' && finding !== 'yes' ? 'unneeded' : finding]
          return <li key={text} className="flex items-start gap-2 [overflow-wrap:anywhere]"><Icon className={cn('mt-0.5 h-4 w-4 shrink-0', color)} /> {text}</li>
        })}
      </ul>
      {!enabled && <p className="text-amber-400">{t('verifiedBots.check.isOff', { name })}</p>}
    </div>
  )
}
