import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, CheckCircle, Clock, Copy, RefreshCw } from 'lucide-react'
import { dns, getErrorDetail } from '../services/api'
import { IconButton } from './ui'

interface NameserverStatus {
  domain: string
  applicable: boolean
  expected: string[]
  live: string[] | null
  registrar: { account_id: number; account_name: string; provider: string; nameservers: string[] } | null
  previous: string[] | null
  /** null: the lookup failed, so the domain may be signed. */
  dnssec: boolean | null
  errors: { account: string; detail: string }[]
  supported_registrars: string[]
}

interface Props {
  accountId: number
  zone: string
  /** The zone holds nothing but its own NS and SOA records. */
  empty: boolean
}

const sameServers = (a: string[], b: string[]) => a.length === b.length && a.every((name) => b.includes(name))

function ServerList({ title, servers, unknown }: { title: string; servers: string[]; unknown: string }) {
  return (
    <div className="min-w-0">
      <p className="text-xs font-semibold text-muted-foreground">{title}</p>
      <ul className="mt-1 space-y-0.5 font-mono text-xs">
        {servers.map((name) => <li key={name} className="break-all">{name}</li>)}
        {servers.length === 0 && <li className="font-sans text-muted-foreground">{unknown}</li>}
      </ul>
    </div>
  )
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <p className="flex items-start gap-2 text-sm text-amber-400">
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> <span>{children}</span>
    </p>
  )
}

/** Whether the domain points at this zone, and switching it at the registrar. Needs a `key` per account and zone. */
export default function DnsNameservers({ accountId, zone, empty }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [status, setStatus] = useState<NameserverStatus | null>(null)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [changing, setChanging] = useState(false)
  // What the registrar accepted last. Some of them still report the old servers for a while.
  const [accepted, setAccepted] = useState<string[] | null>(null)
  const [copied, setCopied] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const res = await dns.getNameservers(accountId, zone)
      setStatus(res.data)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.nameservers.failedToLoad')))
    } finally {
      setLoading(false)
    }
  }, [accountId, zone, t])

  useEffect(() => {
    void load()
  }, [load])

  if (!status) {
    return (
      <p className="text-sm text-muted-foreground">
        {error ? t('pages:dns.nameservers.notChecked', { detail: error }) : t('pages:dns.nameservers.checking')}
      </p>
    )
  }

  const { domain, expected, live, registrar, previous, supported_registrars: supported } = status
  const inUse = registrar?.nameservers ?? live ?? []
  if (!status.applicable || (expected.length === 0 && inUse.length === 0)) return null
  const inPlace = expected.length > 0 && sameServers(inUse, expected)
  const isLive = inPlace && !!live && sameServers(live, expected)
  const waiting = !!accepted && !sameServers(inUse, accepted)

  const change = async (nameservers: string[]) => {
    if (!registrar) return
    const question = t('pages:dns.nameservers.confirm', {
      domain, registrar: registrar.provider, servers: nameservers.join('\n'),
    })
    if (!window.confirm(question)) return
    setChanging(true)
    setError('')
    try {
      await dns.updateNameservers(registrar.account_id, domain, nameservers)
      setAccepted(nameservers)
      await load()
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.nameservers.failedToChange')))
    } finally {
      setChanging(false)
    }
  }

  const copy = async () => {
    await navigator.clipboard.writeText(expected.join('\n'))
    setCopied(true)
  }

  const Icon = isLive && !waiting ? CheckCircle : inPlace || waiting ? Clock : AlertTriangle
  const tone = isLive && !waiting ? 'text-green-400' : inPlace || waiting ? 'text-primary' : 'text-amber-400'
  const title = waiting
    ? t('pages:dns.nameservers.accepted', { registrar: registrar?.provider })
    : isLive
      ? t('pages:dns.nameservers.live', { domain })
      : inPlace
        ? t('pages:dns.nameservers.spreading', { registrar: registrar?.provider })
        : expected.length === 0
          ? t('pages:dns.nameservers.unknownZone', { domain })
          : t('pages:dns.nameservers.notLive', { domain })
  const offerSwitch = expected.length > 0 && !inPlace && !waiting

  return (
    <section aria-label={t('pages:dns.nameservers.title')} className="space-y-3 rounded-lg border border-border bg-background/40 p-4">
      <div className="flex items-start justify-between gap-3">
        <p className="flex items-start gap-2 text-sm">
          <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${tone}`} /> <span>{title}</span>
        </p>
        <IconButton size="md" icon={RefreshCw} disabled={loading || changing} aria-label={t('pages:dns.nameservers.checkAgain')} onClick={() => void load()} />
      </div>

      {(offerSwitch || expected.length === 0) && (
        <div className="grid gap-4 sm:grid-cols-2">
          <ServerList
            title={registrar ? t('pages:dns.nameservers.setAt', { registrar: registrar.provider }) : t('pages:dns.nameservers.inUse')}
            servers={inUse}
            unknown={t('pages:dns.nameservers.unknown')}
          />
          {expected.length > 0 && <ServerList title={t('pages:dns.nameservers.ofZone')} servers={expected} unknown="" />}
        </div>
      )}

      {offerSwitch && empty && <Warning>{t('pages:dns.nameservers.emptyZone')}</Warning>}
      {offerSwitch && status.dnssec && <Warning>{t('pages:dns.nameservers.dnssec')}</Warning>}
      {offerSwitch && status.dnssec === null && <Warning>{t('pages:dns.nameservers.dnssecUnknown')}</Warning>}
      {offerSwitch && !registrar && (
        <p className="text-sm text-muted-foreground">{t('pages:dns.nameservers.byHand', { registrars: supported.join(', ') })}</p>
      )}
      {!registrar && status.errors.map((item) => (
        <p key={item.account} className="text-sm text-muted-foreground">{t('pages:dns.nameservers.accountFailed', item)}</p>
      ))}
      {error && <p role="alert" className="text-sm text-red-400">{error}</p>}

      <div className="flex flex-wrap gap-2 empty:hidden">
        {offerSwitch && registrar && (
          <button type="button" className="btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={changing} onClick={() => change(expected)}>
            {changing ? t('pages:dns.nameservers.changing') : t('pages:dns.nameservers.use', { registrar: registrar.provider })}
          </button>
        )}
        {/* Browsers have no clipboard on plain HTTP. */}
        {offerSwitch && navigator.clipboard && (
          <button type="button" className="btn-secondary gap-1" onClick={copy}>
            <Copy size={16} /> {copied ? t('pages:dns.nameservers.copied') : t('pages:dns.nameservers.copy')}
          </button>
        )}
        {(inPlace || expected.length === 0) && !waiting && previous && (
          <button type="button" className="btn-secondary disabled:cursor-not-allowed disabled:opacity-50" disabled={changing} onClick={() => change(previous)}>
            {changing ? t('pages:dns.nameservers.changing') : t('pages:dns.nameservers.switchBack')}
          </button>
        )}
      </div>
    </section>
  )
}
