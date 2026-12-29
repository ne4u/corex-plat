import { useCallback, useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, CheckCircle, Clock, Copy, Pencil, RefreshCw } from 'lucide-react'
import { isDomainName, parseNames } from '../lib/dns'
import { auth, dns, getErrorDetail } from '../services/api'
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

/** Whether the domain points at this zone, and changing its name servers at the registrar. Needs a `key` per account and zone. */
export default function DnsNameservers({ accountId, zone, empty }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [status, setStatus] = useState<NameserverStatus | null>(null)
  // Viewers may look but not change anything. Where the role is unknown, the server decides.
  const [readOnly, setReadOnly] = useState(false)
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const [changing, setChanging] = useState(false)
  // What the registrar accepted last. Some of them still report the old servers for a while.
  const [accepted, setAccepted] = useState<string[] | null>(null)
  const [copied, setCopied] = useState(false)
  // The text of the form, or null while it is closed.
  const [draft, setDraft] = useState<string | null>(null)
  const draftId = useId()

  const load = useCallback(async () => {
    setLoading(true)
    setError('')
    try {
      const [res, me] = await Promise.all([dns.getNameservers(accountId, zone), auth.me().catch(() => null)])
      setReadOnly(!!me && !['operator', 'admin'].includes(me.data.role))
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
      setDraft(null)
      await load()
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.nameservers.failedToChange')))
    } finally {
      setChanging(false)
    }
  }

  const save = (e: React.FormEvent) => {
    e.preventDefault()
    if (!registrar || draft === null) return
    const names = parseNames(draft)
    const invalid = names.find((name) => !isDomainName(name))
    if (invalid) return setError(t('pages:dns.nameservers.invalidName', { name: invalid }))
    if (names.length < 2 || names.length > 13) return setError(t('pages:dns.nameservers.wrongCount'))
    if (sameServers(names, registrar.nameservers)) return setError(t('pages:dns.nameservers.unchanged', { registrar: registrar.provider }))
    void change(names)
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
  const canChange = !!registrar && !readOnly
  const editing = draft !== null && canChange
  // Where the old servers are those of the zone, the switch above already leads back.
  const offerBack = canChange && !!previous && !waiting && !(offerSwitch && sameServers(previous, expected))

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
      {(offerSwitch || editing) && status.dnssec && <Warning>{t('pages:dns.nameservers.dnssec')}</Warning>}
      {(offerSwitch || editing) && status.dnssec === null && <Warning>{t('pages:dns.nameservers.dnssecUnknown')}</Warning>}
      {offerSwitch && !registrar && (
        <p className="text-sm text-muted-foreground">{t('pages:dns.nameservers.byHand', { registrars: supported.join(', ') })}</p>
      )}
      {!registrar && status.errors.map((item) => (
        <p key={item.account} className="text-sm text-muted-foreground">{t('pages:dns.nameservers.accountFailed', item)}</p>
      ))}
      {editing && (
        <form className="max-w-xl space-y-2" onSubmit={save} noValidate>
          <label className="label" htmlFor={draftId}>{t('pages:dns.nameservers.new', { registrar: registrar.provider })}</label>
          <textarea
            id={draftId}
            className="input font-mono text-xs"
            rows={4}
            value={draft}
            onChange={(e) => { setDraft(e.target.value); setError('') }}
            autoFocus
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={!!error}
            aria-describedby={`${draftId}-help`}
            disabled={changing}
          />
          <p id={`${draftId}-help`} className="text-xs text-muted-foreground">{t('pages:dns.nameservers.newHelp')}</p>
          {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
          <div className="flex flex-wrap gap-2">
            <button type="submit" className="btn-primary disabled:cursor-not-allowed disabled:opacity-50" disabled={changing}>
              {changing ? t('pages:dns.nameservers.saving') : t('pages:dns.nameservers.save', { registrar: registrar.provider })}
            </button>
            <button type="button" className="btn-secondary" disabled={changing} onClick={() => { setDraft(null); setError('') }}>{t('common:actions.cancel')}</button>
          </div>
        </form>
      )}
      {accepted && !waiting && !inPlace && !editing && (
        <p role="status" className="text-sm text-muted-foreground">{t('pages:dns.nameservers.saved', { registrar: registrar?.provider })}</p>
      )}
      {error && !editing && <p role="alert" className="text-sm text-red-400">{error}</p>}

      {!editing && (
        <div className="flex flex-wrap gap-2 empty:hidden">
          {offerSwitch && canChange && (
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
          {canChange && !waiting && (
            <button type="button" className="btn-secondary gap-1 disabled:cursor-not-allowed disabled:opacity-50" disabled={changing} onClick={() => { setDraft(registrar.nameservers.join('\n')); setError('') }}>
              <Pencil size={16} /> {t('pages:dns.nameservers.edit')}
            </button>
          )}
          {offerBack && (
            <button type="button" className="btn-secondary disabled:cursor-not-allowed disabled:opacity-50" disabled={changing} onClick={() => change(previous)}>
              {changing ? t('pages:dns.nameservers.changing') : t('pages:dns.nameservers.switchBack')}
            </button>
          )}
        </div>
      )}
    </section>
  )
}
