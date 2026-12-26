import { useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, CheckCircle, CircleSlash, Copy, Download, Plus, Route, Search, ShieldCheck, Terminal, X } from 'lucide-react'
import { dns, getErrorDetail } from '../services/api'

interface LookupRecord {
  name: string
  type: string
  ttl: number
  value: string
  follow: string | null
}

interface LookupResult {
  name: string
  type: string
  server: { id: string; name: string; address: string | null }
  command: string
  error: string | null
  status: string | null
  flags: string[]
  ms: number | null
  nsid: string | null
  notes: string[]
  records: LookupRecord[]
  raw: string | null
}

interface TraceStep {
  zone: string
  server: { name: string; address: string | null } | null
  ms: number | null
  status: string | null
  next_zone: string | null
  nameservers: string[]
  records: LookupRecord[]
  failed: { server: string; error: string }[]
}

interface Trace {
  steps: TraceStep[]
  error: string | null
}

/** Servers that gave the same answer. */
interface Answer {
  key: string
  results: LookupResult[]
}

const COMMON_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'CAA']
const MORE_TYPES = [
  'ANY', 'CDNSKEY', 'CDS', 'CERT', 'DNAME', 'DNSKEY', 'DS', 'HINFO', 'HTTPS', 'LOC', 'NAPTR', 'NSEC', 'NSEC3PARAM',
  'OPENPGPKEY', 'PTR', 'RP', 'RRSIG', 'SMIMEA', 'SRV', 'SSHFP', 'SVCB', 'TLSA', 'URI',
]
const SYSTEM = 'system'
const AUTHORITATIVE = 'authoritative'
// The ones without a name here are named in the translations.
const PUBLIC_SERVERS: Record<string, string> = {
  cloudflare: 'Cloudflare', google: 'Google', quad9: 'Quad9', opendns: 'OpenDNS', adguard: 'AdGuard', dns4eu: '', yandex: '', hinet: '',
}
const KNOWN_SERVERS = [SYSTEM, AUTHORITATIVE, ...Object.keys(PUBLIC_SERVERS)]
const OPTIONS = ['dnssec', 'noRecursion', 'tcp', 'nsid'] as const
type Option = (typeof OPTIONS)[number]
const SHOWN_NAME_SERVERS = 4

const CARD = 'rounded-lg border border-border bg-card shadow-sm'
const FOCUS = 'focus:outline-none focus-visible:ring-2 focus-visible:ring-primary'
const SMALL_BUTTON = `inline-flex items-center gap-1.5 rounded-lg px-2 py-1 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:opacity-50 ${FOCUS}`

const toggled = <T,>(list: T[], item: T) => (list.includes(item) ? list.filter((i) => i !== item) : [...list, item])

function duration(seconds: number): string {
  const parts: string[] = []
  let left = seconds
  for (const [unit, size] of [['d', 86400], ['h', 3600], ['min', 60], ['s', 1]] as const) {
    const amount = Math.floor(left / size)
    left -= amount * size
    if (amount) parts.push(`${amount} ${unit}`)
  }
  return parts.join(' ') || '0 s'
}

/** Signatures differ between servers that hold the same records, so they do not count as a difference. */
const visibleRecords = (result: LookupResult) => result.records.filter((r) => r.type !== 'RRSIG' || result.type === 'RRSIG')

/** Servers send records in any order. Aliases stay in front of what they lead to. */
const inOrder = (records: LookupRecord[]) => [...records].sort((a, b) =>
  a.name === b.name && a.type === b.type ? a.value.localeCompare(b.value, undefined, { numeric: true }) : 0)

/** The server itself had a problem, which says nothing about the records. */
const isFailure = (result: LookupResult) => !!result.error || (result.status !== 'NOERROR' && result.status !== 'NXDOMAIN')

function groupAnswers(results: LookupResult[]): Answer[] {
  const groups = new Map<string, LookupResult[]>()
  for (const result of results) {
    const records = visibleRecords(result).map((r) => `${r.name} ${r.type} ${r.value}`).sort()
    const key = result.error ? `error ${result.error}` : JSON.stringify([result.status, records])
    groups.set(key, [...(groups.get(key) ?? []), result])
  }
  return [...groups].map(([key, items]) => ({ key, results: items })).sort((a, b) => b.results.length - a.results.length)
}

function Chip({ on, onClick, children }: { on: boolean; onClick: () => void; children: React.ReactNode }) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      className={`rounded-full border px-3 py-1 text-sm transition-colors ${FOCUS} ${on ? 'border-primary bg-primary/10 font-medium text-primary' : 'border-subtle text-muted-foreground hover:bg-muted hover:text-foreground'}`}
    >
      {children}
    </button>
  )
}

function Records({ records, asked, ttls, onFollow }: {
  records: LookupRecord[]
  asked: string
  ttls?: (record: LookupRecord) => number[]
  onFollow: (name: string) => void
}) {
  const { t } = useTranslation('pages')
  return (
    <ul className="space-y-2">
      {records.map((record) => {
        const seconds = ttls ? ttls(record) : [record.ttl]
        const [low, high] = [Math.min(...seconds), Math.max(...seconds)]
        return (
          <li key={`${record.name} ${record.type} ${record.value}`} className="flex items-baseline gap-3">
            <span className="w-14 shrink-0 text-xs font-semibold text-primary">{record.type}</span>
            <span className="min-w-0 flex-1 break-words font-mono text-sm [overflow-wrap:anywhere]">
              {record.name.toLowerCase() !== asked.toLowerCase() && <span className="block text-xs text-muted-foreground">{record.name}</span>}
              {record.follow ? (
                <button
                  type="button"
                  className={`rounded text-start underline decoration-primary/40 decoration-dotted underline-offset-4 hover:text-primary hover:decoration-solid ${FOCUS}`}
                  title={t('dns.lookup.lookUpNext', { name: record.follow })}
                  onClick={() => onFollow(record.follow!)}
                >
                  {record.value}
                </button>
              ) : record.value}
            </span>
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground" title={duration(high)}>
              {t('dns.lookup.ttl', { ttl: low === high ? high : `${low}–${high}` })}
            </span>
          </li>
        )
      })}
    </ul>
  )
}

function AnswerGroup({ answer, slowest, onFollow }: { answer: Answer; slowest: number; onFollow: (name: string) => void }) {
  const { t } = useTranslation('pages')
  const first = answer.results[0]
  const records = inOrder(visibleRecords(first))
  const signed = first.type !== 'RRSIG' && answer.results.some((r) => r.records.some((record) => record.type === 'RRSIG'))
  const failed = isFailure(first)
  const text = first.error
    ?? (first.status === 'NOERROR'
      ? t('dns.lookup.noRecords', { type: first.type })
      : t(`dns.lookup.status.${first.status}`, { defaultValue: t('dns.lookup.status.other', { status: first.status }) }))
  const notes = [...new Set(answer.results.flatMap((r) => r.notes))]
  const ttls = (record: LookupRecord) => answer.results.flatMap((r) => r.records)
    .filter((r) => r.type === record.type && r.name === record.name && r.value === record.value).map((r) => r.ttl)

  return (
    <div className="grid gap-x-8 gap-y-4 px-5 py-4 lg:grid-cols-[minmax(0,1fr)_minmax(0,20rem)]">
      <div className="min-w-0 space-y-2">
        {records.length > 0 ? <Records records={records} asked={first.name} ttls={ttls} onFollow={onFollow} /> : (
          <p className={`flex items-start gap-2 text-sm ${failed ? 'text-amber-400' : 'text-muted-foreground'}`}>
            {failed ? <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" /> : <CircleSlash className="mt-0.5 h-4 w-4 shrink-0" />} {text}
          </p>
        )}
        {notes.map((note) => <p key={note} className="break-words text-xs text-muted-foreground">{note}</p>)}
        {signed && <p className="flex items-center gap-1.5 text-xs text-muted-foreground"><ShieldCheck className="h-3.5 w-3.5" /> {t('dns.lookup.signed')}</p>}
      </div>
      <ul className="min-w-0 space-y-2">
        {answer.results.map((result) => {
          const name = result.server.id === SYSTEM ? t('dns.lookup.server.system') : result.server.name
          const details = [
            result.server.address !== result.server.name && result.server.address,
            result.nsid,
            result.flags.includes('aa') && t('dns.lookup.authoritativeAnswer'),
            result.flags.includes('ad') && t('dns.lookup.checked'),
          ].filter(Boolean)
          return (
            <li key={`${result.server.id} ${result.server.name}`} className="text-sm">
              <div className="flex items-center gap-3">
                <span className="min-w-0 flex-1 truncate" title={name}>{name}</span>
                {result.ms !== null && (
                  <>
                    <span className="h-1 w-10 shrink-0 sm:w-16 rounded-full bg-muted" aria-hidden="true">
                      <span className="block h-1 rounded-full bg-primary/60" style={{ width: `${Math.max(4, (result.ms / slowest) * 100)}%` }} />
                    </span>
                    <span className="w-14 shrink-0 text-end text-xs tabular-nums text-muted-foreground">{result.ms} ms</span>
                  </>
                )}
              </div>
              {details.length > 0 && <p className="break-words text-xs text-muted-foreground">{details.join(', ')}</p>}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

function TraceView({ trace, asked, type, onFollow }: { trace: Trace; asked: string; type: string; onFollow: (name: string) => void }) {
  const { t } = useTranslation('pages')
  return (
    <div className="border-t border-border bg-background/40 px-5 py-4">
      <ol className="space-y-0">
        {trace.steps.map((step, index) => {
          const last = index === trace.steps.length - 1
          return (
            <li key={step.zone} className="relative pb-5 ps-7 last:pb-0">
              {!last && <span className="absolute bottom-0 start-[5px] top-3 w-0.5 bg-primary/30" aria-hidden="true" />}
              <span className={`absolute start-0 top-1.5 h-3 w-3 rounded-full border-2 border-primary ${last && step.server ? 'bg-primary' : 'bg-card'}`} aria-hidden="true" />
              <p className="flex flex-wrap items-baseline gap-x-3">
                <span className="font-mono font-semibold">{step.zone === '.' ? t('dns.lookup.root') : step.zone}</span>
                {step.server && (
                  <span className="text-xs text-muted-foreground" title={step.server.address ?? undefined}>
                    {t('dns.lookup.askedServer', { server: step.server.name, ms: step.ms })}
                  </span>
                )}
              </p>
              {step.failed.map((item) => (
                <p key={item.server} className="mt-1 text-xs text-amber-400">{t('dns.lookup.serverFailed', { server: item.server, detail: item.error })}</p>
              ))}
              {step.next_zone && (
                <p className="mt-1 text-sm text-muted-foreground">
                  {t('dns.lookup.sentTo', { zone: step.next_zone })}{' '}
                  <span className="break-words font-mono text-xs text-foreground" title={step.nameservers.join('\n')}>
                    {step.nameservers.slice(0, SHOWN_NAME_SERVERS).join(', ')}
                  </span>
                  {step.nameservers.length > SHOWN_NAME_SERVERS && <> {t('dns.lookup.moreServers', { count: step.nameservers.length - SHOWN_NAME_SERVERS })}</>}
                </p>
              )}
              {!step.next_zone && step.server && (
                <div className="mt-2">
                  {step.records.length > 0
                    ? <Records records={inOrder(step.records)} asked={asked} onFollow={onFollow} />
                    : <p className="text-sm text-muted-foreground">{step.status === 'NXDOMAIN' ? t('dns.lookup.status.NXDOMAIN') : t('dns.lookup.noRecords', { type })}</p>}
                </div>
              )}
            </li>
          )
        })}
      </ol>
      {trace.error && <p role="alert" className="mt-3 text-sm text-red-400">{trace.error}</p>}
    </div>
  )
}

/** All answers to one question, such as the MX records of example.com. */
function Question({ results, onFollow }: { results: LookupResult[]; onFollow: (name: string) => void }) {
  const { t } = useTranslation('pages')
  const [showRaw, setShowRaw] = useState(false)
  const [copied, setCopied] = useState(false)
  const [trace, setTrace] = useState<Trace | null>(null)
  const [tracing, setTracing] = useState(false)
  const [traceError, setTraceError] = useState('')
  const { name, type } = results[0]
  const answers = useMemo(() => groupAnswers(results), [results])
  const answered = results.filter((r) => !r.error)
  const silent = results.length - answered.length
  const different = answers.filter((a) => !a.results[0].error).length
  const slowest = Math.max(1, ...results.map((r) => r.ms ?? 0))
  const raw = results.map((r) => r.raw ?? `; ${r.command}\n;; ${r.error}`).join('\n\n')

  const toggleTrace = async () => {
    if (trace) return setTrace(null)
    setTracing(true)
    setTraceError('')
    try {
      setTrace((await dns.trace(name, type)).data)
    } catch (err) {
      setTraceError(getErrorDetail(err, t('dns.lookup.traceFailed')))
    } finally {
      setTracing(false)
    }
  }

  const copy = async () => {
    await navigator.clipboard.writeText(raw)
    setCopied(true)
  }

  return (
    <section aria-label={`${name} ${type}`} className={`${CARD} overflow-hidden`}>
      <header className="flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-border px-5 py-3">
        <h3 className="min-w-0 break-words font-mono text-base font-semibold [overflow-wrap:anywhere]">
          {name} <span className="text-primary">{type}</span>
        </h3>
        {different === 1 && (
          <span className="flex items-center gap-1.5 text-sm text-green-400"><CheckCircle className="h-4 w-4" /> {t('dns.lookup.agree', { count: answered.length })}</span>
        )}
        {different > 1 && (
          <span className="flex items-center gap-1.5 text-sm text-amber-400"><AlertTriangle className="h-4 w-4" /> {t('dns.lookup.differ', { count: different })}</span>
        )}
        {silent > 0 && <span className="text-sm text-amber-400">{t('dns.lookup.silent', { count: silent })}</span>}
        <div className="ms-auto flex flex-wrap gap-1">
          <button type="button" className={SMALL_BUTTON} aria-expanded={!!trace} disabled={tracing} onClick={() => void toggleTrace()}>
            <Route size={14} /> {tracing ? t('dns.lookup.tracing') : trace ? t('dns.lookup.hideTrace') : t('dns.lookup.trace')}
          </button>
          <button type="button" className={SMALL_BUTTON} aria-expanded={showRaw} onClick={() => setShowRaw(!showRaw)}>
            <Terminal size={14} /> {showRaw ? t('dns.lookup.hideOutput') : t('dns.lookup.showOutput')}
          </button>
        </div>
      </header>
      {different > 1 && !answered.some(isFailure) && <p className="px-5 pt-3 text-xs text-muted-foreground">{t('dns.lookup.differHelp')}</p>}
      <div className="divide-y divide-border">
        {answers.map((answer) => <AnswerGroup key={answer.key} answer={answer} slowest={slowest} onFollow={onFollow} />)}
      </div>
      {traceError && <p role="alert" className="border-t border-border px-5 py-3 text-sm text-red-400">{traceError}</p>}
      {trace && <TraceView trace={trace} asked={name} type={type} onFollow={onFollow} />}
      {showRaw && (
        <div className="relative border-t border-border bg-background/40">
          {/* Browsers have no clipboard on plain HTTP. */}
          {navigator.clipboard && (
            <button type="button" className={`${SMALL_BUTTON} absolute end-3 top-3 bg-card`} onClick={() => void copy()}>
              <Copy size={14} /> {copied ? t('dns.lookup.copied') : t('dns.lookup.copy')}
            </button>
          )}
          <pre className="max-h-[32rem] overflow-auto px-5 py-4 font-mono text-xs leading-relaxed">
            {raw.split('\n').map((line, index) => (
              <span key={index} className={line.startsWith(';') ? 'text-muted-foreground' : ''}>{line}{'\n'}</span>
            ))}
          </pre>
        </div>
      )}
    </section>
  )
}

/** Live DNS lookups like dig, at several servers at once. */
export default function DnsLookup() {
  const { t } = useTranslation('pages')
  const [names, setNames] = useState('')
  const [types, setTypes] = useState<string[]>(['A'])
  const [servers, setServers] = useState<string[]>([SYSTEM, AUTHORITATIVE, 'cloudflare', 'google'])
  // Servers that were typed in stay on offer when they are switched off.
  const [ownServers, setOwnServers] = useState<string[]>([])
  const [serverDraft, setServerDraft] = useState('')
  const [options, setOptions] = useState<Option[]>([])
  const [results, setResults] = useState<LookupResult[]>([])
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const latest = useRef(0)

  const publicServers = Object.keys(PUBLIC_SERVERS)
  const allPublic = publicServers.every((id) => servers.includes(id))
  const serverName = (id: string) => PUBLIC_SERVERS[id] || t(`dns.lookup.server.${id}`)

  const run = async (askNames: string, askTypes: string[], askServers: string[]) => {
    const wanted = askNames.split(/[\s,;]+/).filter(Boolean)
    if (wanted.length === 0) return setError(t('dns.lookup.enterName'))
    if (askTypes.length === 0 || askServers.length === 0) return setError(t('dns.lookup.chooseTypeAndServer'))
    const id = ++latest.current
    setRunning(true)
    setError('')
    try {
      const res = await dns.lookup({
        names: wanted,
        types: askTypes,
        servers: askServers,
        dnssec: options.includes('dnssec'),
        recurse: !options.includes('noRecursion'),
        tcp: options.includes('tcp'),
        nsid: options.includes('nsid'),
      })
      if (id === latest.current) setResults(res.data)
    } catch (err) {
      if (id === latest.current) setError(getErrorDetail(err, t('dns.lookup.failed')))
    } finally {
      if (id === latest.current) setRunning(false)
    }
  }

  const addServer = (): string[] => {
    const server = serverDraft.trim().toLowerCase()
    if (!server) return servers
    const next = servers.includes(server) ? servers : [...servers, server]
    if (!KNOWN_SERVERS.includes(server) && !ownServers.includes(server)) setOwnServers([...ownServers, server])
    setServers(next)
    setServerDraft('')
    return next
  }

  const submit = (e?: React.FormEvent) => {
    e?.preventDefault()
    void run(names, types, addServer())
  }

  // A name in an answer usually raises the question where it leads.
  const follow = (name: string) => {
    const next = ['A', 'AAAA']
    setNames(name)
    setTypes(next)
    void run(name, next, servers)
  }

  const questions = useMemo(() => {
    const groups = new Map<string, LookupResult[]>()
    for (const result of results) {
      const key = `${result.name} ${result.type}`
      groups.set(key, [...(groups.get(key) ?? []), result])
    }
    return [...groups]
  }, [results])

  const download = () => {
    const text = results.map((r) => r.raw ?? `; ${r.command}\n;; ${r.error}`).join('\n\n\n')
    const url = URL.createObjectURL(new Blob([`${text}\n`], { type: 'text/plain' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'dns-lookup.txt'
    link.click()
    URL.revokeObjectURL(url)
  }

  return (
    <div className="space-y-4">
      <p className="max-w-3xl text-sm text-muted-foreground">{t('dns.lookup.intro')}</p>

      <form onSubmit={submit} className={`${CARD} space-y-5 p-6`}>
        <div>
          <label className="label" htmlFor="dns-lookup-names">{t('dns.lookup.names')}</label>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-start">
            <textarea
              id="dns-lookup-names"
              className="input min-h-11 resize-none py-2.5 font-mono text-base"
              rows={Math.min(8, names.split('\n').length)}
              value={names}
              onChange={(e) => setNames(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== 'Enter' || e.shiftKey || e.nativeEvent.isComposing) return
                e.preventDefault()
                submit()
              }}
              placeholder="example.com"
              aria-describedby="dns-lookup-names-help"
              autoCapitalize="none"
              autoCorrect="off"
              spellCheck={false}
            />
            <button type="submit" className="btn-primary h-11 shrink-0 gap-2 px-5 disabled:cursor-not-allowed disabled:opacity-50" disabled={running}>
              <Search size={16} /> {running ? t('dns.lookup.running') : t('dns.lookup.run')}
            </button>
          </div>
          <p id="dns-lookup-names-help" className="mt-1 text-xs text-muted-foreground">{t('dns.lookup.namesHelp')}</p>
        </div>

        <div role="group" aria-labelledby="dns-lookup-types">
          <p id="dns-lookup-types" className="label">{t('dns.lookup.types')}</p>
          <div className="flex flex-wrap items-center gap-2">
            {[...COMMON_TYPES, ...types.filter((type) => !COMMON_TYPES.includes(type))].map((type) => (
              <Chip key={type} on={types.includes(type)} onClick={() => setTypes(toggled(types, type))}>{type}</Chip>
            ))}
            <select
              className="input !w-auto"
              aria-label={t('dns.lookup.moreTypes')}
              value=""
              onChange={(e) => setTypes([...types, e.target.value])}
            >
              <option value="" disabled>{t('dns.lookup.moreTypes')}</option>
              {MORE_TYPES.filter((type) => !types.includes(type)).map((type) => <option key={type} value={type}>{type}</option>)}
            </select>
          </div>
        </div>

        <div role="group" aria-labelledby="dns-lookup-servers">
          <div className="flex items-baseline justify-between gap-3">
            <p id="dns-lookup-servers" className="label">{t('dns.lookup.servers')}</p>
            <button
              type="button"
              className={SMALL_BUTTON}
              onClick={() => setServers([...servers.filter((id) => !publicServers.includes(id)), ...(allPublic ? [] : publicServers)])}
            >
              {allPublic ? t('dns.lookup.noPublic') : t('dns.lookup.allPublic')}
            </button>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {KNOWN_SERVERS.map((id) => (
              <Chip key={id} on={servers.includes(id)} onClick={() => setServers(toggled(servers, id))}>{serverName(id)}</Chip>
            ))}
            {ownServers.map((server) => (
              <span key={server} className="inline-flex items-center">
                <Chip on={servers.includes(server)} onClick={() => setServers(toggled(servers, server))}><span className="font-mono">{server}</span></Chip>
                <button
                  type="button"
                  className={`rounded-full p-1 text-muted-foreground hover:text-foreground ${FOCUS}`}
                  aria-label={t('dns.lookup.removeServer', { server })}
                  onClick={() => {
                    setOwnServers(ownServers.filter((s) => s !== server))
                    setServers(servers.filter((s) => s !== server))
                  }}
                >
                  <X size={14} />
                </button>
              </span>
            ))}
            <input
              className="input !w-52 !py-1"
              aria-label={t('dns.lookup.otherServer')}
              placeholder={t('dns.lookup.otherServerPlaceholder')}
              value={serverDraft}
              onChange={(e) => setServerDraft(e.target.value)}
              onKeyDown={(e) => {
                if (e.key !== 'Enter' || !serverDraft.trim()) return
                e.preventDefault()
                addServer()
              }}
              autoCapitalize="none"
              spellCheck={false}
            />
            {serverDraft.trim() && (
              <button type="button" className={SMALL_BUTTON} onClick={() => addServer()}><Plus size={14} /> {t('dns.lookup.addServer')}</button>
            )}
          </div>
        </div>

        <details>
          <summary className={`w-fit cursor-pointer rounded text-xs font-semibold text-muted-foreground hover:text-foreground ${FOCUS}`}>
            {options.length > 0 ? t('dns.lookup.optionsOn', { count: options.length }) : t('dns.lookup.options')}
          </summary>
          <div className="mt-3 grid gap-x-6 gap-y-3 sm:grid-cols-2 xl:grid-cols-4">
            {OPTIONS.map((option) => (
              <label key={option} className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-1" checked={options.includes(option)} onChange={() => setOptions(toggled(options, option))} />
                <span>{t(`dns.lookup.${option}`)}<span className="block text-xs text-muted-foreground">{t(`dns.lookup.${option}Help`)}</span></span>
              </label>
            ))}
          </div>
        </details>
      </form>

      {error && <p role="alert" className="rounded-lg border border-red-500/30 bg-red-500/10 px-4 py-3 text-sm">{error}</p>}

      {questions.length > 0 && (
        <div aria-busy={running} className={`space-y-4 transition-opacity ${running ? 'opacity-50' : ''}`}>
          <div className="flex justify-end">
            <button type="button" className={SMALL_BUTTON} onClick={download}><Download size={14} /> {t('dns.lookup.download')}</button>
          </div>
          {questions.map(([key, items]) => <Question key={key} results={items} onFollow={follow} />)}
        </div>
      )}
    </div>
  )
}
