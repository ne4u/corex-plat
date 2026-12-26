import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertCircle, CheckCircle, Globe, Pencil, Plus, Search, Trash2 } from 'lucide-react'
import { certificates, dns, getErrorDetail } from '../services/api'
import DnsLookup from '../components/DnsLookup'
import DnsAccountForm, { type DnsProviderMeta } from '../components/DnsAccountForm'
import DnsNameservers from '../components/DnsNameservers'
import Modal from '../components/Modal'
import { Badge, IconButton, Tabs } from '../components/ui'

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA']
const PRIORITY_TYPES = ['MX', 'SRV']
const VALUE_EXAMPLES: Record<string, string> = {
  A: '192.0.2.1',
  AAAA: '2001:db8::1',
  CNAME: 'target.example.com',
  MX: 'mail.example.com',
  TXT: 'v=spf1 -all',
  NS: 'ns1.example.com',
  CAA: '0 issue "letsencrypt.org"',
}
const ZONE_NAME = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/
type LoadState = 'loading' | 'ready' | 'failed'
// What to say where a list is empty.
const ZONES_TEXT: Record<LoadState, string> = {
  loading: 'pages:dns.loadingZones',
  ready: 'pages:dns.noZones',
  failed: 'pages:dns.errors.failedToLoadZones',
}
const RECORDS_TEXT: Record<LoadState, string> = {
  loading: 'pages:dns.loadingRecords',
  ready: 'pages:dns.noRecords',
  failed: 'pages:dns.errors.failedToLoadRecords',
}
const CARD = 'rounded-lg border border-border bg-card p-6 shadow-sm'

function Banner({ ok, children }: { ok: boolean; children: React.ReactNode }) {
  const Icon = ok ? CheckCircle : AlertCircle
  return (
    <div
      role={ok ? 'status' : 'alert'}
      className={`flex items-start gap-2 rounded-lg border px-4 py-3 text-sm ${ok ? 'border-green-500/30 bg-green-500/10' : 'border-red-500/30 bg-red-500/10'}`}
    >
      <Icon className={`mt-0.5 h-4 w-4 shrink-0 ${ok ? 'text-green-400' : 'text-red-400'}`} />
      <span className="min-w-0 break-words">{children}</span>
    </div>
  )
}

/** The zone part is the same on every row, so only the part before it stands out. */
function RecordName({ name, zone }: { name: string; zone: string }) {
  const suffix = `.${zone}`
  if (!name.endsWith(suffix)) return <>{name}</>
  return <>{name.slice(0, -suffix.length)}<span className="text-muted-foreground">{suffix}</span></>
}

export default function DnsPage() {
  const { t } = useTranslation(['pages', 'common'])
  const [tab, setTab] = useState('zones')
  const [accounts, setAccounts] = useState<any[]>([])
  const [accountsLoading, setAccountsLoading] = useState(true)
  const [providers, setProviders] = useState<DnsProviderMeta[]>([])
  const [client, setClient] = useState<'acme.sh' | 'certbot'>('acme.sh')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const accountRef = useRef<number | null>(null)
  // Bumped when an account is saved, so its zones load again with the new credentials.
  const [accountVersion, setAccountVersion] = useState(0)
  const [zones, setZones] = useState<{ name: string }[]>([])
  const [zonesState, setZonesState] = useState<LoadState>('ready')
  const [zone, setZone] = useState('')
  const zoneRef = useRef('')
  const [zoneDraft, setZoneDraft] = useState('')
  const [zoneError, setZoneError] = useState('')
  const [addingZone, setAddingZone] = useState(false)
  const [records, setRecords] = useState<any[]>([])
  const [recordsState, setRecordsState] = useState<LoadState>('ready')
  const [recordFilter, setRecordFilter] = useState('')
  const [accountOpen, setAccountOpen] = useState(false)
  const [editingAccount, setEditingAccount] = useState<any>(null)
  const [recordOpen, setRecordOpen] = useState(false)
  const [editingRecord, setEditingRecord] = useState<any>(null)
  const [recordForm, setRecordForm] = useState({ type: 'A', name: '', content: '', ttl: '', priority: '' })
  const [recordError, setRecordError] = useState('')
  const [error, setError] = useState('')
  const [status, setStatus] = useState<{ ok: boolean; detail: string } | null>(null)

  const providerName = (id?: string) => providers.find((p) => p.id === id)?.name || id || ''
  const selected = accounts.find((a) => a.id === selectedId)
  const selectedProvider = providers.find((p) => p.id === selected?.provider)
  const canManage = !!selected?.record_management

  const reloadAccounts = async (): Promise<any[]> => {
    const res = await dns.listAccounts()
    setAccounts(res.data || [])
    return res.data || []
  }

  useEffect(() => {
    certificates.dnsProviders().then((res: any) => {
      setProviders(res.data.providers || [])
      setClient(res.data.client)
    }).catch(() => undefined)
    reloadAccounts()
      .then((list) => setSelectedId((current) => current ?? list[0]?.id ?? null))
      .catch((err) => setError(getErrorDetail(err, t('pages:dns.errors.failedToLoad'))))
      .finally(() => setAccountsLoading(false))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const openZone = (name: string) => {
    zoneRef.current = name
    setZone(name)
  }

  // Drop the zone together with the account, or the new account is asked for the old one's zone.
  const selectAccount = (id: number | null) => {
    if (id === selectedId) return
    openZone('')
    setSelectedId(id)
  }

  const accountSaved = async (account: any) => {
    await reloadAccounts()
    selectAccount(account.id)
    setAccountVersion((version) => version + 1)
  }

  useEffect(() => {
    accountRef.current = selectedId
    setError('')
    setStatus(null)
    setZoneDraft('')
    setZoneError('')
    openZone('')
    setZones([])
    setZonesState('ready')
    if (!selectedId || !canManage) return
    let cancelled = false
    setZonesState('loading')
    dns.listZones(selectedId)
      .then((res) => {
        if (cancelled) return
        const listed = res.data || []
        setZones((prev) => {
          const listedNames = new Set(listed.map((item: { name: string }) => item.name))
          return [...listed, ...prev.filter((item) => !listedNames.has(item.name))]
        })
        setZonesState('ready')
        if (!zoneRef.current) openZone(listed[0]?.name || '')
      })
      .catch((err) => {
        if (cancelled) return
        setZonesState('failed')
        if (!zoneRef.current) setError(getErrorDetail(err, t('pages:dns.errors.failedToLoadZones')))
      })
    return () => {
      cancelled = true
    }
  }, [selectedId, canManage, accountVersion, t])

  const addZone = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selected) return
    const name = zoneDraft.trim().replace(/\.$/, '').toLowerCase()
    if (!ZONE_NAME.test(name)) {
      setZoneError(t('pages:dns.errors.zoneInvalid'))
      return
    }
    setZoneError('')
    setStatus(null)
    if (selected.zone_creation) {
      setAddingZone(true)
      try {
        const res = await dns.createZone(selected.id, name)
        // The answer belongs to an account that is no longer on screen.
        if (accountRef.current !== selected.id) return
        const detail = t(res.data.created ? 'pages:dns.zoneCreated' : 'pages:dns.zoneExists', {
          zone: name, provider: providerName(selected.provider),
        })
        setStatus({ ok: true, detail })
      } catch (err) {
        if (accountRef.current === selected.id) {
          setZoneError(getErrorDetail(err, t('pages:dns.errors.failedToAddZone')))
        }
        return
      } finally {
        setAddingZone(false)
      }
    }
    setError('')
    setZones((prev) => (prev.some((item) => item.name === name) ? prev : [...prev, { name }]))
    openZone(name)
    setZoneDraft('')
  }

  useEffect(() => {
    setRecords([])
    setRecordFilter('')
    setRecordsState('ready')
    if (!selectedId || !zone) return
    let cancelled = false
    setRecordsState('loading')
    dns.listRecords(selectedId, zone)
      .then((res) => {
        if (cancelled) return
        setRecords(res.data || [])
        setRecordsState('ready')
        setError('')
      })
      .catch((err) => {
        if (cancelled) return
        setRecordsState('failed')
        setError(getErrorDetail(err, t('pages:dns.errors.failedToLoadRecords')))
      })
    return () => {
      cancelled = true
    }
  }, [selectedId, zone, t])

  const openRecord = (record: any) => {
    setEditingRecord(record)
    setRecordError('')
    setRecordForm({
      type: record?.type || 'A',
      name: record?.name || '',
      content: record?.content || '',
      ttl: record?.ttl ? String(record.ttl) : '',
      priority: record?.priority ? String(record.priority) : '',
    })
    setRecordOpen(true)
  }

  const fillRecordIp = async () => {
    setRecordError('')
    try {
      const res = await dns.publicIp()
      const ip = recordForm.type === 'AAAA' ? res.data?.ipv6 : res.data?.ipv4
      if (ip) setRecordForm((prev) => ({ ...prev, content: ip }))
      else setRecordError(t('pages:dns.errors.publicIpUnavailable'))
    } catch (err) {
      setRecordError(getErrorDetail(err, t('pages:dns.errors.publicIpUnavailable')))
    }
  }

  const saveRecord = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedId || !zone) return
    const payload: Record<string, unknown> = {
      type: recordForm.type,
      name: recordForm.name,
      content: recordForm.content,
    }
    if (recordForm.ttl) payload.ttl = Number(recordForm.ttl)
    if (recordForm.priority && PRIORITY_TYPES.includes(recordForm.type)) payload.priority = Number(recordForm.priority)
    setRecordError('')
    try {
      if (editingRecord) await dns.updateRecord(selectedId, zone, editingRecord.id, payload)
      else await dns.createRecord(selectedId, zone, payload)
      setRecordOpen(false)
      const res = await dns.listRecords(selectedId, zone)
      setRecords(res.data || [])
    } catch (err) {
      setRecordError(getErrorDetail(err, t('pages:dns.errors.failedToSaveRecord')))
    }
  }

  const removeRecord = async (record: any) => {
    if (!selectedId || !zone) return
    const destructive = record.type === 'NS' || record.type === 'SOA'
    const message = destructive
      ? t('pages:dns.confirmDeleteProtected', { type: record.type, name: record.name })
      : t('pages:dns.confirmDelete', { type: record.type, name: record.name })
    if (!window.confirm(message)) return
    try {
      await dns.deleteRecord(selectedId, zone, record.id, destructive)
      setRecords((prev) => prev.filter((r) => r.id !== record.id))
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToDeleteRecord')))
    }
  }

  const testSelected = async () => {
    if (!selectedId) return
    setError('')
    setStatus(null)
    try {
      const res = await dns.testAccount(selectedId)
      if (accountRef.current === selectedId) setStatus(res.data)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToTest')))
    }
  }

  const deleteSelected = async () => {
    if (!selected) return
    if (!window.confirm(t('pages:dns.confirmDeleteAccount', { name: selected.name }))) return
    try {
      await dns.deleteAccount(selected.id)
      const left = await reloadAccounts()
      selectAccount(left[0]?.id ?? null)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToDeleteAccount')))
    }
  }

  const shownRecords = useMemo(() => {
    const wanted = recordFilter.trim().toLowerCase()
    if (!wanted) return records
    return records.filter((r) => `${r.type} ${r.name} ${r.content}`.toLowerCase().includes(wanted))
  }, [records, recordFilter])
  const showPriority = records.some((r) => r.priority != null)
  const zoneAction = selected?.zone_creation ? 'add' : 'open'

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h1 className="text-2xl font-bold flex items-center gap-2"><Globe className="h-5 w-5 text-primary" /> {t('pages:dns.title')}</h1>
        {tab === 'zones' && <button className="btn-primary gap-1" onClick={() => setAccountOpen(true)}><Plus size={16} /> {t('pages:dns.addAccount')}</button>}
      </div>
      <Tabs
        tabs={[
          { id: 'zones', label: t('pages:dns.tabs.zones'), icon: Globe },
          { id: 'lookup', label: t('pages:dns.tabs.lookup'), icon: Search },
        ]}
        active={tab}
        onChange={setTab}
      />
      {/* Both stay in place while hidden, so that switching keeps what was entered and found. */}
      <div hidden={tab !== 'lookup'}><DnsLookup /></div>
      <div hidden={tab !== 'zones'} className="space-y-4">
        <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:dns.intro')}</p>
        {error && <Banner ok={false}>{error}</Banner>}
        {status && <Banner ok={status.ok}>{status.detail}</Banner>}

        {accountsLoading ? (
          <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>
        ) : accounts.length === 0 ? (
          <div className={`${CARD} py-12 text-center`}>
            <Globe className="mx-auto h-8 w-8 text-muted-foreground" />
            <p className="mt-3 font-semibold">{t('pages:dns.noAccounts')}</p>
            <p className="mt-1 text-sm text-muted-foreground">{t('pages:dns.noAccountsHelp')}</p>
          </div>
        ) : (
          <div className="grid items-start gap-4 lg:grid-cols-[240px_minmax(0,1fr)]">
            <nav aria-label={t('pages:dns.accounts')} className="rounded-lg border border-border bg-card p-2 shadow-sm">
              <h2 className="px-3 py-2 text-sm font-semibold">{t('pages:dns.accounts')}</h2>
              <ul className="space-y-1">
                {accounts.map((account) => (
                  <li key={account.id}>
                    <button
                      type="button"
                      aria-current={selectedId === account.id ? 'true' : undefined}
                      className={`w-full rounded-lg px-3 py-2 text-start transition-colors focus:outline-none focus-visible:ring-2 focus-visible:ring-primary ${selectedId === account.id ? 'bg-primary/10' : 'hover:bg-muted'}`}
                      onClick={() => selectAccount(account.id)}
                    >
                      <div className={`truncate font-medium ${selectedId === account.id ? 'text-primary' : ''}`}>{account.name}</div>
                      <div className="truncate text-xs text-muted-foreground">{providerName(account.provider)}</div>
                    </button>
                  </li>
                ))}
              </ul>
            </nav>

            {selected && (
              <div className="min-w-0 space-y-4">
                <section className={`${CARD} space-y-4`}>
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0">
                      <h2 className="truncate text-lg font-semibold">{selected.name}</h2>
                      <p className="text-sm text-muted-foreground">{providerName(selected.provider)}</p>
                    </div>
                    <div className="flex items-center gap-2">
                      <button type="button" className="btn-secondary" onClick={testSelected}>{t('pages:dns.testAccount')}</button>
                      <IconButton size="md" icon={Pencil} aria-label={t('pages:dns.editAccount')} onClick={() => setEditingAccount(selected)} />
                      <IconButton size="md" variant="danger" icon={Trash2} aria-label={t('pages:dns.deleteAccount')} onClick={deleteSelected} />
                    </div>
                  </div>
                  {selectedProvider?.record_note && <p className="text-xs text-muted-foreground">{selectedProvider.record_note}</p>}
                  {selected.record_management_error && <p className="text-sm text-amber-400">{selected.record_management_error}</p>}
                  {canManage && (
                    <form className="border-t border-border pt-4" onSubmit={addZone} noValidate>
                      <label className="block font-semibold" htmlFor="dns-zone-name">{t(`pages:dns.zoneForm.${zoneAction}Title`)}</label>
                      <p id="dns-zone-help" className="mt-1 text-sm text-muted-foreground">
                        {t(`pages:dns.zoneForm.${zoneAction}Help`, { provider: providerName(selected.provider) })}
                      </p>
                      <div className="mt-3 flex max-w-xl flex-col gap-2 sm:flex-row">
                        <input
                          id="dns-zone-name"
                          className="input"
                          value={zoneDraft}
                          onChange={(e) => { setZoneDraft(e.target.value); setZoneError('') }}
                          placeholder="example.com"
                          autoComplete="off"
                          autoCapitalize="none"
                          spellCheck={false}
                          aria-invalid={!!zoneError}
                          aria-describedby={zoneError ? 'dns-zone-error' : 'dns-zone-help'}
                          disabled={addingZone}
                        />
                        <button className="btn-primary gap-1 whitespace-nowrap disabled:cursor-not-allowed disabled:opacity-50" type="submit" disabled={addingZone || !zoneDraft.trim()}>
                          {zoneAction === 'add' && <Plus size={16} />}
                          {addingZone ? t('pages:dns.zoneForm.adding') : t(`pages:dns.zoneForm.${zoneAction}`)}
                        </button>
                      </div>
                      {zoneError && <p id="dns-zone-error" role="alert" className="mt-2 text-sm text-red-400">{zoneError}</p>}
                    </form>
                  )}
                </section>

                {canManage && (
                  <section className={CARD}>
                    {zones.length === 0 ? (
                      <p className="py-6 text-center text-sm text-muted-foreground">
                        {t(ZONES_TEXT[zonesState])}
                      </p>
                    ) : (
                      <>
                        <div className="flex flex-wrap items-end justify-between gap-3">
                          <div className="w-full max-w-sm">
                            <label className="label" htmlFor="dns-zone">{t('pages:dns.zone')}</label>
                            <select id="dns-zone" className="input" value={zone} onChange={(e) => { setStatus(null); openZone(e.target.value) }}>
                              {zones.map(({ name }) => <option key={name} value={name}>{name}</option>)}
                            </select>
                          </div>
                          <button type="button" className="btn-secondary gap-1 disabled:cursor-not-allowed disabled:opacity-50" disabled={!zone} onClick={() => openRecord(null)}>
                            <Plus size={16} /> {t('pages:dns.addRecord')}
                          </button>
                        </div>

                        {zone && (
                          <div className="mt-4">
                            <DnsNameservers key={`${selected.id}/${zone}`} accountId={selected.id} zone={zone} empty={recordsState === 'ready' && records.every((r) => ['NS', 'SOA'].includes(r.type))} />
                          </div>
                        )}

                        {records.length === 0 ? (
                          <p className="mt-4 border-t border-border pb-2 pt-8 text-center text-sm text-muted-foreground">
                            {t(RECORDS_TEXT[recordsState])}
                          </p>
                        ) : (
                          <>
                            <div className="relative mt-4">
                              <Search className="pointer-events-none absolute start-3 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                              <input
                                type="search"
                                className="input ps-9!"
                                aria-label={t('pages:dns.filterRecords')}
                                placeholder={t('pages:dns.filterRecords')}
                                value={recordFilter}
                                onChange={(e) => setRecordFilter(e.target.value)}
                              />
                            </div>
                            <div className="mt-3 overflow-x-auto">
                              <table className="w-full text-sm text-start">
                                <thead className="border-b border-border text-muted-foreground">
                                  <tr>
                                    <th className="py-2 pe-4">{t('pages:dns.type')}</th>
                                    <th className="py-2 pe-4">{t('pages:dns.name')}</th>
                                    <th className="py-2 pe-4">{t('pages:dns.value')}</th>
                                    {showPriority && <th className="py-2 pe-4">{t('pages:dns.priority')}</th>}
                                    <th className="py-2 pe-4">{t('pages:dns.ttl')}</th>
                                    <th></th>
                                  </tr>
                                </thead>
                                <tbody>
                                  {shownRecords.map((record) => (
                                    <tr key={record.id} className="border-b border-border last:border-0 hover:bg-muted/50">
                                      <td className="py-2 pe-4"><Badge size="sm" className="min-w-14">{record.type}</Badge></td>
                                      <td className="whitespace-nowrap py-2 pe-4"><RecordName name={record.name} zone={zone} /></td>
                                      <td className="min-w-48 py-2 pe-4 font-mono text-xs"><div className="line-clamp-2 break-all" title={record.content}>{record.content}</div></td>
                                      {showPriority && <td className="py-2 pe-4">{record.priority ?? ''}</td>}
                                      <td className="py-2 pe-4">{record.ttl ?? ''}</td>
                                      <td className="whitespace-nowrap py-2 text-end">
                                        <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openRecord(record)} />
                                        <IconButton size="md" variant="danger" icon={Trash2} aria-label={t('common:actions.delete')} onClick={() => removeRecord(record)} />
                                      </td>
                                    </tr>
                                  ))}
                                  {shownRecords.length === 0 && (
                                    <tr><td colSpan={showPriority ? 6 : 5} className="py-6 text-center text-muted-foreground">{t('pages:dns.noMatchingRecords')}</td></tr>
                                  )}
                                </tbody>
                              </table>
                            </div>
                          </>
                        )}
                      </>
                    )}
                  </section>
                )}
              </div>
            )}
          </div>
        )}
      </div>

      <Modal open={accountOpen} onClose={() => setAccountOpen(false)} title={t('pages:dns.addAccount')}>
        <DnsAccountForm
          providers={providers}
          client={client}
          onSaved={async (account) => {
            setAccountOpen(false)
            await accountSaved(account)
          }}
          onCancel={() => setAccountOpen(false)}
        />
      </Modal>

      <Modal open={!!editingAccount} onClose={() => setEditingAccount(null)} title={t('pages:dns.editAccount')}>
        {editingAccount && (
          <DnsAccountForm
            providers={providers}
            client={client}
            accountId={editingAccount.id}
            initialName={editingAccount.name}
            initialProvider={editingAccount.provider}
            onSaved={async (account) => {
              setEditingAccount(null)
              await accountSaved(account)
            }}
            onCancel={() => setEditingAccount(null)}
          />
        )}
      </Modal>

      <Modal open={recordOpen} onClose={() => setRecordOpen(false)} title={editingRecord ? t('pages:dns.editRecord') : t('pages:dns.addRecord')}>
        <form onSubmit={saveRecord} className="space-y-4">
          <div className="grid gap-4 sm:grid-cols-[8rem_1fr]">
            <div>
              <label className="label" htmlFor="dns-record-type">{t('pages:dns.type')}</label>
              <select id="dns-record-type" className="input" value={recordForm.type} onChange={(e) => setRecordForm({ ...recordForm, type: e.target.value })}>
                {(RECORD_TYPES.includes(recordForm.type) ? RECORD_TYPES : [...RECORD_TYPES, recordForm.type]).map((type) => <option key={type} value={type}>{type}</option>)}
              </select>
            </div>
            <div>
              <label className="label" htmlFor="dns-record-name">{t('pages:dns.name')}</label>
              <input id="dns-record-name" className="input" value={recordForm.name} onChange={(e) => setRecordForm({ ...recordForm, name: e.target.value })} placeholder={`www.${zone}`} aria-describedby="dns-record-name-help" required />
              <p id="dns-record-name-help" className="mt-1 text-xs text-muted-foreground">{t('pages:dns.recordNameHelp', { zone })}</p>
            </div>
          </div>
          <div>
            <label className="label" htmlFor="dns-record-value">{t('pages:dns.value')}</label>
            <div className="flex gap-2">
              <input id="dns-record-value" className="input" value={recordForm.content} onChange={(e) => setRecordForm({ ...recordForm, content: e.target.value })} placeholder={VALUE_EXAMPLES[recordForm.type]} required />
              {(recordForm.type === 'A' || recordForm.type === 'AAAA') && (
                <button type="button" className="btn-secondary whitespace-nowrap" onClick={fillRecordIp}>{t('pages:dns.getPublicIp')}</button>
              )}
            </div>
          </div>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <label className="label" htmlFor="dns-record-ttl">{t('pages:dns.ttlSeconds')}</label>
              <input id="dns-record-ttl" className="input" inputMode="numeric" value={recordForm.ttl} onChange={(e) => setRecordForm({ ...recordForm, ttl: e.target.value })} placeholder={t('pages:dns.ttlDefault')} />
            </div>
            {PRIORITY_TYPES.includes(recordForm.type) && (
              <div>
                <label className="label" htmlFor="dns-record-priority">{t('pages:dns.priority')}</label>
                <input id="dns-record-priority" className="input" inputMode="numeric" value={recordForm.priority} onChange={(e) => setRecordForm({ ...recordForm, priority: e.target.value })} placeholder="10" />
              </div>
            )}
          </div>
          {recordError && <Banner ok={false}>{recordError}</Banner>}
          <div className="flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => setRecordOpen(false)}>{t('common:actions.cancel')}</button>
            <button type="submit" className="btn-primary">{t('pages:dns.saveRecord')}</button>
          </div>
        </form>
      </Modal>
    </div>
  )
}
