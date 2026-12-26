import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Globe, Pencil, Plus, Trash2 } from 'lucide-react'
import { certificates, dns, getErrorDetail } from '../services/api'
import DnsAccountForm, { type DnsProviderMeta } from '../components/DnsAccountForm'
import Modal from '../components/Modal'
import { IconButton } from '../components/ui'

const RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SRV', 'CAA']

export default function DnsPage() {
  const { t } = useTranslation(['pages', 'common'])
  const [accounts, setAccounts] = useState<any[]>([])
  const [providers, setProviders] = useState<DnsProviderMeta[]>([])
  const [client, setClient] = useState<'acme.sh' | 'certbot'>('acme.sh')
  const [selectedId, setSelectedId] = useState<number | null>(null)
  const [zones, setZones] = useState<{ name: string }[]>([])
  const [zone, setZone] = useState('')
  const [domainDraft, setDomainDraft] = useState('')
  const zoneRef = useRef('')
  const [records, setRecords] = useState<any[]>([])
  const [accountOpen, setAccountOpen] = useState(false)
  const [editingAccount, setEditingAccount] = useState<any>(null)
  const [recordOpen, setRecordOpen] = useState(false)
  const [editingRecord, setEditingRecord] = useState<any>(null)
  const [recordForm, setRecordForm] = useState({ type: 'A', name: '', content: '', ttl: '', priority: '' })
  const [error, setError] = useState('')
  const [status, setStatus] = useState('')

  const selected = accounts.find((a) => a.id === selectedId)
  const selectedProvider = providers.find((p) => p.id === selected?.provider)

  const reloadAccounts = async () => {
    const res = await dns.listAccounts()
    setAccounts(res.data || [])
    if (!selectedId && res.data?.[0]) setSelectedId(res.data[0].id)
  }

  useEffect(() => {
    certificates.dnsProviders().then((res: any) => {
      setProviders(res.data.providers || [])
      setClient(res.data.client)
    }).catch(() => undefined)
    reloadAccounts().catch((err) => setError(getErrorDetail(err, t('pages:dns.errors.failedToLoad'))))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Drop the zone together with the account, or the new account is asked for the old one's zone.
  const selectAccount = (id: number) => {
    if (id === selectedId) return
    zoneRef.current = ''
    setZone('')
    setSelectedId(id)
  }

  useEffect(() => {
    if (!selectedId) {
      setZones([])
      zoneRef.current = ''
      setZone('')
      setRecords([])
      setDomainDraft('')
      return
    }
    let cancelled = false
    setError('')
    setDomainDraft('')
    zoneRef.current = ''
    setZone('')
    setZones([])
    setRecords([])
    dns.listZones(selectedId)
      .then((res) => {
        if (cancelled) return
        const listed = res.data || []
        setZones((prev) => {
          const listedNames = new Set(listed.map((item: { name: string }) => item.name))
          return [...listed, ...prev.filter((item) => !listedNames.has(item.name))]
        })
        setZone((current) => {
          const next = current || listed[0]?.name || ''
          zoneRef.current = next
          return next
        })
      })
      .catch((err) => {
        if (cancelled || zoneRef.current) return
        setError(getErrorDetail(err, t('pages:dns.errors.failedToLoadZones')))
      })
    return () => {
      cancelled = true
    }
  }, [selectedId, t])

  const activeZone = zone

  const addDomain = (e: React.FormEvent) => {
    e.preventDefault()
    const name = domainDraft.trim().replace(/\.$/, '').toLowerCase()
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$/.test(name)) {
      setError(t('pages:dns.errors.domainInvalid'))
      return
    }
    setError('')
    setZones((prev) => (prev.some((item) => item.name === name) ? prev : [...prev, { name }]))
    zoneRef.current = name
    setZone(name)
    setDomainDraft('')
  }

  useEffect(() => {
    setRecords([])
    if (!selectedId || !activeZone) return
    let cancelled = false
    dns.listRecords(selectedId, activeZone)
      .then((res) => {
        if (cancelled) return
        setRecords(res.data || [])
        setError('')
      })
      .catch((err) => {
        if (!cancelled) setError(getErrorDetail(err, t('pages:dns.errors.failedToLoadRecords')))
      })
    return () => {
      cancelled = true
    }
  }, [selectedId, activeZone, t])

  const fillRecordIp = async () => {
    const res = await dns.publicIp()
    const ip = recordForm.type === 'AAAA' ? (res.data?.ipv6 || res.data?.ipv4) : (res.data?.ipv4 || res.data?.ipv6)
    if (ip) setRecordForm((prev) => ({ ...prev, content: ip }))
  }

  const saveRecord = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selectedId || !activeZone) return
    const payload: Record<string, unknown> = {
      type: recordForm.type,
      name: recordForm.name,
      content: recordForm.content,
    }
    if (recordForm.ttl) payload.ttl = Number(recordForm.ttl)
    if (recordForm.priority) payload.priority = Number(recordForm.priority)
    try {
      if (editingRecord) await dns.updateRecord(selectedId, activeZone, editingRecord.id, payload)
      else await dns.createRecord(selectedId, activeZone, payload)
      setRecordOpen(false)
      const res = await dns.listRecords(selectedId, activeZone)
      setRecords(res.data || [])
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToSaveRecord')))
    }
  }

  const removeRecord = async (record: any) => {
    if (!selectedId || !activeZone) return
    const destructive = record.type === 'NS' || record.type === 'SOA'
    const message = destructive
      ? t('pages:dns.confirmDeleteProtected', { type: record.type, name: record.name })
      : t('pages:dns.confirmDelete', { type: record.type, name: record.name })
    if (!window.confirm(message)) return
    try {
      await dns.deleteRecord(selectedId, activeZone, record.id, destructive)
      setRecords((prev) => prev.filter((r) => r.id !== record.id))
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToDeleteRecord')))
    }
  }

  const testSelected = async () => {
    if (!selectedId) return
    try {
      const res = await dns.testAccount(selectedId)
      setStatus(res.data.detail)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToTest')))
    }
  }

  const deleteSelected = async () => {
    if (!selected) return
    if (!window.confirm(t('pages:dns.confirmDeleteAccount', { name: selected.name }))) return
    try {
      await dns.deleteAccount(selected.id)
      setSelectedId(null)
      await reloadAccounts()
    } catch (err) {
      setError(getErrorDetail(err, t('pages:dns.errors.failedToDeleteAccount')))
    }
  }

  const zoneOptions = useMemo(() => zones.map((z) => z.name), [zones])

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-semibold flex items-center gap-2"><Globe size={22} />{t('pages:dns.title')}</h1>
        <button className="btn btn-primary" onClick={() => setAccountOpen(true)}>{t('pages:dns.addAccount')}</button>
      </div>
      <p className="text-sm text-muted-foreground">{t('pages:dns.intro')}</p>
      {error && <p className="text-sm text-red-400">{error}</p>}
      {status && <p className="text-sm text-muted-foreground">{status}</p>}

      <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
        <div className="card p-3 space-y-2">
          <h2 className="font-semibold">{t('pages:dns.accounts')}</h2>
          {accounts.length === 0 && <p className="text-sm text-muted-foreground">{t('pages:dns.noAccounts')}</p>}
          {accounts.map((account) => (
            <button
              key={account.id}
              className={`w-full text-left px-2 py-2 rounded ${selectedId === account.id ? 'bg-primary/10' : 'hover:bg-muted'}`}
              onClick={() => selectAccount(account.id)}
            >
              <div className="font-medium">{account.name}</div>
              <div className="text-xs text-muted-foreground">{account.provider}</div>
            </button>
          ))}
        </div>

        <div className="space-y-4">
          {selected && (
            <div className="card p-4 space-y-3">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="font-semibold">{selected.name}</h2>
                  <p className="text-sm text-muted-foreground">{selected.provider}</p>
                </div>
                <div className="flex gap-2">
                  <button className="btn btn-secondary" onClick={testSelected}>{t('pages:dns.testAccount')}</button>
                  <IconButton icon={Pencil} aria-label={t('pages:dns.editAccount')} onClick={() => setEditingAccount(selected)} />
                  <IconButton icon={Trash2} aria-label={t('common:actions.delete')} onClick={deleteSelected} />
                </div>
              </div>
              {selectedProvider?.record_note && <p className="text-xs text-muted-foreground">{selectedProvider.record_note}</p>}
              {selected.record_management_error && <p className="text-sm text-amber-400">{selected.record_management_error}</p>}
              <div className="flex gap-2 items-end">
                <div className="flex-1">
                  <label className="label">{t('pages:dns.zone')}</label>
                  {zoneOptions.length > 0 ? (
                    <select className="input" value={zone} onChange={(e) => {
                      zoneRef.current = e.target.value
                      setZone(e.target.value)
                    }}>
                      {zoneOptions.map((name) => <option key={name} value={name}>{name}</option>)}
                    </select>
                  ) : (
                    <p className="text-sm text-muted-foreground">{t('pages:dns.noZones')}</p>
                  )}
                </div>
                <button className="btn btn-primary" disabled={!selected.record_management || !activeZone} onClick={() => {
                  setEditingRecord(null)
                  setRecordForm({ type: 'A', name: '', content: '', ttl: '', priority: '' })
                  setRecordOpen(true)
                }}>
                  <Plus size={16} /> {t('pages:dns.addRecord')}
                </button>
              </div>
              <form className="flex gap-2 items-end" onSubmit={addDomain}>
                <div className="flex-1">
                  <label className="label" htmlFor="dns-add-domain">{t('pages:dns.addDomain')}</label>
                  <input
                    id="dns-add-domain"
                    className="input"
                    value={domainDraft}
                    onChange={(e) => setDomainDraft(e.target.value)}
                    placeholder="example.com"
                    disabled={!selected.record_management}
                  />
                </div>
                <button className="btn btn-secondary" type="submit" disabled={!selected.record_management || !domainDraft.trim()}>
                  <Plus size={16} /> {t('pages:dns.addDomain')}
                </button>
              </form>
              <p className="text-xs text-muted-foreground">{t('pages:dns.addDomainHelp')}</p>
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-muted-foreground">
                    <th className="py-1">{t('pages:dns.type')}</th>
                    <th>{t('pages:dns.name')}</th>
                    <th>{t('pages:dns.value')}</th>
                    <th>{t('pages:dns.ttl')}</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {records.map((record) => (
                    <tr key={record.id} className="border-t border-border">
                      <td className="py-1">{record.type}</td>
                      <td>{record.name}</td>
                      <td className="font-mono text-xs">{record.content}</td>
                      <td>{record.ttl ?? ''}</td>
                      <td className="text-right">
                        <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => {
                          setEditingRecord(record)
                          setRecordForm({
                            type: record.type, name: record.name, content: record.content,
                            ttl: record.ttl ? String(record.ttl) : '', priority: record.priority ? String(record.priority) : '',
                          })
                          setRecordOpen(true)
                        }} />
                        <IconButton icon={Trash2} aria-label={t('common:actions.delete')} onClick={() => removeRecord(record)} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>

      <Modal open={accountOpen} onClose={() => setAccountOpen(false)} title={t('pages:dns.addAccount')}>
        <DnsAccountForm
          providers={providers}
          client={client}
          onSaved={async (account) => {
            setAccountOpen(false)
            await reloadAccounts()
            selectAccount(account.id)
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
              await reloadAccounts()
              selectAccount(account.id)
            }}
            onCancel={() => setEditingAccount(null)}
          />
        )}
      </Modal>

      <Modal open={recordOpen} onClose={() => setRecordOpen(false)} title={editingRecord ? t('pages:dns.editRecord') : t('pages:dns.addRecord')}>
        <form onSubmit={saveRecord} className="space-y-3">
          <div>
            <label className="label">{t('pages:dns.type')}</label>
            <select className="input" value={recordForm.type} onChange={(e) => setRecordForm({ ...recordForm, type: e.target.value })}>
              {RECORD_TYPES.map((type) => <option key={type} value={type}>{type}</option>)}
            </select>
          </div>
          <div>
            <label className="label">{t('pages:dns.name')}</label>
            <input className="input" value={recordForm.name} onChange={(e) => setRecordForm({ ...recordForm, name: e.target.value })} required />
          </div>
          <div>
            <label className="label">{t('pages:dns.value')}</label>
            <div className="flex gap-2">
              <input className="input" value={recordForm.content} onChange={(e) => setRecordForm({ ...recordForm, content: e.target.value })} required />
              {(recordForm.type === 'A' || recordForm.type === 'AAAA') && (
                <button type="button" className="btn btn-secondary whitespace-nowrap" onClick={fillRecordIp}>{t('pages:dns.getPublicIp')}</button>
              )}
            </div>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div>
              <label className="label">{t('pages:dns.ttl')}</label>
              <input className="input" value={recordForm.ttl} onChange={(e) => setRecordForm({ ...recordForm, ttl: e.target.value })} />
            </div>
            <div>
              <label className="label">{t('pages:dns.priority')}</label>
              <input className="input" value={recordForm.priority} onChange={(e) => setRecordForm({ ...recordForm, priority: e.target.value })} />
            </div>
          </div>
          <button type="submit" className="btn btn-primary">{t('pages:dns.saveRecord')}</button>
        </form>
      </Modal>
    </div>
  )
}
