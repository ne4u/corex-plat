import React, { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ListFilter, Pencil, Trash2, RefreshCw, Eye, Network, Hash, Globe2, Fingerprint, FileCode, Rss, Library, AlertTriangle, ExternalLink } from 'lucide-react'
import { securityLists, getErrorDetail } from '../services/api'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import CountrySelect from '../components/CountrySelect'
import { Badge, IconButton, Tabs } from '../components/ui'
import { useDateTime } from '../contexts/DateTimeContext'

type ListKind = 'network' | 'asn' | 'geo' | 'ja4' | 'pattern'

interface ListRow {
  id: number
  name: string
  description?: string | null
  entry_count: number
  created_at: string
  updated_at: string
}

interface EntryRow {
  id: number
  list_id: number
  value: string
  note?: string | null
  created_at: string
}

interface FeedRow {
  id: number
  name: string
  list_type: 'network' | 'asn' | 'ja4'
  url: string
  update_interval_hours: number
  description?: string | null
  enabled: boolean
  auto_apply: boolean
  target_list_id: number
  last_updated_at?: string | null
  last_error?: string | null
  last_entry_count?: number | null
  catalog_id?: string | null
  last_attempt_at?: string | null
  next_attempt_at?: string | null
  consecutive_failures?: number
  created_at: string
  updated_at: string
}

type StarterAction = 'none' | 'score' | 'challenge' | 'block' | 'allow'

interface CatalogEntry {
  id: string
  name: string
  category: string
  description: string
  list_type: 'network' | 'asn' | 'ja4'
  source: 'url' | 'builtin'
  urls: string[]
  default_interval_hours: number
  license: string
  terms_url?: string | null
  attribution: string
  recommended_use: StarterAction
  allowed_actions: StarterAction[]
  caution?: string | null
  list_name: string
  starter_expression: string
  subscription: {
    feed_id: number
    enabled: boolean
    target_list_id: number
    last_updated_at?: string | null
    last_entry_count?: number | null
    last_error?: string | null
    outdated: boolean
  } | null
}

interface CatalogResponse {
  version: number
  categories: Record<string, string>
  entries: CatalogEntry[]
  orphaned: { feed_id: number; catalog_id: string; name: string }[]
  risk_scoring_inactive_reason?: 'fingerprinting_off' | 'ruleset_disabled' | null
}

type TabId = ListKind | 'feeds' | 'catalog'

const apiFor = (kind: ListKind) => securityLists[kind]

const actionBadgeVariant: Record<StarterAction, 'default' | 'success' | 'warning' | 'error' | 'info'> = {
  none: 'default',
  score: 'info',
  challenge: 'warning',
  block: 'error',
  allow: 'success',
}

export default function SecurityLists() {
  const { t } = useTranslation(['pages', 'common'])
  const [tab, setTab] = useState<TabId>('network')
  const { items: networkLists, reload: rNet } = useApiList<ListRow>(securityLists.network.list)
  const { items: asnLists, reload: rAsn } = useApiList<ListRow>(securityLists.asn.list)
  const { items: geoLists, reload: rGeo } = useApiList<ListRow>(securityLists.geo.list)
  const { items: ja4Lists, reload: rJa4 } = useApiList<ListRow>(securityLists.ja4.list)
  const { items: patternLists, reload: rPat } = useApiList<ListRow>(securityLists.pattern.list)
  const { items: feeds, reload: rFeeds } = useApiList<FeedRow>(securityLists.feeds.list)

  const reloadLists = () => { rNet(); rAsn(); rGeo(); rJa4(); rPat() }

  return (
    <div className="space-y-4">
      <div className="flex items-center gap-2">
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <ListFilter className="h-5 w-5 text-primary" /> {t('pages:securityLists.title')}
        </h2>
      </div>
      <Tabs
        tabs={[
          { id: 'network', label: t('pages:securityLists.tabs.network'), icon: Network },
          { id: 'asn', label: t('pages:securityLists.tabs.asn'), icon: Hash },
          { id: 'geo', label: t('pages:securityLists.tabs.geo'), icon: Globe2 },
          { id: 'ja4', label: t('pages:securityLists.tabs.ja4'), icon: Fingerprint },
          { id: 'pattern', label: t('pages:securityLists.tabs.pattern'), icon: FileCode },
          { id: 'feeds', label: t('pages:securityLists.tabs.feeds'), icon: Rss },
          { id: 'catalog', label: t('pages:securityLists.tabs.catalog'), icon: Library },
        ]}
        active={tab}
        onChange={(id) => setTab(id as TabId)}
      />

      {tab === 'catalog' ? (
        <CatalogTab onChanged={() => { rFeeds(); reloadLists() }} onManage={() => setTab('feeds')} />
      ) : tab === 'feeds' ? (
        <FeedsTab feeds={feeds} reload={rFeeds} networkLists={networkLists} asnLists={asnLists} ja4Lists={ja4Lists} reloadLists={reloadLists} />
      ) : (
        <ListTab key={tab} kind={tab as ListKind} lists={tab === 'network' ? networkLists : tab === 'asn' ? asnLists : tab === 'geo' ? geoLists : tab === 'ja4' ? ja4Lists : patternLists} reload={reloadLists} />
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// List tab (Network / ASN / GeoIP)
// ---------------------------------------------------------------------------

function ListTab({ kind, lists, reload }: { kind: ListKind; lists: ListRow[]; reload: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const api = apiFor(kind)
  const [selected, setSelected] = useState<ListRow | null>(null)
  const [entries, setEntries] = useState<EntryRow[]>([])
  const [entriesLoading, setEntriesLoading] = useState(false)
  const [listOpen, setListOpen] = useState(false)
  const [listEditing, setListEditing] = useState<number | null>(null)
  const [listForm, setListForm] = useState({ name: '', description: '' })
  const [entryOpen, setEntryOpen] = useState(false)
  const [entryEditing, setEntryEditing] = useState<number | null>(null)
  const [entryForm, setEntryForm] = useState({ value: '', note: '' })
  const [error, setError] = useState('')

  const [countryOptions, setCountryOptions] = useState<{ code: string; name: string }[]>([])
  const [countryOptionsLoading, setCountryOptionsLoading] = useState(false)
  const countryNameMap = useMemo(() => {
    const map: Record<string, string> = {}
    for (const o of countryOptions) map[o.code] = o.name
    return map
  }, [countryOptions])

  useEffect(() => {
    if (kind !== 'geo') return
    setCountryOptionsLoading(true)
    securityLists.geo.countries()
      .then(r => setCountryOptions(r.data))
      .catch(() => setCountryOptions([]))
      .finally(() => setCountryOptionsLoading(false))
  }, [kind])

  const openEntries = async (l: ListRow) => {
    setSelected(l)
    setEntriesLoading(true)
    try {
      const r = await api.entries.list(l.id)
      setEntries(r.data)
    } catch (e) {
      setEntries([])
    } finally {
      setEntriesLoading(false)
    }
  }

  const openAddList = () => { setListEditing(null); setListForm({ name: '', description: '' }); setListOpen(true) }
  const openEditList = (l: ListRow) => { setListEditing(l.id); setListForm({ name: l.name, description: l.description || '' }); setListOpen(true) }

  const submitList = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    try {
      if (listEditing) await api.update(listEditing, listForm)
      else await api.create(listForm)
      setListOpen(false)
      reload()
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const deleteList = async (l: ListRow) => {
    if (!window.confirm(t('pages:securityLists.confirmDeleteList', { name: l.name }))) return
    try {
      await api.remove(l.id)
      if (selected?.id === l.id) setSelected(null)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const openAddEntry = () => { setEntryEditing(null); setEntryForm({ value: '', note: '' }); setEntryOpen(true) }
  const openEditEntry = (en: EntryRow) => { setEntryEditing(en.id); setEntryForm({ value: en.value, note: en.note || '' }); setEntryOpen(true) }

  const submitEntry = async (e: React.FormEvent) => {
    e.preventDefault()
    if (!selected) return
    setError('')
    try {
      if (entryEditing) await api.entries.update(selected.id, entryEditing, entryForm)
      else await api.entries.create(selected.id, entryForm)
      setEntryOpen(false)
      const r = await api.entries.list(selected.id)
      setEntries(r.data)
      reload()
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const deleteEntry = async (en: EntryRow) => {
    if (!selected) return
    if (!window.confirm(t('pages:securityLists.confirmDeleteEntry', { value: en.value }))) return
    try {
      await api.entries.remove(selected.id, en.id)
      const r = await api.entries.list(selected.id)
      setEntries(r.data)
      reload()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      {/* Lists panel */}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <div className="flex items-center justify-between p-4 border-b border-border">
          <h3 className="font-semibold">{t('pages:securityLists.listsTitle', { name: kind === 'network' ? t('pages:securityLists.tabs.network') : kind === 'asn' ? t('pages:securityLists.tabs.asn') : kind === 'geo' ? t('pages:securityLists.tabs.geo') : kind === 'ja4' ? t('pages:securityLists.tabs.ja4') : t('pages:securityLists.tabs.pattern') })}</h3>
          <button onClick={openAddList} className="btn-primary">{t('pages:securityLists.addList')}</button>
        </div>
        {kind === 'ja4' && (
          <p className="px-4 pt-3 text-xs text-muted-foreground">{t('pages:securityLists.ja4Hint')}</p>
        )}
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr><th className="p-2">{t('pages:securityLists.tableHeaders.name')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.description')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.entries')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.lastUpdated')}</th><th className="p-2"></th></tr>
          </thead>
          <tbody>
            {lists.map(l => (
              <tr key={l.id} className={`border-b border-border last:border-0 cursor-pointer hover:bg-muted/40 ${selected?.id === l.id ? 'bg-muted/60' : ''}`} onClick={() => openEntries(l)}>
                <td className="p-2">{l.name}</td>
                <td className="p-2 text-muted-foreground">{l.description || '-'}</td>
                <td className="p-2">{l.entry_count}</td>
                <td className="p-2 text-xs text-muted-foreground">{l.updated_at ? formatDateTime(l.updated_at) : '-'}</td>
                <td className="p-2 space-x-1" onClick={e => e.stopPropagation()}>
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEditList(l)} />
                  <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => deleteList(l)} />
                </td>
              </tr>
            ))}
            {lists.length === 0 && <tr><td className="p-4 text-muted-foreground" colSpan={5}>{t('pages:securityLists.noListsYet')}</td></tr>}
          </tbody>
        </table>
      </div>

      {/* Entries panel */}
      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <div className="flex items-center justify-between p-4 border-b border-border">
          <h3 className="font-semibold">{selected ? t('pages:securityLists.feeds.entriesTitle', { name: selected.name }) : t('pages:securityLists.selectList')}</h3>
          {selected && <button onClick={openAddEntry} className="btn-primary">{t('pages:securityLists.addEntry')}</button>}
        </div>
        {!selected ? (
          <div className="p-4 text-muted-foreground">{t('pages:securityLists.selectListToView')}</div>
        ) : entriesLoading ? (
          <div className="p-4 text-muted-foreground">{t('pages:securityLists.loading')}</div>
        ) : (
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border">
              <tr><th className="p-2">{t('pages:securityLists.valueLabels.' + kind)}</th><th className="p-2">{t('pages:securityLists.tableHeaders.note')}</th><th className="p-2"></th></tr>
            </thead>
            <tbody>
              {entries.map(en => {
                const display = kind === 'geo' && countryNameMap[en.value]
                  ? `${countryNameMap[en.value]} (${en.value})`
                  : en.value
                return (
                  <tr key={en.id} className="border-b border-border last:border-0">
                    <td className="p-2 font-mono">{display}</td>
                    <td className="p-2 text-muted-foreground">{en.note || '-'}</td>
                    <td className="p-2 space-x-1">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEditEntry(en)} />
                      <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => deleteEntry(en)} />
                    </td>
                  </tr>
                )
              })}
              {entries.length === 0 && <tr><td className="p-4 text-muted-foreground" colSpan={3}>{t('pages:securityLists.noEntriesYet')}</td></tr>}
            </tbody>
          </table>
        )}
      </div>

      {/* List modal */}
      <Modal open={listOpen} onClose={() => setListOpen(false)} title={listEditing ? t('pages:securityLists.listModal.editTitle') : t('pages:securityLists.listModal.addTitle')}>
        <form onSubmit={submitList} className="space-y-3">
          {error && <div className="text-red-400 text-sm">{error}</div>}
          <div><label className="label">{t('pages:securityLists.listModal.name')}</label><input className="input" value={listForm.name} onChange={e => setListForm({ ...listForm, name: e.target.value })} required /></div>
          <div><label className="label">{t('pages:securityLists.listModal.description')}</label><input className="input" value={listForm.description} onChange={e => setListForm({ ...listForm, description: e.target.value })} /></div>
          <button className="btn-primary w-full">{t('pages:securityLists.listModal.save')}</button>
        </form>
      </Modal>

      {/* Entry modal */}
      <Modal open={entryOpen} onClose={() => setEntryOpen(false)} title={entryEditing ? t('pages:securityLists.entryModal.editTitle') : t('pages:securityLists.entryModal.addTitle')}>
        <form onSubmit={submitEntry} className="space-y-3">
          {error && <div className="text-red-400 text-sm">{error}</div>}
          <div>
            <label className="label">{t('pages:securityLists.valueLabels.' + kind)}</label>
            {kind === 'geo' ? (
              <CountrySelect
                value={entryForm.value}
                onChange={code => setEntryForm({ ...entryForm, value: code })}
                options={countryOptions}
                loading={countryOptionsLoading}
                placeholder={t('pages:securityLists.entryModal.searchCountry')}
                required
              />
            ) : (
              <input className="input font-mono" value={entryForm.value} onChange={e => setEntryForm({ ...entryForm, value: e.target.value })} required />
            )}
          </div>
          <div><label className="label">{t('pages:securityLists.entryModal.note')}</label><input className="input" value={entryForm.note} onChange={e => setEntryForm({ ...entryForm, note: e.target.value })} /></div>
          <button className="btn-primary w-full">{t('pages:securityLists.entryModal.save')}</button>
        </form>
      </Modal>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Threat Feeds tab
// ---------------------------------------------------------------------------

function FeedsTab({ feeds, reload, networkLists, asnLists, ja4Lists, reloadLists }: {
  feeds: FeedRow[]
  reload: () => void
  networkLists: ListRow[]
  asnLists: ListRow[]
  ja4Lists: ListRow[]
  reloadLists: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [error, setError] = useState('')
  const [refreshing, setRefreshing] = useState<number | null>(null)
  const [viewFeed, setViewFeed] = useState<FeedRow | null>(null)
  const [viewEntries, setViewEntries] = useState<EntryRow[]>([])
  const [viewLoading, setViewLoading] = useState(false)
  const initialForm = {
    name: '',
    list_type: 'network' as 'network' | 'asn' | 'ja4',
    url: '',
    update_interval_hours: 24,
    description: '',
    enabled: true,
    auto_apply: true,
    target_list_id: '' as number | string,
  }
  const [form, setForm] = useState<any>(initialForm)

  const openAdd = () => { setEditing(null); setForm(initialForm); setOpen(true) }
  const openEdit = (f: FeedRow) => {
    setEditing(f.id)
    setForm({
      name: f.name,
      list_type: f.list_type,
      url: f.url,
      update_interval_hours: f.update_interval_hours,
      description: f.description || '',
      enabled: f.enabled,
      auto_apply: f.auto_apply,
      target_list_id: f.target_list_id,
      catalog_id: f.catalog_id || null,
    })
    setOpen(true)
  }

  const openView = async (f: FeedRow) => {
    setViewFeed(f)
    setViewEntries([])
    setViewLoading(true)
    try {
      const api = apiFor(f.list_type as ListKind)
      const r = await api.entries.list(f.target_list_id)
      setViewEntries(r.data)
    } catch {
      setViewEntries([])
    } finally {
      setViewLoading(false)
    }
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    const payload: any = {
      name: form.name,
      list_type: form.list_type,
      url: form.url,
      update_interval_hours: Number(form.update_interval_hours),
      description: form.description || null,
      enabled: form.enabled,
      auto_apply: form.auto_apply,
    }
    if (editing) {
      payload.target_list_id = form.target_list_id
    } else {
      payload.target_list_id = form.target_list_id === '' ? null : Number(form.target_list_id)
    }
    try {
      if (editing) await securityLists.feeds.update(editing, payload)
      else await securityLists.feeds.create(payload)
      setOpen(false)
      reload()
      reloadLists()
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const remove = async (f: FeedRow) => {
    const delList = window.confirm(`Delete feed "${f.name}"?\n\nClick OK to also delete the target list and its entries, or Cancel to keep the list.`)
    try {
      await securityLists.feeds.remove(f.id, delList)
      reload()
      reloadLists()
    } catch (err) {
      alert(getErrorDetail(err))
    }
  }

  const refreshNow = async (f: FeedRow) => {
    setRefreshing(f.id)
    try {
      await securityLists.feeds.refresh(f.id)
      reload()
      reloadLists()
    } catch (err) {
      alert(getErrorDetail(err))
    } finally {
      setRefreshing(null)
    }
  }

  const targetLists = form.list_type === 'network' ? networkLists : form.list_type === 'asn' ? asnLists : ja4Lists

  return (
    <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
      <div className="flex items-center justify-between p-4 border-b border-border">
        <h3 className="font-semibold">{t('pages:securityLists.feeds.title')}</h3>
        <button onClick={openAdd} className="btn-primary">{t('pages:securityLists.addFeed')}</button>
      </div>
      <table className="w-full text-sm text-start">
        <thead className="text-muted-foreground border-b border-border">
          <tr>
            <th className="p-2">{t('pages:securityLists.tableHeaders.name')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.type')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.url')}</th>
            <th className="p-2">{t('pages:securityLists.tableHeaders.intervalHours')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.enabled')}</th><th className="p-2">{t('pages:securityLists.feeds.autoApply')}</th>
            <th className="p-2">{t('pages:securityLists.tableHeaders.lastUpdated')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.entries')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.error')}</th><th className="p-2"></th>
          </tr>
        </thead>
        <tbody>
          {feeds.map(f => (
            <tr key={f.id} className="border-b border-border last:border-0">
              <td className="p-2">
                <div className="flex items-center gap-2">
                  <span>{f.name}</span>
                  {f.catalog_id && <Badge size="sm" variant="info">{t('pages:securityLists.catalog.managed')}</Badge>}
                </div>
              </td>
              <td className="p-2">{f.list_type}</td>
              <td className="p-2 max-w-xs truncate font-mono text-xs" title={f.url}>{f.url}</td>
              <td className="p-2">{f.update_interval_hours}</td>
              <td className="p-2">{f.enabled ? t('common:actions.yes') : t('common:actions.no')}</td>
              <td className="p-2">{f.auto_apply ? t('common:actions.yes') : t('common:actions.no')}</td>
              <td className="p-2 text-xs text-muted-foreground">
                {f.last_updated_at ? formatDateTime(f.last_updated_at) : '-'}
                {f.last_attempt_at && f.last_attempt_at !== f.last_updated_at && (
                  <div title={t('pages:securityLists.catalog.lastAttempt')}>{t('pages:securityLists.catalog.lastAttempt')}: {formatDateTime(f.last_attempt_at)}</div>
                )}
              </td>
              <td className="p-2">{f.last_entry_count ?? '-'}</td>
              <td className="p-2 max-w-xs text-xs text-red-400" title={f.last_error || ''}>
                <div className="truncate">{f.last_error || '-'}</div>
                {!!f.consecutive_failures && (
                  <div className="text-muted-foreground">
                    {t('pages:securityLists.catalog.failures', { n: f.consecutive_failures })}
                    {f.next_attempt_at && <> · {t('pages:securityLists.catalog.nextAttempt')}: {formatDateTime(f.next_attempt_at)}</>}
                  </div>
                )}
              </td>
              <td className="p-2 space-x-1 whitespace-nowrap">
                <IconButton icon={Eye} aria-label={t('common:actions.view')} onClick={() => openView(f)} />
                <IconButton icon={RefreshCw} aria-label={t('common:actions.refresh')} onClick={() => refreshNow(f)} disabled={refreshing === f.id} />
                <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEdit(f)} />
                <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(f)} />
              </td>
            </tr>
          ))}
          {feeds.length === 0 && <tr><td className="p-4 text-muted-foreground" colSpan={10}>{t('pages:securityLists.feeds.noFeedsYet')}</td></tr>}
        </tbody>
      </table>

      <Modal open={open} onClose={() => setOpen(false)} title={editing ? t('pages:securityLists.feeds.editTitle') : t('pages:securityLists.feeds.addTitle')}>
        <form onSubmit={submit} className="space-y-3">
          {error && <div className="text-red-400 text-sm">{error}</div>}
          <div className="grid grid-cols-2 gap-3">
            <div><label className="label">{t('pages:securityLists.feeds.name')}</label><input className="input" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} required /></div>
            <div>
              <label className="label">{t('pages:securityLists.feeds.listType')}</label>
              <select className="input" value={form.list_type} onChange={e => setForm({ ...form, list_type: e.target.value, target_list_id: '' })} disabled={!!editing}>
                <option value="network">{t('pages:securityLists.feeds.listTypeNetwork')}</option>
                <option value="asn">{t('pages:securityLists.feeds.listTypeAsn')}</option>
                <option value="ja4">{t('pages:securityLists.feeds.listTypeJa4')}</option>
              </select>
            </div>
            <div className="col-span-2">
              <label className="label">{t('pages:securityLists.feeds.url')}</label>
              <input className="input font-mono text-xs" value={form.url} onChange={e => setForm({ ...form, url: e.target.value })} required readOnly={!!form.catalog_id} />
              {form.catalog_id && <p className="text-xs text-muted-foreground mt-1">{t('pages:securityLists.catalog.readOnlySource')}</p>}
            </div>
            <div><label className="label">{t('pages:securityLists.feeds.updateInterval')}</label><input type="number" min="1" className="input" value={form.update_interval_hours} onChange={e => setForm({ ...form, update_interval_hours: e.target.value })} required /></div>
            <div>
              <label className="label">{t('pages:securityLists.feeds.targetList')}</label>
              <select className="input" value={form.target_list_id} onChange={e => setForm({ ...form, target_list_id: e.target.value })}>
                <option value="">{t('pages:securityLists.feeds.targetListCreateNew')}</option>
                {targetLists.map(l => <option key={l.id} value={l.id}>{l.name} ({t('pages:securityLists.feeds.entriesCount', { count: l.entry_count })})</option>)}
              </select>
            </div>
            <div className="col-span-2"><label className="label">{t('pages:securityLists.feeds.description')}</label><input className="input" value={form.description} onChange={e => setForm({ ...form, description: e.target.value })} /></div>
            <div className="col-span-2 flex items-center gap-2">
              <input type="checkbox" id="feed-enabled" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
              <label htmlFor="feed-enabled">{t('pages:securityLists.feeds.enabled')}</label>
            </div>
            <div className="col-span-2 flex items-center gap-2">
              <input type="checkbox" id="feed-auto-apply" checked={form.auto_apply} onChange={e => setForm({ ...form, auto_apply: e.target.checked })} />
              <label htmlFor="feed-auto-apply">{t('pages:securityLists.feeds.autoApply')}</label>
            </div>
          </div>
          <button className="btn-primary w-full">{t('pages:securityLists.feeds.save')}</button>
        </form>
      </Modal>

      <Modal open={!!viewFeed} onClose={() => setViewFeed(null)} title={viewFeed ? t('pages:securityLists.feeds.entriesTitle', { name: viewFeed.name }) : t('pages:securityLists.feeds.entriesTitleDefault')}>
        {viewLoading ? (
          <div className="text-muted-foreground">{t('pages:securityLists.loading')}</div>
        ) : viewEntries.length === 0 ? (
          <div className="text-muted-foreground">{t('pages:securityLists.feeds.noEntriesInList')}</div>
        ) : (
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border">
              <tr><th className="p-2">{viewFeed ? t('pages:securityLists.valueLabels.' + (viewFeed.list_type as ListKind)) : t('pages:securityLists.tableHeaders.value')}</th><th className="p-2">{t('pages:securityLists.tableHeaders.note')}</th></tr>
            </thead>
            <tbody>
              {viewEntries.map(en => (
                <tr key={en.id} className="border-b border-border last:border-0">
                  <td className="p-2 font-mono break-all">{en.value}</td>
                  <td className="p-2 text-muted-foreground">{en.note || '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Modal>
    </div>
  )
}

// ---------------------------------------------------------------------------
// Curated threat feed catalog tab
// ---------------------------------------------------------------------------

function CatalogTab({ onChanged, onManage }: { onChanged: () => void; onManage: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [data, setData] = useState<CatalogResponse | null>(null)
  const [loadError, setLoadError] = useState('')
  const [subscribing, setSubscribing] = useState<CatalogEntry | null>(null)
  const [form, setForm] = useState<{ interval_hours: number; auto_apply: boolean; starter_rule: StarterAction }>({
    interval_hours: 24,
    auto_apply: true,
    starter_rule: 'none',
  })
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState<{ kind: 'success' | 'warning'; text: string } | null>(null)

  const load = () => {
    securityLists.catalog.list()
      .then(r => { setData(r.data); setLoadError('') })
      .catch(err => setLoadError(getErrorDetail(err)))
  }
  useEffect(load, [])

  const grouped = useMemo(() => {
    const out: [string, CatalogEntry[]][] = []
    if (!data) return out
    for (const cat of Object.keys(data.categories)) {
      const items = data.entries.filter(e => e.category === cat)
      if (items.length) out.push([cat, items])
    }
    return out
  }, [data])

  const actionLabel = (a: StarterAction) => t(`pages:securityLists.catalog.actions.${a}`)

  const openSubscribe = (e: CatalogEntry) => {
    setError('')
    setForm({ interval_hours: e.default_interval_hours, auto_apply: true, starter_rule: 'none' })
    setSubscribing(e)
  }

  const submit = async (ev: React.FormEvent) => {
    ev.preventDefault()
    if (!subscribing) return
    setSubmitting(true)
    setError('')
    try {
      const r = await securityLists.catalog.subscribe(subscribing.id, {
        interval_hours: Number(form.interval_hours),
        auto_apply: form.auto_apply,
        starter_rule: form.starter_rule,
      })
      const { feed, refresh, starter_rule: starter } = r.data
      const warnings: string[] = []
      if (refresh && refresh.ok === false) warnings.push(t('pages:securityLists.catalog.refreshFailed', { error: refresh.error }))
      if (starter && starter.ok === false) warnings.push(t('pages:securityLists.catalog.starterFailed', { error: starter.error }))
      if (starter?.scoring_inactive) warnings.push(t(`pages:securityLists.catalog.scoringInactive.${starter.scoring_inactive}`))
      setNotice(warnings.length
        ? { kind: 'warning', text: warnings.join(' ') }
        : { kind: 'success', text: t('pages:securityLists.catalog.subscribed', { name: subscribing.name, n: feed.last_entry_count ?? 0 }) })
      setSubscribing(null)
      load()
      onChanged()
    } catch (err) {
      setError(getErrorDetail(err))
    } finally {
      setSubmitting(false)
    }
  }

  if (loadError) return <div className="rounded-lg border border-border bg-card p-6 text-red-400">{loadError}</div>
  if (!data) return <div className="rounded-lg border border-border bg-card p-6 text-muted-foreground">{t('pages:securityLists.loading')}</div>

  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-border bg-card p-4 text-sm text-muted-foreground">
        {t('pages:securityLists.catalog.intro')}
      </div>
      {notice && (
        <div className={`rounded-lg border p-3 text-sm ${notice.kind === 'success' ? 'border-green-700/50 text-green-400' : 'border-amber-700/50 text-amber-400'}`}>
          {notice.text}
        </div>
      )}
      {data.orphaned.length > 0 && (
        <div className="rounded-lg border border-amber-700/50 p-3 text-sm text-amber-400">
          {t('pages:securityLists.catalog.orphaned', { names: data.orphaned.map(o => o.name).join(', ') })}
        </div>
      )}
      {grouped.map(([cat, items]) => (
        <section key={cat} className="space-y-2">
          <h3 className="font-semibold">{t(`pages:securityLists.catalog.categories.${cat}`, { defaultValue: data.categories[cat] })}</h3>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
            {items.map(e => (
              <div key={e.id} data-testid={`catalog-entry-${e.id}`} className="rounded-lg border border-border bg-card p-4 shadow-sm flex flex-col gap-2">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="font-medium">{e.name}</div>
                    <div className="text-xs text-muted-foreground">{e.description}</div>
                  </div>
                  {e.subscription ? (
                    <button type="button" className="btn-secondary whitespace-nowrap" onClick={onManage}>{t('pages:securityLists.catalog.manage')}</button>
                  ) : (
                    <button type="button" className="btn-primary whitespace-nowrap" onClick={() => openSubscribe(e)}>{t('pages:securityLists.catalog.subscribe')}</button>
                  )}
                </div>
                <div className="flex flex-wrap gap-1">
                  <Badge size="sm">{t(`pages:securityLists.valueLabels.${e.list_type}`)}</Badge>
                  {e.source === 'builtin' && <Badge size="sm" variant="info">{t('pages:securityLists.catalog.bundled')}</Badge>}
                  <Badge size="sm" variant={actionBadgeVariant[e.recommended_use]}>
                    {t('pages:securityLists.catalog.recommended')}: {actionLabel(e.recommended_use)}
                  </Badge>
                  <Badge size="sm">{e.license}</Badge>
                  {e.subscription && (
                    <Badge size="sm" variant={e.subscription.last_error ? 'error' : 'success'}>
                      {t('pages:securityLists.catalog.subscribedBadge', { n: e.subscription.last_entry_count ?? 0 })}
                    </Badge>
                  )}
                  {e.subscription?.outdated && <Badge size="sm" variant="warning">{t('pages:securityLists.catalog.updatePending')}</Badge>}
                </div>
                {e.caution && (
                  <div className="flex items-start gap-1 text-xs text-amber-400">
                    <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" /> <span>{e.caution}</span>
                  </div>
                )}
                {e.subscription?.last_error && <div className="text-xs text-red-400 break-words">{e.subscription.last_error}</div>}
                <div className="text-xs text-muted-foreground flex flex-wrap gap-x-3 gap-y-1">
                  <span>{t('pages:securityLists.catalog.interval', { hours: e.default_interval_hours })}</span>
                  <span className="font-mono">{e.list_name}</span>
                  {e.subscription?.last_updated_at && <span>{t('pages:securityLists.tableHeaders.lastUpdated')}: {formatDateTime(e.subscription.last_updated_at)}</span>}
                  {e.terms_url ? (
                    <a href={e.terms_url} target="_blank" rel="noopener noreferrer" className="inline-flex items-center gap-1 hover:underline">
                      {e.attribution} <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : <span>{e.attribution}</span>}
                </div>
              </div>
            ))}
          </div>
        </section>
      ))}

      <Modal open={!!subscribing} onClose={() => setSubscribing(null)} title={subscribing ? t('pages:securityLists.catalog.subscribeTitle', { name: subscribing.name }) : ''}>
        {subscribing && (
          <form onSubmit={submit} className="space-y-3">
            {error && <div className="text-red-400 text-sm">{error}</div>}
            <p className="text-sm text-muted-foreground">{t('pages:securityLists.catalog.subscribeHelp', { list: subscribing.list_name })}</p>
            <div>
              <label className="label" htmlFor="catalog-interval">{t('pages:securityLists.feeds.updateInterval')}</label>
              <input id="catalog-interval" type="number" min={1} max={720} className="input" value={form.interval_hours}
                onChange={ev => setForm({ ...form, interval_hours: Number(ev.target.value) })} required />
            </div>
            <div className="flex items-center gap-2">
              <input type="checkbox" id="catalog-auto-apply" checked={form.auto_apply} onChange={ev => setForm({ ...form, auto_apply: ev.target.checked })} />
              <label htmlFor="catalog-auto-apply">{t('pages:securityLists.feeds.autoApply')}</label>
            </div>
            <div>
              <label className="label" htmlFor="catalog-starter">{t('pages:securityLists.catalog.starterRule')}</label>
              <select id="catalog-starter" className="input" value={form.starter_rule}
                onChange={ev => setForm({ ...form, starter_rule: ev.target.value as StarterAction })}>
                {subscribing.allowed_actions.map(a => (
                  <option key={a} value={a}>
                    {actionLabel(a)}{a === subscribing.recommended_use ? ` (${t('pages:securityLists.catalog.recommendedShort')})` : ''}
                  </option>
                ))}
              </select>
              <p className="text-xs text-muted-foreground mt-1">{t(`pages:securityLists.catalog.actionHelp.${form.starter_rule}`)}</p>
              {form.starter_rule !== 'none' && <code className="block mt-1 text-xs font-mono break-all">{subscribing.starter_expression}</code>}
              {form.starter_rule === 'score' && data.risk_scoring_inactive_reason && (
                <div className="flex items-start gap-1 mt-1 text-xs text-amber-400">
                  <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" />
                  <span>{t(`pages:securityLists.catalog.scoringInactive.${data.risk_scoring_inactive_reason}`)}</span>
                </div>
              )}
            </div>
            {subscribing.caution && (
              <div className="flex items-start gap-1 text-xs text-amber-400">
                <AlertTriangle className="h-3.5 w-3.5 mt-0.5 shrink-0" /> <span>{subscribing.caution}</span>
              </div>
            )}
            <button className="btn-primary w-full" disabled={submitting}>{t('pages:securityLists.catalog.subscribe')}</button>
          </form>
        )}
      </Modal>
    </div>
  )
}
