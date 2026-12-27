import React, { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Trash2, PcCase } from 'lucide-react'
import InfoTooltip from '../components/InfoTooltip'
import { backends, certificates, fcgiApps, getErrorDetail, cache } from '../services/api'
import useApiList from '../hooks/useApiList'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import Modal from '../components/Modal'
import { IconButton } from '../components/ui'
import LabelWithTooltip from '../components/LabelWithTooltip'
import OptionsEditor, { CorexOption } from '../components/OptionsEditor'
import HealthCheckActions from '../components/loadBalancing/HealthCheckActions'

const initialBackend = { name: '', mode: 'http', protocol: 'http', algorithm: 'roundrobin', sticky_sessions: false, cookie_name: '', balance_args: '', health_check_enabled: true, health_check_interval: 2000, health_check_uri: '/', health_check_method: 'GET', health_check_expect_status: '', health_check_expect_body: '', retries: 3, redispatch: false, timeout_queue: null, timeout_check: null, timeout_tunnel: null, http_reuse: null as any, fullconn: null, stick_table: false, stick_table_size: '1m', stick_table_expire: '30m', stick_table_type: 'ip', resolvers: '', host_header: '', restore_client_ip: false, client_ip_header: 'X-Forwarded-For', upstream_tls_enabled: false, upstream_tls_verify: 'none', upstream_tls_ca_certificate_id: null as number | null, upstream_tls_sni: '', upstream_tls_client_certificate_id: null as number | null, upstream_tls_ciphers: '', upstream_tls_alpn: '', fcgi_app_id: null as number | null, options: { compression_algorithm: 'none' } as any, haproxy_options: [] as CorexOption[] }
const initialServer = { name: '', address: '127.0.0.1', port: 80, weight: 100, maxconn: 1000, check: true, backup: false, inter: null, rise: null, fall: null, slowstart: null, maxqueue: null, ssl: false, verify: 'none', verifyhost: '', ca_certificate_id: null as number | null, client_certificate_id: null as number | null, ciphers: '', alpn: '', sni: '', check_ssl: false, check_sni: '', check_port: null, send_proxy: false, send_proxy_v2: false, resolve: false, init_addr: '', agent_check: false, agent_port: null, track: '', protocol: 'http' }

/** Align compression level/quality with Angie emitter bounds and defaults. */
function compressionLevelBounds(algo: string): { min: number; max: number; default: number; key: 'compression_level' | 'compression_quality' } | null {
  if (algo === 'zstd') return { min: 1, max: 19, default: 3, key: 'compression_level' }
  if (['gzip', 'deflate', 'raw-deflate'].includes(algo)) return { min: 1, max: 9, default: 3, key: 'compression_level' }
  if (algo === 'brotli') return { min: 0, max: 11, default: 5, key: 'compression_quality' }
  return null
}

function reconcileCompressionOptions(options: any): any {
  const opts = { ...(options || {}), compression_algorithm: options?.compression_algorithm || 'none' }
  const bounds = compressionLevelBounds(opts.compression_algorithm)
  if (!bounds) return opts
  const raw = opts[bounds.key]
  if (raw == null || raw === '') {
    opts[bounds.key] = bounds.default
  } else {
    const n = Number(raw)
    opts[bounds.key] = Number.isFinite(n) ? Math.max(bounds.min, Math.min(bounds.max, n)) : bounds.default
  }
  return opts
}

export default function Backends() {
  const { t } = useTranslation(['pages', 'common'])
  const confirmDelete = useConfirmedDelete()
  const { items, reload, loading } = useApiList(backends.list)
  const { items: fcgiAppList } = useApiList(fcgiApps.list)
  const { items: certList, loading: certsLoading } = useApiList(certificates.list)
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [form, setForm] = useState<any>(initialBackend)
  const [picked, setPicked] = useState<number[]>([])
  const selected = items.filter((b: any) => picked.includes(b.id))

  const [managerOpen, setManagerOpen] = useState(false)
  const [serverFormOpen, setServerFormOpen] = useState(false)
  const [serverEditing, setServerEditing] = useState<number | null>(null)
  const [serverForm, setServerForm] = useState<any>(initialServer)
  const [serverAdvancedOpen, setServerAdvancedOpen] = useState(false)
  const [activeBackend, setActiveBackend] = useState<any>(null)
  const [serverPoolId, setServerPoolId] = useState<number | null>(null)

  const isTcp = form.protocol === 'tcp'
  const upstreamTlsUnavailable = form.protocol === 'fastcgi' || Boolean(form.fcgi_app_id)
  const stickyMode = form.options?.sticky_mode || 'cookie'
  const cookieNameRequired = form.sticky_sessions && stickyMode === 'cookie'
  const setBackendOption = (key: string, value: any) => setForm({ ...form, options: { ...(form.options || {}), [key]: value } })
  const optionText = (key: string) => Array.isArray(form.options?.[key]) ? form.options[key].join('\n') : (form.options?.[key] || '')
  // A server that exists says itself which pool it is in; `activeBackend` can be the one looked at before.
  const serverPool = serverEditing
    ? items.find((b: any) => b.id === serverForm.backend_id)
    : activeBackend || items.find((b: any) => b.id === serverPoolId)
  const serverPoolIsTcp = (serverPool?.protocol || serverPool?.mode) === 'tcp'


  // Cache configs (for the read-only cache badge column)
  const [cacheConfigs, setCacheConfigs] = useState<Record<number, any>>({})
  useEffect(() => {
    cache.listConfigs()
      .then((r) => {
        const map: Record<number, any> = {}
        for (const cc of r.data) map[cc.backend_id] = cc
        setCacheConfigs(map)
      })
      .catch(() => {})
  }, [items])

  useEffect(() => {
    if (!activeBackend) return
    const updated = items.find((b: any) => b.id === activeBackend.id)
    if (updated) setActiveBackend(updated)
  }, [items, activeBackend])

  const resetBackend = () => setForm(initialBackend)
  const resetServer = () => setServerForm(initialServer)

  const openAdd = () => { setEditing(null); resetBackend(); setOpen(true) }
  const openEdit = (b: any) => {
    setEditing(b.id)
    setForm({
      ...initialBackend,
      ...b,
      options: reconcileCompressionOptions(b.options || {}),
      health_check_method: b.health_check_method || 'GET',
      retries: b.retries ?? 3,
      redispatch: b.redispatch ?? false,
      stick_table: b.stick_table ?? false,
      stick_table_size: b.stick_table_size || '1m',
      stick_table_expire: b.stick_table_expire || '30m',
      stick_table_type: b.stick_table_type || 'ip',
      host_header: b.host_header || '',
      restore_client_ip: b.restore_client_ip ?? false,
      client_ip_header: b.client_ip_header || 'X-Forwarded-For',
      fcgi_app_id: b.fcgi_app_id || null,
      haproxy_options: b.haproxy_options || [],
    })
    setOpen(true)
  }
  const setCompressionAlgorithm = (algorithm: string) => {
    setForm({
      ...form,
      options: reconcileCompressionOptions({ ...(form.options || {}), compression_algorithm: algorithm }),
    })
  }

  const submitBackend = async (e: React.FormEvent) => {
    e.preventDefault()
    if (cookieNameRequired && !form.cookie_name) {
      alert(t('pages:backends.errors.cookieNameRequiredSticky'))
      return
    }
    if (form.protocol === 'tcp' && form.sticky_sessions) {
      alert(t('pages:backends.errors.stickyNotSupportedTcp'))
      return
    }
    if (!upstreamTlsUnavailable && form.upstream_tls_enabled && form.upstream_tls_verify === 'required' && (!form.upstream_tls_ca_certificate_id || !form.upstream_tls_sni)) {
      alert(t('pages:backends.errors.upstreamTlsVerificationRequired'))
      return
    }
    const payload = { ...form, mode: form.protocol === 'tcp' ? 'tcp' : 'http' } as any
    if (upstreamTlsUnavailable) {
      payload.upstream_tls_enabled = false
      payload.upstream_tls_verify = 'none'
      payload.upstream_tls_ca_certificate_id = null
      payload.upstream_tls_sni = null
      payload.upstream_tls_client_certificate_id = null
      payload.upstream_tls_ciphers = null
      payload.upstream_tls_alpn = null
    }
    if (payload.protocol !== 'tcp') payload.upstream_tls_alpn = null
    if (!payload.http_reuse) payload.http_reuse = null
    for (const key of ['balance_args', 'redispatch', 'timeout_queue', 'fullconn', 'stick_table', 'stick_table_size', 'stick_table_expire', 'stick_table_type', 'resolvers']) {
      delete payload[key]
    }
    try {
      if (editing) await backends.update(editing, payload)
      else {
        const res = await backends.create(payload)
        setOpen(false)
        resetBackend()
        setEditing(null)
        await reload()
        const createdId = res.data?.id
        if (createdId) {
          setServerEditing(null)
          resetServer()
          setServerAdvancedOpen(false)
          setActiveBackend({ id: createdId, name: payload.name, protocol: payload.protocol, mode: payload.mode })
          setServerPoolId(createdId)
          setServerFormOpen(true)
        }
        return
      }
      setOpen(false)
      resetBackend()
      setEditing(null)
      reload()
    } catch (err) {
      alert(getErrorDetail(err, t('pages:backends.errors.failedToSaveBackend')))
    }
  }
  const openServerManager = (b: any) => { setActiveBackend(b); setManagerOpen(true) }
  const openAddServer = () => { setServerEditing(null); resetServer(); setServerAdvancedOpen(false); setServerFormOpen(true) }
  const openAddServerGlobal = () => { setServerEditing(null); resetServer(); setServerAdvancedOpen(false); setActiveBackend(null); setServerPoolId(items.length === 1 ? items[0].id : null); setServerFormOpen(true) }
  const openEditServer = (s: any) => { setServerEditing(s.id); setServerAdvancedOpen(false); setServerForm({ ...initialServer, ...s, ca_file: undefined, client_cert: undefined, check: s.check ?? true, backup: s.backup ?? false, ssl: s.ssl ?? false, check_ssl: s.check_ssl ?? false, verify: s.verify || 'none', protocol: s.protocol || 'http' }); setServerFormOpen(true) }

  const submitServer = async (e: React.FormEvent) => {
    e.preventDefault()
    const serverPayload = { ...serverForm }
    for (const key of ['ssl', 'verify', 'verifyhost', 'ciphers', 'alpn', 'sni', 'ca_certificate_id', 'client_certificate_id', 'maxqueue', 'init_addr', 'agent_check', 'agent_port', 'track', 'protocol']) {
      delete serverPayload[key]
    }
    if (!serverPoolIsTcp) {
      delete serverPayload.send_proxy
      delete serverPayload.send_proxy_v2
    }
    const poolId = activeBackend?.id || serverPoolId
    if (!serverEditing && !poolId) {
      alert(t('pages:backends.errors.poolRequired'))
      return
    }
    try {
      if (serverEditing) await backends.updateServer(serverEditing, serverPayload)
      else await backends.addServer(poolId, serverPayload)
      setServerFormOpen(false)
      resetServer()
      setServerEditing(null)
      setServerPoolId(null)
      if (!managerOpen) setActiveBackend(null)
      reload()
    } catch (err) {
      alert(getErrorDetail(err, t('common:errors.saveFailed')))
    }
  }
  const deleteServer = (s: any) => confirmDelete(t('pages:backends.confirmDeleteServer', { name: s.name || s.address }), () => backends.removeServer(s.id), reload)

  return (
    <div className="space-y-6">
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xl font-bold">{t('pages:loadBalancing.sections.backendPools')}</h3>
          <button onClick={openAdd} className="btn-primary">{t('pages:backends.addBackend')}</button>
        </div>
      {!loading && items.length === 0 && (
        <p className="text-sm text-muted-foreground">{t('pages:backends.emptyHint')}</p>
      )}
      {loading ? <p>{t('pages:backends.loading')}</p> : (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
          {items.length > 0 && <HealthCheckActions selected={selected} onDone={() => { setPicked([]); reload() }} />}
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border"><tr><th className="w-8">
              {items.length > 0 && (
                <input
                  type="checkbox"
                  className="align-middle"
                  aria-label={t('pages:backends.healthChecks.selectAll')}
                  checked={selected.length === items.length}
                  ref={(el) => { if (el) el.indeterminate = selected.length > 0 && selected.length < items.length }}
                  onChange={(e) => setPicked(e.target.checked ? items.map((b: any) => b.id) : [])}
                />
              )}
            </th><th>{t('pages:backends.tableHeaders.name')}</th><th>{t('pages:backends.tableHeaders.mode')}</th><th>{t('pages:backends.tableHeaders.algorithm')}</th><th>{t('pages:backends.tableHeaders.fcgiApp')}</th><th>{t('pages:backends.tableHeaders.sticky')}</th><th>{t('pages:backends.tableHeaders.servers')}</th><th>{t('pages:backends.tableHeaders.healthChecks')}</th><th>{t('pages:backends.tableHeaders.cache')}</th><th></th></tr></thead>
            <tbody>
              {[...items].sort((a: any, b: any) => (a.name || '').localeCompare(b.name || '')).map((b: any) => {
                const cc = cacheConfigs[b.id]
                const cacheBadge = cc ? (
                  cc.haproxy_enabled && cc.disk_cache_enabled
                    ? <span className="text-xs px-1.5 py-0.5 rounded bg-purple-900/50 text-purple-300">Memory + Disk</span>
                    : cc.haproxy_enabled
                    ? <span className="text-xs px-1.5 py-0.5 rounded bg-blue-900/50 text-blue-300">Memory</span>
                    : cc.disk_cache_enabled
                    ? <span className="text-xs px-1.5 py-0.5 rounded bg-green-900/50 text-green-300">Disk</span>
                    : <span className="text-muted-foreground">-</span>
                ) : <span className="text-muted-foreground">-</span>
                return (
                <tr key={b.id} className="border-b border-border last:border-0">
                  <td className="py-2">
                    <input
                      type="checkbox"
                      className="align-middle"
                      aria-label={t('pages:backends.healthChecks.select', { name: b.name })}
                      checked={picked.includes(b.id)}
                      onChange={(e) => setPicked(e.target.checked ? [...picked, b.id] : picked.filter((id) => id !== b.id))}
                    />
                  </td>
                  <td>{b.name}</td><td>{b.mode}</td><td>{b.algorithm}</td><td>{fcgiAppList.find((f: any) => f.id === b.fcgi_app_id)?.name || '-'}</td><td>{b.sticky_sessions ? 'Yes' : 'No'}</td><td>{(b.servers || []).length}</td><td>{t(b.health_check_enabled ? 'common:status.on' : 'common:status.off')}</td><td>{cacheBadge}</td>
                  <td>
                    <div className="flex gap-1">
                      <IconButton icon={Pencil} aria-label="Edit" onClick={() => openEdit(b)} />
                      <IconButton icon={PcCase} aria-label="Manage servers" onClick={() => openServerManager(b)} />
                      <IconButton icon={Trash2} variant="danger" aria-label="Delete" onClick={() => confirmDelete(t('pages:backends.confirmDelete', { name: b.name }), () => backends.remove(b.id), reload)} />
                    </div>
                  </td>
                </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      </div>

      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xl font-bold">{t('pages:loadBalancing.sections.backendServers')}</h3>
          {items.length > 0 && <button onClick={openAddServerGlobal} className="btn-primary">{t('pages:backends.serverManager.addServer')}</button>}
        </div>
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border"><tr><th>{t('pages:backends.serverTableHeaders.pool')}</th><th>{t('pages:backends.serverTableHeaders.name')}</th><th>{t('pages:backends.serverTableHeaders.address')}</th><th>{t('pages:backends.serverTableHeaders.port')}</th><th>{t('pages:backends.serverTableHeaders.protocol')}</th><th>{t('pages:backends.serverTableHeaders.weight')}</th><th>{t('pages:backends.serverTableHeaders.maxconn')}</th><th>{t('pages:backends.serverTableHeaders.check')}</th><th>{t('pages:backends.serverTableHeaders.backup')}</th><th>{t('pages:backends.serverTableHeaders.ssl')}</th><th>{t('pages:backends.serverTableHeaders.proxy')}</th><th></th></tr></thead>
            <tbody>
              {items.flatMap((b: any) => (b.servers || []).map((s: any) => ({ ...s, poolName: b.name, poolTls: b.upstream_tls_enabled }))).sort((a: any, b: any) => {
                const pc = (a.poolName || '').localeCompare(b.poolName || '')
                return pc !== 0 ? pc : (a.name || '').localeCompare(b.name || '')
              }).map((s: any) => (
                <tr key={s.id} className="border-b border-border last:border-0">
                  <td className="py-2">{s.poolName}</td>
                  <td>{s.name}</td><td>{s.address}</td><td>{s.port}</td><td>{s.protocol}</td><td>{s.weight}</td><td>{s.maxconn}</td><td>{s.check ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.backup ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.poolTls ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.send_proxy ? 'v1' : s.send_proxy_v2 ? 'v2' : '-'}</td>
                  <td>
                    <div className="flex gap-1">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEditServer(s)} />
                      <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => deleteServer(s)} />
                    </div>
                  </td>
                </tr>
              ))}
              {items.flatMap((b: any) => b.servers || []).length === 0 && (
                <tr><td colSpan={12} className="py-4 text-center text-muted-foreground">{t('pages:backends.noServers')}</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <Modal open={open} onClose={() => setOpen(false)} title={editing ? t('pages:backends.modal.editTitle') : t('pages:backends.modal.addTitle')}>
        <form onSubmit={submitBackend} className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.name')}>{t('pages:backends.modal.name')}</LabelWithTooltip><input className="input" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.protocol')}>{t('pages:backends.modal.protocol')}</LabelWithTooltip><select className="input" value={form.protocol} onChange={e => {
              const protocol = e.target.value
              const updates: any = { protocol }
              if (protocol === 'tcp') {
                if (form.sticky_sessions) updates.sticky_sessions = false
                if (form.stick_table && form.stick_table_type === 'cookie') updates.stick_table_type = 'ip'
              }
              setForm({ ...form, ...updates })
            }}><option value="http">HTTP</option><option value="tcp">TCP</option><option value="grpc">gRPC</option><option value="jsonrpc">JSON-RPC</option><option value="fastcgi">FastCGI</option></select></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.fcgiApp')}>{t('pages:backends.modal.fcgiApp')}</LabelWithTooltip><select className="input" value={form.fcgi_app_id || ''} onChange={e => setForm({ ...form, fcgi_app_id: e.target.value ? Number(e.target.value) : null })}><option value="">{t('pages:backends.serverManager.none')}</option>{fcgiAppList.map((f: any) => <option key={f.id} value={f.id}>{f.name}</option>)}</select></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.algorithm')}>{t('pages:backends.modal.algorithm')}</LabelWithTooltip><select className="input" value={form.algorithm} onChange={e => setForm({ ...form, algorithm: e.target.value })}><option>roundrobin</option><option>leastconn</option><option>source</option><option>uri</option><option>static-rr</option><option>random</option></select></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.healthCheckMethod')}>{t('pages:backends.modal.healthCheckMethod')}</LabelWithTooltip><select className="input" value={form.health_check_method} onChange={e => setForm({ ...form, health_check_method: e.target.value })}><option>GET</option><option>POST</option><option>HEAD</option><option>PUT</option><option>DELETE</option></select></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.healthCheckUri')}>{t('pages:backends.modal.healthCheckUri')}</LabelWithTooltip><input className="input" value={form.health_check_uri} onChange={e => setForm({ ...form, health_check_uri: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.expectStatus')}>{t('pages:backends.modal.expectStatus')}</LabelWithTooltip><input className="input" value={form.health_check_expect_status || ''} onChange={e => setForm({ ...form, health_check_expect_status: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.expectBody')}>{t('pages:backends.modal.expectBody')}</LabelWithTooltip><input className="input" value={form.health_check_expect_body || ''} onChange={e => setForm({ ...form, health_check_expect_body: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.cookieName')}>{cookieNameRequired ? t('pages:backends.modal.cookieNameRequired') : t('pages:backends.modal.cookieName')}</LabelWithTooltip><input className={`input ${cookieNameRequired && !form.cookie_name ? 'border-red-500' : ''}`} value={form.cookie_name} onChange={e => setForm({ ...form, cookie_name: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.healthInterval')}>{t('pages:backends.modal.healthInterval')}</LabelWithTooltip><input type="number" className="input" value={form.health_check_interval} onChange={e => setForm({ ...form, health_check_interval: Number(e.target.value) })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.timeoutCheck')}>{t('pages:backends.modal.timeoutCheck')}</LabelWithTooltip><input type="number" className="input" value={form.timeout_check || ''} onChange={e => setForm({ ...form, timeout_check: e.target.value ? Number(e.target.value) : null })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.timeoutTunnel')}>{t('pages:backends.modal.timeoutTunnel')}</LabelWithTooltip><input type="number" min={0} className="input" aria-label={t('pages:backends.modal.timeoutTunnel')} value={form.timeout_tunnel || ''} onChange={e => setForm({ ...form, timeout_tunnel: e.target.value ? Number(e.target.value) : null })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.retries')}>{t('pages:backends.modal.retries')}</LabelWithTooltip><input type="number" min={0} className="input" value={form.retries ?? 0} onChange={e => setForm({ ...form, retries: Number(e.target.value) })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.httpReuse')}>{t('pages:backends.modal.httpReuse')}</LabelWithTooltip><select className="input" value={form.http_reuse || ''} onChange={e => setForm({ ...form, http_reuse: e.target.value })}><option value="">default</option><option value="aggressive">aggressive</option><option value="safe">safe</option><option value="never">never</option></select></div>
            <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.hostHeader')}>{t('pages:backends.modal.hostHeader')}</LabelWithTooltip><input className="input" placeholder={t('pages:backends.modal.hostHeaderPlaceholder')} value={form.host_header || ''} onChange={e => setForm({ ...form, host_header: e.target.value })} /></div>
            {!isTcp && (
              <div><LabelWithTooltip tooltip={t('pages:backends.tooltips.clientIpHeader')}>{t('pages:backends.modal.clientIpHeader')}</LabelWithTooltip><input className="input" disabled={!form.restore_client_ip} placeholder={t('pages:backends.modal.clientIpHeaderPlaceholder')} value={form.client_ip_header || ''} onChange={e => setForm({ ...form, client_ip_header: e.target.value })} /></div>
            )}
          </div>
          <p className="text-xs text-muted-foreground">{t('pages:backends.modal.healthCheckOwnershipNote')}</p>
          <div className="flex gap-4 flex-wrap">
            <label className="flex items-center gap-2"><input type="checkbox" checked={form.health_check_enabled} onChange={e => setForm({ ...form, health_check_enabled: e.target.checked })} /> {t('pages:backends.modal.healthCheckEnabled')}<InfoTooltip content={t('pages:backends.tooltips.healthCheckEnabled')} /></label>
            <label className={`flex items-center gap-2 ${isTcp && !form.sticky_sessions ? 'text-muted-foreground' : ''}`}><input type="checkbox" disabled={isTcp && !form.sticky_sessions} checked={form.sticky_sessions} onChange={e => setForm({ ...form, sticky_sessions: e.target.checked })} /> {t('pages:backends.modal.stickySessions')}<InfoTooltip content={t('pages:backends.tooltips.stickySessions')} /></label>
            {!isTcp && (
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.restore_client_ip} onChange={e => setForm({ ...form, restore_client_ip: e.target.checked })} /> {t('pages:backends.modal.restoreClientIp')}<InfoTooltip content={t('pages:backends.tooltips.restoreClientIp')} /></label>
            )}
          </div>
          {form.sticky_sessions && !isTcp && (
            <div className="border-t border-border pt-3 space-y-3">
              <h3 className="text-sm font-semibold text-secondary-foreground">{t('pages:backends.affinity.title')}</h3>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <LabelWithTooltip tooltip={t('pages:backends.affinity.modeHelp')}>{t('pages:backends.affinity.mode')}</LabelWithTooltip>
                  <select className="input" value={stickyMode} onChange={e => setBackendOption('sticky_mode', e.target.value)}>
                    <option value="cookie">{t('pages:backends.affinity.modeCookie')}</option>
                    <option value="route">{t('pages:backends.affinity.modeRoute')}</option>
                    <option value="learn">{t('pages:backends.affinity.modeLearn')}</option>
                  </select>
                </div>
                {stickyMode !== 'learn' && (
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.affinity.secretHelp')}>{t('pages:backends.affinity.secret')}</LabelWithTooltip>
                    <input className="input" value={form.options?.sticky_secret || ''} onChange={e => setBackendOption('sticky_secret', e.target.value)} />
                  </div>
                )}
              </div>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={!!form.options?.sticky_strict} onChange={e => setBackendOption('sticky_strict', e.target.checked)} />
                <span className="text-sm">{t('pages:backends.affinity.strict')}</span>
                <InfoTooltip content={t('pages:backends.affinity.strictHelp')} />
              </label>

              {stickyMode === 'cookie' && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.cookiePathHelp')}>{t('pages:backends.affinity.cookiePath')}</LabelWithTooltip>
                      <input className="input" placeholder="/" value={form.options?.sticky_cookie_path || ''} onChange={e => setBackendOption('sticky_cookie_path', e.target.value)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.cookieDomainHelp')}>{t('pages:backends.affinity.cookieDomain')}</LabelWithTooltip>
                      <input className="input" placeholder=".example.com" value={form.options?.sticky_cookie_domain || ''} onChange={e => setBackendOption('sticky_cookie_domain', e.target.value)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.cookieMaxAgeHelp')}>{t('pages:backends.affinity.cookieMaxAge')}</LabelWithTooltip>
                      <input type="number" min={0} className="input" value={form.options?.sticky_cookie_max_age ?? ''} onChange={e => setBackendOption('sticky_cookie_max_age', e.target.value ? Number(e.target.value) : null)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.cookieSameSiteHelp')}>{t('pages:backends.affinity.cookieSameSite')}</LabelWithTooltip>
                      <select className="input" value={form.options?.sticky_cookie_samesite || ''} onChange={e => setBackendOption('sticky_cookie_samesite', e.target.value)}>
                        <option value="">{t('pages:backends.affinity.sameSiteDefault')}</option>
                        <option value="lax">Lax</option>
                        <option value="strict">Strict</option>
                        <option value="none">None</option>
                      </select>
                    </div>
                  </div>
                  <div className="flex gap-4 flex-wrap">
                    <label className="flex items-center gap-2"><input type="checkbox" checked={!!form.options?.sticky_cookie_secure} onChange={e => setBackendOption('sticky_cookie_secure', e.target.checked)} /> <span className="text-sm">{t('pages:backends.affinity.cookieSecure')}</span></label>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={!!form.options?.sticky_cookie_httponly} onChange={e => setBackendOption('sticky_cookie_httponly', e.target.checked)} /> <span className="text-sm">{t('pages:backends.affinity.cookieHttpOnly')}</span></label>
                  </div>
                </>
              )}

              {stickyMode === 'route' && (
                <div>
                  <LabelWithTooltip tooltip={t('pages:backends.affinity.routeSourcesHelp')}>{t('pages:backends.affinity.routeSources')}</LabelWithTooltip>
                  <textarea className="input" rows={2} placeholder="$cookie_route&#10;$arg_route" value={optionText('sticky_route_sources')} onChange={e => setBackendOption('sticky_route_sources', e.target.value)} />
                  <p className="text-xs text-muted-foreground mt-1">{t('pages:backends.affinity.routeSourcesHint')}</p>
                </div>
              )}

              {stickyMode === 'learn' && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.learnCreateHelp')}>{t('pages:backends.affinity.learnCreate')}</LabelWithTooltip>
                      <textarea className="input" rows={2} placeholder="$upstream_cookie_session" value={optionText('sticky_learn_create')} onChange={e => setBackendOption('sticky_learn_create', e.target.value)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.learnLookupHelp')}>{t('pages:backends.affinity.learnLookup')}</LabelWithTooltip>
                      <textarea className="input" rows={2} placeholder="$cookie_session" value={optionText('sticky_learn_lookup')} onChange={e => setBackendOption('sticky_learn_lookup', e.target.value)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.learnTimeoutHelp')}>{t('pages:backends.affinity.learnTimeout')}</LabelWithTooltip>
                      <input className="input" placeholder="1h" value={form.options?.sticky_learn_timeout || ''} onChange={e => setBackendOption('sticky_learn_timeout', e.target.value)} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.affinity.learnZoneSizeHelp')}>{t('pages:backends.affinity.learnZoneSize')}</LabelWithTooltip>
                      <input className="input" placeholder="1m" value={form.options?.sticky_learn_zone_size || ''} onChange={e => setBackendOption('sticky_learn_zone_size', e.target.value)} />
                    </div>
                  </div>
                  <div className="flex gap-4 flex-wrap">
                    <label className="flex items-center gap-2"><input type="checkbox" checked={!!form.options?.sticky_learn_header} onChange={e => setBackendOption('sticky_learn_header', e.target.checked)} /> <span className="text-sm">{t('pages:backends.affinity.learnHeader')}</span><InfoTooltip content={t('pages:backends.affinity.learnHeaderHelp')} /></label>
                    <label className="flex items-center gap-2"><input type="checkbox" checked={!!form.options?.sticky_learn_norefresh} onChange={e => setBackendOption('sticky_learn_norefresh', e.target.checked)} /> <span className="text-sm">{t('pages:backends.affinity.learnNoRefresh')}</span><InfoTooltip content={t('pages:backends.affinity.learnNoRefreshHelp')} /></label>
                  </div>
                </>
              )}
            </div>
          )}
          {!upstreamTlsUnavailable && (
            <div className="border-t border-border pt-3 space-y-3">
              <div className="flex items-center gap-2">
                <h3 className="text-sm font-semibold text-secondary-foreground">{t('pages:backends.upstreamTls.title')}</h3>
                <InfoTooltip content={t('pages:backends.upstreamTls.titleHelp')} />
              </div>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={!!form.upstream_tls_enabled} onChange={e => setForm({ ...form, upstream_tls_enabled: e.target.checked })} />
                <span className="text-sm">{t('pages:backends.upstreamTls.enabled')}</span>
                <InfoTooltip content={t('pages:backends.upstreamTls.enabledHelp')} />
              </label>
              {form.upstream_tls_enabled && (
                <>
                  <div className="grid grid-cols-2 gap-3">
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.verifyHelp')}>{t('pages:backends.upstreamTls.verify')}</LabelWithTooltip>
                      <select className="input" value={form.upstream_tls_verify || 'none'} onChange={e => setForm({ ...form, upstream_tls_verify: e.target.value })}>
                        <option value="none">none</option>
                        <option value="required">required</option>
                        {form.upstream_tls_verify === 'optional' && <option value="optional" disabled>{t('pages:backends.upstreamTls.optionalUnsupported')}</option>}
                      </select>
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.caCertificateHelp')}>{t('pages:backends.upstreamTls.caCertificate')}</LabelWithTooltip>
                      <select className="input" value={form.upstream_tls_ca_certificate_id || ''} onChange={e => setForm({ ...form, upstream_tls_ca_certificate_id: e.target.value ? Number(e.target.value) : null })}>
                        <option value="">{t('pages:backends.serverManager.none')}</option>
                        {certsLoading ? <option value="" disabled>{t('pages:backends.serverManager.loadingEllipsis')}</option> : certList.filter((c: any) => c.kind === 'ca').map((c: any) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.sniHelp')}>{t('pages:backends.upstreamTls.sni')}</LabelWithTooltip>
                      <input className="input" placeholder="backend.example.com" value={form.upstream_tls_sni || ''} onChange={e => setForm({ ...form, upstream_tls_sni: e.target.value })} />
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.clientCertificateHelp')}>{t('pages:backends.upstreamTls.clientCertificate')}</LabelWithTooltip>
                      <select className="input" value={form.upstream_tls_client_certificate_id || ''} onChange={e => setForm({ ...form, upstream_tls_client_certificate_id: e.target.value ? Number(e.target.value) : null })}>
                        <option value="">{t('pages:backends.serverManager.none')}</option>
                        {certList.filter((c: any) => c.kind === 'client').map((c: any) => <option key={c.id} value={c.id}>{c.name}</option>)}
                      </select>
                    </div>
                    <div>
                      <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.ciphersHelp')}>{t('pages:backends.upstreamTls.ciphers')}</LabelWithTooltip>
                      <input className="input" placeholder="ECDHE-RSA-AES128-GCM-SHA256" value={form.upstream_tls_ciphers || ''} onChange={e => setForm({ ...form, upstream_tls_ciphers: e.target.value })} />
                    </div>
                    {isTcp && (
                      <div>
                        <LabelWithTooltip tooltip={t('pages:backends.upstreamTls.alpnHelp')}>{t('pages:backends.upstreamTls.alpn')}</LabelWithTooltip>
                        <input className="input" placeholder="h2,http/1.1" value={form.upstream_tls_alpn || ''} onChange={e => setForm({ ...form, upstream_tls_alpn: e.target.value })} />
                      </div>
                    )}
                  </div>
                  {form.upstream_tls_verify === 'required' && (
                    <p className="text-xs text-muted-foreground">{t('pages:backends.upstreamTls.requiredHint')}</p>
                  )}
                </>
              )}
            </div>
          )}
          {form.restore_client_ip && !isTcp && (
            <p className="text-xs text-amber-400">{t('pages:backends.modal.restoreClientIpWarning')}</p>
          )}
          {form.protocol === 'http' && (
            <div className="border-t border-border pt-3 space-y-3">
              <h3 className="text-sm font-semibold text-secondary-foreground">{t('pages:backends.compression.title')}</h3>
              <div className="grid grid-cols-2 gap-3">
                <div>
                  <LabelWithTooltip tooltip={t('pages:backends.tooltips.compressionAlgorithm')}>{t('pages:backends.compression.algorithm')}</LabelWithTooltip>
                  <select
                    className="input"
                    value={form.options?.compression_algorithm || 'none'}
                    onChange={e => setCompressionAlgorithm(e.target.value)}
                  >
                    <option value="none">{t('pages:backends.compression.algorithmNone')}</option>
                    <option value="zstd">{t('pages:backends.compression.algorithmZstd')}</option>
                    <option value="gzip">{t('pages:backends.compression.algorithmGzip')}</option>
                    <option value="deflate">{t('pages:backends.compression.algorithmDeflate')}</option>
                    <option value="raw-deflate">{t('pages:backends.compression.algorithmRawDeflate')}</option>
                    <option value="brotli">{t('pages:backends.compression.algorithmBrotli')}</option>
                  </select>
                </div>
                <div>
                  <LabelWithTooltip tooltip={t('pages:backends.tooltips.compressionLevelQuality')}>
                    {(['zstd', 'gzip', 'deflate', 'raw-deflate'].includes(form.options?.compression_algorithm || '')
                      ? (form.options?.compression_algorithm === 'zstd'
                        ? t('pages:backends.compression.levelQuality')
                        : t('pages:backends.compression.levelGzip'))
                      : t('pages:backends.compression.quality'))}
                  </LabelWithTooltip>
                  <input
                    type="number"
                    className="input"
                    min={compressionLevelBounds(form.options?.compression_algorithm || 'none')?.min ?? 0}
                    max={compressionLevelBounds(form.options?.compression_algorithm || 'none')?.max ?? 11}
                    value={
                      (() => {
                        const bounds = compressionLevelBounds(form.options?.compression_algorithm || 'none')
                        if (!bounds) return ''
                        return form.options?.[bounds.key] ?? bounds.default
                      })()
                    }
                    onChange={e => {
                      const bounds = compressionLevelBounds(form.options?.compression_algorithm || 'none')
                      if (!bounds) return
                      const n = Number(e.target.value)
                      const clamped = Number.isFinite(n) ? Math.max(bounds.min, Math.min(bounds.max, n)) : bounds.default
                      setForm({ ...form, options: { ...form.options, [bounds.key]: clamped } })
                    }}
                    disabled={!form.options?.compression_algorithm || form.options?.compression_algorithm === 'none'}
                  />
                </div>
                <div className="col-span-2">
                  <LabelWithTooltip tooltip={t('pages:backends.tooltips.compressionContentTypes')}>{t('pages:backends.compression.contentTypes')}</LabelWithTooltip>
                  <input
                    className="input"
                    placeholder={t('pages:backends.compression.contentTypesPlaceholder')}
                    value={form.options?.compression_content_types || ''}
                    onChange={e => setForm({ ...form, options: { ...form.options, compression_content_types: e.target.value } })}
                    disabled={!form.options?.compression_algorithm || form.options?.compression_algorithm === 'none'}
                  />
                </div>
                {form.options?.compression_algorithm === 'brotli' && (
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.compressionWindow')}>{t('pages:backends.compression.window')}</LabelWithTooltip>
                    <input
                      type="number"
                      className="input"
                      min={10}
                      max={24}
                      value={form.options?.compression_window ?? 22}
                      onChange={e => setForm({ ...form, options: { ...form.options, compression_window: Number(e.target.value) } })}
                    />
                  </div>
                )}
                <label className="flex items-center gap-2 col-span-2">
                  <input
                    type="checkbox"
                    checked={!!form.options?.compression_offload}
                    onChange={e => setForm({ ...form, options: { ...form.options, compression_offload: e.target.checked } })}
                    disabled={!form.options?.compression_algorithm || form.options?.compression_algorithm === 'none'}
                  />
                  <span className="text-sm">{t('pages:backends.compression.offload')}</span>
                  <InfoTooltip content={t('pages:backends.tooltips.compressionOffload')} />
                </label>
                {['deflate', 'raw-deflate'].includes(form.options?.compression_algorithm || '') && (
                  <p className="col-span-2 text-xs text-amber-400">{t('pages:backends.compression.deflateCollapseNotice')}</p>
                )}
              </div>
            </div>
          )}
          {form.protocol === 'http' && (
            <div className="border-t border-border pt-3 space-y-3">
              <h3 className="text-sm font-semibold text-secondary-foreground">{t('pages:backends.imageConversion.title')}</h3>
              <label className="flex items-center gap-2">
                <input
                  type="checkbox"
                  checked={!!form.options?.img_2_webp_enabled}
                  onChange={e => setForm({ ...form, options: { ...form.options, img_2_webp_enabled: e.target.checked } })}
                />
                <span className="text-sm">{t('pages:backends.imageConversion.description')}</span>
              </label>
              {form.options?.img_2_webp_enabled && (
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.imageConversion.qualityHelp')}>{t('pages:backends.imageConversion.quality')}</LabelWithTooltip>
                    <input
                      type="number"
                      className="input"
                      min={0}
                      max={100}
                      value={form.options?.img_2_webp_quality ?? 80}
                      onChange={e => setForm({ ...form, options: { ...form.options, img_2_webp_quality: Number(e.target.value) } })}
                    />
                  </div>
                  <p className="col-span-2 text-xs text-amber-400">{t('pages:backends.imageConversion.unsupportedOptionsNotice')}</p>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.imageConversion.maxFileSizeHelp')}>{t('pages:backends.imageConversion.maxFileSize')}</LabelWithTooltip>
                    <input
                      type="number"
                      className="input"
                      min={1}
                      value={form.options?.img_2_webp_max_size ?? 10000000}
                      onChange={e => setForm({ ...form, options: { ...form.options, img_2_webp_max_size: Number(e.target.value) } })}
                    />
                  </div>
                </div>
              )}
            </div>
          )}
          <OptionsEditor
            scope="backend"
            value={form.haproxy_options || []}
            onChange={(opts) => setForm({ ...form, haproxy_options: opts })}
          />
          <button className="btn-primary w-full">{t('pages:backends.modal.save')}</button>
        </form>
      </Modal>

      {activeBackend && (
        <Modal open={managerOpen} onClose={() => setManagerOpen(false)} title={t('pages:backends.serverManager.title', { name: activeBackend.name })}>
          <div className="space-y-4">
            <button onClick={openAddServer} className="btn-primary">{t('pages:backends.serverManager.addServer')}</button>
            <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
              <table className="w-full text-sm text-start">
                <thead className="text-muted-foreground border-b border-border"><tr><th>{t('pages:backends.serverManager.tableHeaders.name')}</th><th>{t('pages:backends.serverManager.tableHeaders.address')}</th><th>{t('pages:backends.serverManager.tableHeaders.port')}</th><th>{t('pages:backends.serverManager.tableHeaders.protocol')}</th><th>{t('pages:backends.serverManager.tableHeaders.weight')}</th><th>{t('pages:backends.serverManager.tableHeaders.maxconn')}</th><th>{t('pages:backends.serverManager.tableHeaders.check')}</th><th>{t('pages:backends.serverManager.tableHeaders.backup')}</th><th>{t('pages:backends.serverManager.tableHeaders.inter')}</th><th>{t('pages:backends.serverManager.tableHeaders.rise')}</th><th>{t('pages:backends.serverManager.tableHeaders.fall')}</th><th>{t('pages:backends.serverManager.tableHeaders.ssl')}</th><th>{t('pages:backends.serverManager.tableHeaders.proxy')}</th><th></th></tr></thead>
                <tbody>
                  {(activeBackend.servers || []).map((s: any) => (
                    <tr key={s.id} className="border-b border-border last:border-0">
                      <td className="py-2">{s.name}</td><td>{s.address}</td><td>{s.port}</td><td>{s.protocol}</td><td>{s.weight}</td><td>{s.maxconn}</td><td>{s.check ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.backup ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.inter}</td><td>{s.rise}</td><td>{s.fall}</td><td>{activeBackend.upstream_tls_enabled ? t('common:actions.yes') : t('common:actions.no')}</td><td>{s.send_proxy ? 'v1' : s.send_proxy_v2 ? 'v2' : '-'}</td>
                      <td>
                        <div className="flex gap-1">
                          <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEditServer(s)} />
                          <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => deleteServer(s)} />
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </Modal>
      )}

      <Modal open={serverFormOpen} onClose={() => setServerFormOpen(false)} title={serverEditing ? t('pages:backends.serverManager.editTitle') : t('pages:backends.serverManager.addTitle')}>
        <form onSubmit={submitServer} className="space-y-3">
          {!serverEditing && !activeBackend && (
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.serverManager.backendPoolHelp')}>{t('pages:backends.serverManager.backendPool')}</LabelWithTooltip>
              <select className="input" value={serverPoolId ?? ''} onChange={e => setServerPoolId(e.target.value ? Number(e.target.value) : null)}>
                <option value="">{t('pages:backends.serverManager.selectPool')}</option>
                {items.map((b: any) => <option key={b.id} value={b.id}>{b.name}</option>)}
              </select>
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverName')}>{t('pages:backends.serverManager.name')}</LabelWithTooltip>
              <input className="input" value={serverForm.name} onChange={e => setServerForm({ ...serverForm, name: e.target.value })} />
            </div>
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverAddress')}>{t('pages:backends.serverManager.address')}</LabelWithTooltip>
              <input className="input" value={serverForm.address} onChange={e => setServerForm({ ...serverForm, address: e.target.value })} />
            </div>
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverPort')}>{t('pages:backends.serverManager.port')}</LabelWithTooltip>
              <input type="number" className="input" value={serverForm.port} onChange={e => setServerForm({ ...serverForm, port: Number(e.target.value) })} />
            </div>
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverWeight')}>{t('pages:backends.serverManager.weight')}</LabelWithTooltip>
              <input type="number" className="input" value={serverForm.weight} onChange={e => setServerForm({ ...serverForm, weight: Number(e.target.value) })} />
            </div>
            <div>
              <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverMaxconn')}>{t('pages:backends.serverManager.maxconn')}</LabelWithTooltip>
              <input type="number" className="input" value={serverForm.maxconn} onChange={e => setServerForm({ ...serverForm, maxconn: Number(e.target.value) })} />
            </div>
          </div>
          <div className="flex gap-4 flex-wrap">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={serverForm.check} onChange={e => setServerForm({ ...serverForm, check: e.target.checked })} />
              <span>{t('pages:backends.serverManager.check')}</span>
              <InfoTooltip content={t('pages:backends.tooltips.serverCheck')} />
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={serverForm.backup} onChange={e => setServerForm({ ...serverForm, backup: e.target.checked })} />
              <span>{t('pages:backends.serverManager.backup')}</span>
              <InfoTooltip content={t('pages:backends.tooltips.serverBackup')} />
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={serverForm.check_ssl} onChange={e => setServerForm({ ...serverForm, check_ssl: e.target.checked })} />
              <span>{t('pages:backends.serverManager.checkSsl')}</span>
              <InfoTooltip content={t('pages:backends.tooltips.serverCheckSsl')} />
            </label>
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={serverForm.resolve} onChange={e => setServerForm({ ...serverForm, resolve: e.target.checked })} />
              <span>{t('pages:backends.serverManager.resolve')}</span>
              <InfoTooltip content={t('pages:backends.tooltips.serverResolve')} />
            </label>
          </div>

          <div className="border border-subtle rounded p-4 space-y-3">
            <div className="flex items-center justify-between">
              <div>
                <h3 className="text-sm font-semibold">{t('pages:backends.serverManager.advanced')}</h3>
                <p className="text-xs text-muted-foreground">
                  {t('pages:backends.serverManager.advancedDescription')}
                </p>
              </div>
              <button
                type="button"
                className="btn-secondary text-xs px-3 py-1"
                onClick={() => setServerAdvancedOpen(!serverAdvancedOpen)}
              >
                {serverAdvancedOpen ? t('pages:backends.serverManager.hide') : t('pages:backends.serverManager.show')}
              </button>
            </div>

            {serverAdvancedOpen && (
              <>
                <p className="text-xs text-muted-foreground">{t('pages:backends.serverManager.healthCheckOwnershipNote')}</p>
                {serverPoolIsTcp && (
                  <p className="text-xs text-muted-foreground">{t('pages:backends.serverManager.proxyProtocolPoolNotice')}</p>
                )}
                <div className="grid grid-cols-2 gap-3">
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverInter')}>{t('pages:backends.serverManager.interMs')}</LabelWithTooltip>
                    <input type="number" className="input" value={serverForm.inter || ''} onChange={e => setServerForm({ ...serverForm, inter: e.target.value ? Number(e.target.value) : null })} />
                  </div>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverRise')}>{t('pages:backends.serverManager.rise')}</LabelWithTooltip>
                    <input type="number" className="input" value={serverForm.rise || ''} onChange={e => setServerForm({ ...serverForm, rise: e.target.value ? Number(e.target.value) : null })} />
                  </div>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverFall')}>{t('pages:backends.serverManager.fall')}</LabelWithTooltip>
                    <input type="number" className="input" value={serverForm.fall || ''} onChange={e => setServerForm({ ...serverForm, fall: e.target.value ? Number(e.target.value) : null })} />
                  </div>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverSlowstart')}>{t('pages:backends.serverManager.slowstartS')}</LabelWithTooltip>
                    <input type="number" min={0} max={900} className="input" value={serverForm.slowstart || ''} onChange={e => setServerForm({ ...serverForm, slowstart: e.target.value ? Number(e.target.value) : null })} />
                  </div>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverCheckSni')}>{t('pages:backends.serverManager.checkSni')}</LabelWithTooltip>
                    <input className="input" value={serverForm.check_sni || ''} onChange={e => setServerForm({ ...serverForm, check_sni: e.target.value })} />
                  </div>
                  <div>
                    <LabelWithTooltip tooltip={t('pages:backends.tooltips.serverCheckPort')}>{t('pages:backends.serverManager.checkPort')}</LabelWithTooltip>
                    <input type="number" className="input" value={serverForm.check_port || ''} onChange={e => setServerForm({ ...serverForm, check_port: e.target.value ? Number(e.target.value) : null })} />
                  </div>
                </div>
                {serverPoolIsTcp && (
                  <div className="flex gap-4 flex-wrap">
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={serverForm.send_proxy} onChange={e => setServerForm({ ...serverForm, send_proxy: e.target.checked })} />
                      <span>{t('pages:backends.serverManager.sendProxyV1')}</span>
                      <InfoTooltip content={t('pages:backends.tooltips.serverSendProxy')} />
                    </label>
                    <label className="flex items-center gap-2">
                      <input type="checkbox" checked={serverForm.send_proxy_v2} onChange={e => setServerForm({ ...serverForm, send_proxy_v2: e.target.checked })} />
                      <span>{t('pages:backends.serverManager.sendProxyV2')}</span>
                      <InfoTooltip content={t('pages:backends.tooltips.serverSendProxyV2')} />
                    </label>
                  </div>
                )}
              </>
            )}
          </div>

          <button className="btn-primary w-full">{t('pages:backends.serverManager.save')}</button>
        </form>
      </Modal>
    </div>
  )
}
