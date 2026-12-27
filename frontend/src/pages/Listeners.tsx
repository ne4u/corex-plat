import React, { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Pencil, Trash2 } from 'lucide-react'
import { listeners, backends, certificates, ciphers, wafRules, settings, apiArmor, getErrorDetail } from '../services/api'
import useApiList from '../hooks/useApiList'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { useNotifications } from '../contexts/NotificationContext'
import Modal from '../components/Modal'
import OptionsEditor, { CorexOption } from '../components/OptionsEditor'
import LabelWithTooltip from '../components/LabelWithTooltip'
import InfoTooltip from '../components/InfoTooltip'
import { IconButton } from '../components/ui'
import RoutingRules from '../components/loadBalancing/RoutingRules'

export default function Listeners() {
  const { t } = useTranslation(['pages', 'common'])
  const navigate = useNavigate()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const { items, reload, loading } = useApiList(listeners.list)
  const { items: backendList } = useApiList(backends.list)
  const { items: certList, loading: certListLoading } = useApiList(certificates.list)
  const { items: cipherList } = useApiList(ciphers.list)
  const { items: wafList, reload: reloadWaf } = useApiList(wafRules.list)
  const [open, setOpen] = useState(false)
  const [editing, setEditing] = useState<number | null>(null)
  const [mcpGatewayEnabled, setMcpGatewayEnabled] = useState(false)
  const [apiArmorEnabled, setApiArmorEnabled] = useState(false)
  const initialForm = { name: '', bind_address: '0.0.0.0', bind_port: 80, mode: 'http', protocol: 'http', ssl_enabled: false, http2: false, quic: false, proxy_protocol: false, force_https: false, default_backend_id: null as number | null, certificate_id: null as number | null, certificate_ids: [] as number[], cipher_suite_id: null as number | null, alpn: '', options: { cipher_suite: '', mcp_route_enabled: false, allow_0rtt: false, api_armor: false, alt_svc: '' } as any, haproxy_options: [] as CorexOption[] }
  const [form, setForm] = useState<any>(initialForm)
  // A new HTTPS listener has HTTP/2 on until somebody decides otherwise.
  const [http2Chosen, setHttp2Chosen] = useState(false)
  const [saveError, setSaveError] = useState<string | null>(null)
  const httpListener = form.protocol !== 'tcp' && form.mode !== 'tcp'

  useEffect(() => {
    settings.get('mcp_gateway_enabled')
      .then((r) => setMcpGatewayEnabled((r.data.value || 'false').toLowerCase() === 'true'))
      .catch(() => setMcpGatewayEnabled(false))
    apiArmor.settings.get()
      .then((r) => setApiArmorEnabled(Boolean(r.data.api_armor_enabled)))
      .catch(() => setApiArmorEnabled(false))
  }, [])

  const getCertIds = (l: any) => {
    if (!l) return []
    let ids = l.certificate_ids
    if (typeof ids === 'string') {
      try { ids = JSON.parse(ids) } catch { ids = [] }
    }
    if (!Array.isArray(ids)) ids = []
    return (ids.length ? ids : (l.certificate_id ? [l.certificate_id] : [])).filter(Boolean)
  }

  const [certModal, setCertModal] = useState(false)
  const [certModalListener, setCertModalListener] = useState<any>(null)

  const openAdd = () => { setEditing(null); setHttp2Chosen(false); setForm(initialForm); setSaveError(null); setOpen(true) }
  const openEdit = (l: any) => { setEditing(l.id); setHttp2Chosen(true); setSaveError(null); setForm({ ...l, cipher_suite_id: l.cipher_suite_id || null, options: { ...(l.options || {}), cipher_suite: l.options?.cipher_suite || '', compression_algorithm: l.options?.compression_algorithm || 'none', mcp_route_enabled: l.options?.mcp_route_enabled || false, api_armor: l.options?.api_armor || false, alt_svc: l.options?.alt_svc || '' }, haproxy_options: l.haproxy_options || [], certificate_ids: l.certificate_ids || (l.certificate_id ? [l.certificate_id] : []) }); setOpen(true) }

  const toggleWaf = async (waf: any) => {
    try {
      await wafRules.update(waf.id, { enabled: !waf.enabled })
    } catch (err) {
      addNotification({ type: 'error', title: waf.name || t('pages:listeners.tableHeaders.waf'), message: getErrorDetail(err, t('common:errors.saveFailed')) })
    }
    reloadWaf()
  }

  const selectedCipherSuiteId = form.cipher_suite_id || cipherList.find((c: any) => c.name === form.options?.cipher_suite)?.id || ''
  const setCipherSuite = (value: string) => {
    const suite = cipherList.find((c: any) => String(c.id) === value)
    setForm({
      ...form,
      cipher_suite_id: suite ? suite.id : null,
      options: { ...(form.options || {}), cipher_suite: suite ? suite.name : '' },
    })
  }

  const certIsIssued = (c: any) => Boolean(c?.not_after) || (c?.provider === 'custom' && Boolean(c?.cert_path))
  const plaintextHttpListener = items.find((l: any) => !l.ssl_enabled && Number(l.bind_port) === 80 && l.id !== editing)

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    const payload = { ...form, mode: form.protocol === 'tcp' ? 'tcp' : 'http', certificate_id: (form.certificate_ids || [])[0] || null, certificate_ids: (form.certificate_ids || []).filter(Boolean), options: { ...(form.options || {}), cipher_suite: form.options?.cipher_suite } }
    if (!http2Chosen && !httpListener) payload.http2 = false
    if (form.ssl_enabled && payload.certificate_ids.length === 0) {
      setSaveError(t('pages:listeners.errors.certificateRequired'))
      return
    }
    try {
      if (editing) await listeners.update(editing, payload)
      else await listeners.create(payload)
      setForm(initialForm)
      setEditing(null)
      setSaveError(null)
      setOpen(false)
      reload()
    } catch (err) {
      setSaveError(getErrorDetail(err, t('pages:listeners.errors.failedToSave')))
    }
  }

  return (
    <div className="space-y-6">
      {/* Listeners section */}
      <div className="space-y-4">
        <div className="flex items-center justify-between">
          <h2 className="text-lg font-semibold">{t('pages:listeners.title')}</h2>
          <button onClick={openAdd} className="btn-primary">{t('pages:listeners.addListener')}</button>
        </div>
      {loading ? <p>{t('pages:listeners.loading')}</p> : (
        <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
          <table className="w-full text-sm text-start">
            <thead className="text-muted-foreground border-b border-border"><tr><th>{t('pages:listeners.tableHeaders.name')}</th><th>{t('pages:listeners.tableHeaders.bind')}</th><th>{t('pages:listeners.tableHeaders.protocol')}</th><th>{t('pages:listeners.tableHeaders.mode')}</th><th>{t('pages:listeners.tableHeaders.ssl')}</th><th>{t('pages:listeners.tableHeaders.certs')}</th><th>{t('pages:listeners.tableHeaders.http2')}</th><th>{t('pages:listeners.tableHeaders.quic')}</th><th>{t('pages:listeners.tableHeaders.forceHttps')}</th><th>{t('pages:listeners.tableHeaders.defaultBackend')}</th><th>{t('pages:listeners.tableHeaders.waf')}</th><th></th></tr></thead>
            <tbody>
              {items.map((l: any) => {
                const waf = wafList.find((r: any) => r.listener_id === l.id)
                return (
                <tr key={l.id} className="border-b border-border last:border-0">
                  <td className="py-2">{l.name}</td>
                  <td>{l.bind_address}:{l.bind_port}</td>
                  <td>{l.protocol === 'mcp' ? 'MCP' : l.protocol}</td>
                  <td>{l.mode}</td>
                  <td>{l.ssl_enabled ? t('common:actions.yes') : t('common:actions.no')}</td>
                  <td>{(() => {
                    const ids = getCertIds(l)
                    const count = ids.length
                    if (count === 0) return '-'
                    return <button onClick={() => { setCertModalListener(l); setCertModal(true) }} className="text-primary hover:underline">{t('pages:listeners.certCount', { count })}</button>
                  })()}</td>
                  <td>{l.http2 ? t('common:actions.yes') : t('common:actions.no')}</td>
                  <td>{l.quic ? t('common:actions.yes') : t('common:actions.no')}</td>
                  <td>{l.force_https ? t('common:actions.yes') : t('common:actions.no')}</td>
                  <td>{l.protocol === 'mcp' ? t('pages:listeners.modal.mcpGatewayBuiltin') : (backendList.find((b: any) => b.id === l.default_backend_id)?.name || t('pages:listeners.modal.none'))}{mcpGatewayEnabled && l.protocol !== 'mcp' && l.protocol !== 'tcp' && l.options?.mcp_route_enabled && <span className="block text-xs text-primary">{t('pages:listeners.modal.mcpRouteEnabled')}</span>}</td>
                  <td>
                    {waf ? (
                      <div className="flex items-center gap-2">
                        <button
                          onClick={() => toggleWaf(waf)}
                          className={`text-xs ${waf.enabled ? 'text-green-400' : 'text-muted-foreground'} hover:underline`}
                          title={`${t('pages:waf.rules.fields.engine')}: ${waf.engine || t('common:status.enabled')}, ${t('pages:waf.rules.fields.action')}: ${waf.action}`}
                        >
                          {waf.enabled ? `${waf.engine || t('common:status.enabled')} / ${waf.action}` : t('common:status.disabled')}
                        </button>
                        <button onClick={() => navigate(`/waf?edit=${waf.id}`)} className="text-xs text-primary hover:underline">{t('pages:listeners.configure')}</button>
                      </div>
                    ) : (
                      <button onClick={() => navigate(`/waf?listener=${l.id}`)} className="text-xs text-muted-foreground hover:underline">{t('pages:listeners.attachWaf')}</button>
                    )}
                  </td>
                  <td className="text-end whitespace-nowrap">
                    <div className="flex gap-1 justify-end">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEdit(l)} />
                      <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => confirmDelete(t('pages:listeners.confirmDelete', { name: l.name }), () => listeners.remove(l.id), reload)} />
                    </div>
                  </td>
                </tr>
              )})}
            </tbody>
          </table>
        </div>
      )}
      </div>

      {/* Loads again with the listeners: deleting one deletes its rules. */}
      <RoutingRules listeners={items} backends={backendList} reloadKey={items} />

      <Modal open={open} onClose={() => setOpen(false)} title={editing ? t('pages:listeners.modal.editTitle') : t('pages:listeners.modal.addTitle')}>
        <form onSubmit={submit} className="space-y-3">
          <div className="grid grid-cols-2 gap-3">
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.name')} className="label">{t('pages:listeners.modal.name')}</LabelWithTooltip><input className="input" value={form.name} onChange={e => setForm({ ...form, name: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.bindAddress')} className="label">{t('pages:listeners.modal.bindAddress')}</LabelWithTooltip><input className="input" value={form.bind_address} onChange={e => setForm({ ...form, bind_address: e.target.value })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.port')} className="label">{t('pages:listeners.modal.port')}</LabelWithTooltip><input type="number" className="input" value={form.bind_port} onChange={e => setForm({ ...form, bind_port: Number(e.target.value) })} /></div>
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.protocol')} className="label">{t('pages:listeners.modal.protocol')}</LabelWithTooltip><select className="input" value={form.protocol} onChange={e => setForm({ ...form, protocol: e.target.value })}><option value="http">HTTP</option><option value="tcp">TCP</option><option value="grpc">gRPC</option><option value="jsonrpc">JSON-RPC</option><option value="mcp">MCP</option></select>{form.protocol === 'mcp' && <p className="text-xs text-muted-foreground mt-1">{t('pages:listeners.modal.mcpProtocolHelp')}</p>}</div>
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.defaultBackend')} className="label">{t('pages:listeners.modal.defaultBackend')}</LabelWithTooltip><select className="input" value={form.default_backend_id || ''} onChange={e => setForm({ ...form, default_backend_id: e.target.value ? Number(e.target.value) : null })}><option value="">{t('pages:listeners.modal.none')}</option>{backendList.map((b: any) => <option key={b.id} value={b.id}>{b.name}</option>)}</select></div>
            {mcpGatewayEnabled && form.protocol !== 'mcp' && form.protocol !== 'tcp' && (
              <div className="col-span-2">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={form.options?.mcp_route_enabled || false} onChange={e => setForm({ ...form, options: { ...(form.options || {}), mcp_route_enabled: e.target.checked } })} />
                  <span>{t('pages:listeners.modal.routeMcp')}</span>
                  <InfoTooltip content={t('pages:listeners.modal.routeMcpHelp')} />
                </label>
              </div>
            )}
            {apiArmorEnabled && form.protocol !== 'mcp' && form.protocol !== 'tcp' && (
              <div className="col-span-2">
                <label className="flex items-center gap-2">
                  <input type="checkbox" checked={form.options?.api_armor || false} onChange={e => setForm({ ...form, options: { ...(form.options || {}), api_armor: e.target.checked } })} />
                  <span>{t('pages:listeners.modal.apiArmor')}</span>
                  <InfoTooltip content={t('pages:listeners.modal.apiArmorHelp')} />
                </label>
              </div>
            )}
            <div className="col-span-2"><LabelWithTooltip tooltip={t('pages:listeners.tooltips.certificates')} className="label">{t('pages:listeners.modal.certificates')}</LabelWithTooltip><div className="rounded-lg border border-border bg-card shadow-sm max-h-32 overflow-y-auto p-2 space-y-1">{certList.filter((c: any) => !c.kind || c.kind === 'server').map((c: any) => {
              const issued = certIsIssued(c)
              const selected = (form.certificate_ids || []).includes(c.id)
              return (
              <label key={c.id} className={`flex items-center gap-2 text-sm ${issued || selected ? 'cursor-pointer' : 'opacity-60 cursor-not-allowed'}`}>
                <input type="checkbox" disabled={!issued && !selected} checked={selected} onChange={(e) => { const ids = new Set<number>(form.certificate_ids || []); if (e.target.checked) ids.add(c.id); else ids.delete(c.id); const arr = [...ids].sort((a, b) => a - b); setForm({ ...form, certificate_ids: arr, certificate_id: arr[0] || null }); }} />
                <span>{c.name} <span className="text-muted-foreground">({c.subject_cn || '-'})</span>{!issued && <span className="text-amber-400 ms-1">{t('pages:listeners.certificateNotIssued')}</span>}</span>
              </label>
              )
            })}{certList.filter((c: any) => !c.kind || c.kind === 'server').length === 0 && <p className="text-sm text-muted-foreground">{t('pages:listeners.noCertificates')}</p>}{certList.some((c: any) => (!c.kind || c.kind === 'server') && !certIsIssued(c)) && <p className="text-xs text-muted-foreground">{t('pages:listeners.issueCertificateFirst')}</p>}</div></div>
            <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.cipherSuite')} className="label">{t('pages:listeners.modal.cipherSuite')}</LabelWithTooltip><select className="input" value={selectedCipherSuiteId} onChange={e => setCipherSuite(e.target.value)}><option value="">{t('pages:listeners.modal.cipherSuiteDefault')}</option>{cipherList.map((c: any) => <option key={c.id} value={c.id}>{c.name}</option>)}</select></div>
            {form.quic && form.protocol !== 'tcp' && form.mode !== 'tcp' && (
              <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.altSvcHeader')} className="label">{t('pages:listeners.modal.altSvcHeader')}</LabelWithTooltip><input className="input" placeholder={t('pages:listeners.modal.altSvcPlaceholder')} value={form.options?.alt_svc || ''} onChange={e => setForm({ ...form, options: { ...(form.options || {}), alt_svc: e.target.value } })} /></div>
            )}
            {form.ssl_enabled && (form.protocol === 'tcp' || form.mode === 'tcp') && (
              <div><LabelWithTooltip tooltip={t('pages:listeners.tooltips.alpn')} className="label">{t('pages:listeners.modal.alpn')}</LabelWithTooltip><input className="input" placeholder={t('pages:listeners.modal.alpnPlaceholder')} value={form.alpn || ''} onChange={e => setForm({ ...form, alpn: e.target.value })} /></div>
            )}
          </div>
          <div className="grid grid-cols-4 gap-3">
            <label className="flex items-center gap-2"><input type="checkbox" checked={form.ssl_enabled} onChange={e => setForm({ ...form, ssl_enabled: e.target.checked, http2: http2Chosen ? form.http2 : e.target.checked })} /><span>{t('pages:listeners.modal.ssl')}</span><InfoTooltip content={t('pages:listeners.tooltips.ssl')} /></label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={form.http2} onChange={e => { setHttp2Chosen(true); setForm({ ...form, http2: e.target.checked }) }} /><span>{t('pages:listeners.modal.http2')}</span><InfoTooltip content={t('pages:listeners.tooltips.http2')} /></label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={form.quic} onChange={e => setForm({ ...form, quic: e.target.checked })} /><span>{t('pages:listeners.modal.quic')}</span><InfoTooltip content={t('pages:listeners.tooltips.quic')} /></label>
            <label className="flex items-center gap-2"><input type="checkbox" checked={form.proxy_protocol} onChange={e => setForm({ ...form, proxy_protocol: e.target.checked })} /><span>{t('pages:listeners.modal.proxyProtocol')}</span><InfoTooltip content={t('pages:listeners.tooltips.proxyProtocol')} /></label>
            {httpListener && (
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.force_https} onChange={e => setForm({ ...form, force_https: e.target.checked })} /><span>{t('pages:listeners.modal.forceHttps')}</span><InfoTooltip content={t('pages:listeners.tooltips.forceHttps')} /></label>
            )}
            {form.ssl_enabled && (
              <label className="flex items-center gap-2"><input type="checkbox" checked={form.options?.allow_0rtt || false} onChange={e => setForm({ ...form, options: { ...(form.options || {}), allow_0rtt: e.target.checked } })} /><span>{t('pages:listeners.modal.allow0rtt')}</span><InfoTooltip content={t('pages:listeners.tooltips.allow0rtt')} /></label>
            )}
          </div>
          {form.ssl_enabled && form.force_https && (
            <div className="grid grid-cols-2 gap-3">
              <div>
                <LabelWithTooltip tooltip={t('pages:listeners.tooltips.forceHttpsSourcePort')} className="label">{t('pages:listeners.modal.forceHttpsSourcePort')}</LabelWithTooltip>
                <input type="number" min="1" max="65535" className="input" placeholder="80" value={form.options?.force_https_source_port ?? ''} onChange={e => {
                  const options = { ...(form.options || {}) }
                  if (e.target.value === '') delete options.force_https_source_port
                  else options.force_https_source_port = Number(e.target.value)
                  setForm({ ...form, options })
                }} />
              </div>
            </div>
          )}
          {!form.ssl_enabled && form.force_https && (
            <p className="text-xs text-amber-400">{t('pages:listeners.modal.httpForceHttpsHint')}</p>
          )}
          {form.ssl_enabled && form.force_https && plaintextHttpListener && (
            <p className="text-xs text-amber-400">{t('pages:listeners.forceHttpsPortConflict')}</p>
          )}
          {saveError && <p className="text-sm text-red-400">{saveError}</p>}
          <OptionsEditor
            scope="listener"
            value={form.haproxy_options || []}
            onChange={(opts) => setForm({ ...form, haproxy_options: opts })}
          />
          <button className="btn-primary w-full">{t('pages:listeners.modal.save')}</button>
        </form>
      </Modal>

      <Modal open={certModal} onClose={() => { setCertModal(false); setCertModalListener(null) }} title={t('pages:listeners.certModal.title', { name: certModalListener?.name || '' })}>
        <div className="space-y-2">
          {(() => {
            const ids = certModalListener ? getCertIds(certModalListener) : []
            if (certListLoading) return <p className="text-sm text-muted-foreground">{t('pages:listeners.certModal.loading')}</p>
            if (ids.length === 0) return <p className="text-sm text-muted-foreground">{t('pages:listeners.certModal.noCertificates')}</p>
            return (
              <ul className="divide-y divide-border border border-border rounded-lg">
                {ids.map((id: number) => {
                  const c = certList.find((c: any) => c.id === id)
                  if (!c) return null
                  return <li key={id} className="py-2 px-3 flex justify-between items-center"><span>{c.name}</span><span className="text-muted-foreground text-sm">{c.subject_cn || '-'}</span></li>
                })}
              </ul>
            )
          })()}
        </div>
      </Modal>
    </div>
  )
}
