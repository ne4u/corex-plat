import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ShieldAlert } from 'lucide-react'
import { listeners, securityLists, xdpGuard, restartService, getErrorDetail } from '../services/api'
import { useNotifications } from '../contexts/NotificationContext'
import { notifyConfigChanged } from '../lib/configStatus'
import InfoTooltip from './InfoTooltip'
import LabelWithTooltip from './LabelWithTooltip'
import { Badge } from './ui'

type XdpMode = 'off' | 'monitor' | 'enforce'

interface XdpSettings {
  enabled: boolean
  mode: XdpMode
  ja4t_mode: XdpMode
  ports: number[]
  max_ttl_secs: number
  sample_rate: number
  mirror_rate_bans: boolean
  mirror_crowdsec?: boolean
  cidr_lists: string[]
  ja4t_lists: string[]
  allow_cidrs?: string[]
}

interface Check {
  id: string
  ok: boolean
  level: 'error' | 'warn'
  message: string
}

interface IfaceStatus {
  name: string
  mode: string
  error?: string | null
}

interface AgentXdp {
  enabled?: boolean
  active?: boolean
  available?: boolean
  last_error?: string | null
  mirrored?: { ips?: number; ja4t?: number; cidrs?: number; skipped_list_rows?: number; crowdsec?: number }
  queue?: { overflow?: number; errors?: number; reconciles?: number }
  stats?: Record<string, { packets: number; bytes: number }>
  occupancy?: Array<{ map: string; used: number; capacity: number }>
  sidecar?: { kernel?: string; last_error?: string | null; ifaces?: IfaceStatus[] } | null
}

interface XdpStatus {
  settings: XdpSettings
  /** False until the operator has saved XDP settings at least once. */
  ports_user_configured?: boolean
  realip_active: boolean
  agent: AgentXdp | null
  preflight: { ready: boolean; checks: Check[] }
}

interface NamedList {
  name: string
  entries?: Array<{ value?: string }>
}

interface ListenerRow {
  name: string
  bind_port: number
  enabled?: boolean
}

interface ListOption {
  name: string
  hint?: string
  missing?: boolean
}

const NEVER_GUARD_PORT = 22
const DEFAULT_PORTS = [80, 443]

// Keep in step with backend ``validate_ja4t_value`` / ``is_ja4t_value``.
const JA4T_RE = /^(\d{1,5})_((?:\d{1,3})(?:-\d{1,3})*)?_(\d{0,5})_(\d{0,3})$/

function isJa4tValue(value: string): boolean {
  const m = JA4T_RE.exec(value.trim())
  if (!m) return false
  const window = Number(m[1])
  const opts = m[2] ? m[2].split('-').map(Number) : []
  const mss = m[3] ? Number(m[3]) : 0
  const wscale = m[4] ? Number(m[4]) : 0
  return window <= 65535 && opts.every((k) => k <= 255) && mss <= 65535 && wscale <= 255
}

function ja4tCount(list: NamedList): number {
  return (list.entries ?? []).filter((e) => typeof e.value === 'string' && isJa4tValue(e.value)).length
}

function mergeListOptions(lists: ListOption[], selected: string[], missingHint: string): ListOption[] {
  const names = new Set(lists.map((l) => l.name))
  const missing = selected.filter((n) => !names.has(n)).map((name) => ({ name, hint: missingHint, missing: true }))
  return [...lists, ...missing]
}

function listenerPortGroups(rows: ListenerRow[]): Array<{ port: number; names: string[] }> {
  const grouped = new Map<number, string[]>()
  for (const row of rows) {
    if (row.enabled === false) continue
    const port = Number(row.bind_port)
    if (!Number.isInteger(port) || port < 1 || port > 65535 || port === NEVER_GUARD_PORT) continue
    const names = grouped.get(port) ?? []
    if (row.name && !names.includes(row.name)) names.push(row.name)
    grouped.set(port, names)
  }
  return [...grouped.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([port, names]) => ({ port, names }))
}

function samePorts(a: number[], b: number[]): boolean {
  const left = [...a].sort((x, y) => x - y)
  const right = [...b].sort((x, y) => x - y)
  return left.length === right.length && left.every((v, i) => v === right[i])
}

/** Expand legacy seeded [80, 443] to listener ports only before any XDP save. */
function shouldMigrateLegacyPorts(saved: number[], listenerPorts: number[], portsUserConfigured: boolean): boolean {
  if (portsUserConfigured || !listenerPorts.length) return false
  if (!samePorts(saved, DEFAULT_PORTS)) return false
  return !samePorts(saved, listenerPorts)
}

function Stat({ label, value, warn }: { label: string; value: string | number; warn?: boolean }) {
  return (
    <div className="rounded-md border border-border/60 bg-background/40 px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={`mt-0.5 text-sm font-semibold tabular-nums ${warn ? 'text-amber-400' : ''}`}>{value}</div>
    </div>
  )
}

function ListMultiSelect({
  label,
  tooltip,
  options,
  selected,
  onChange,
  emptyLabel,
  noneLabel,
}: {
  label: string
  tooltip: string
  options: ListOption[]
  selected: string[]
  onChange: (next: string[]) => void
  emptyLabel: string
  noneLabel: string
}) {
  const [open, setOpen] = useState(false)
  const containerRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    function onClick(e: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false)
      }
    }
    document.addEventListener('mousedown', onClick)
    return () => document.removeEventListener('mousedown', onClick)
  }, [])

  const toggle = (name: string) => {
    onChange(selected.includes(name) ? selected.filter((n) => n !== name) : [...selected, name])
  }

  return (
    <div className="block text-sm relative" ref={containerRef}>
      <span className="inline-flex items-center gap-1.5 text-xs text-muted-foreground">
        {label}
        <InfoTooltip content={tooltip} />
      </span>
      <button
        type="button"
        className="input w-full mt-1 text-start flex items-center justify-between gap-2"
        aria-label={label}
        aria-expanded={open}
        aria-haspopup="listbox"
        onClick={() => setOpen((v) => !v)}
      >
        <span className={`truncate ${selected.length ? '' : 'text-muted-foreground'}`}>
          {selected.length ? selected.join(', ') : noneLabel}
        </span>
        <ChevronDown className="h-4 w-4 shrink-0 text-muted-foreground" />
      </button>
      {open && (
        <div
          role="listbox"
          aria-multiselectable="true"
          aria-label={label}
          className="absolute z-50 mt-1 max-h-48 w-full overflow-auto rounded-lg border border-border bg-card shadow-lg p-1"
        >
          {options.length === 0 ? (
            <div className="px-2 py-1.5 text-xs text-muted-foreground">{emptyLabel}</div>
          ) : (
            options.map((opt) => (
              <label
                key={opt.name}
                className="flex items-center gap-2 px-2 py-1.5 text-sm rounded hover:bg-muted/40 cursor-pointer"
              >
                <input
                  type="checkbox"
                  className="rounded border-border"
                  checked={selected.includes(opt.name)}
                  onChange={() => toggle(opt.name)}
                />
                <span className="font-mono truncate">{opt.name}</span>
                {opt.hint && (
                  <span className={`ms-auto text-xs ${opt.missing ? 'text-amber-400' : 'text-muted-foreground'}`}>
                    {opt.hint}
                  </span>
                )}
              </label>
            ))
          )}
        </div>
      )}
    </div>
  )
}

export default function XdpGuardCard() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [status, setStatus] = useState<XdpStatus | null>(null)
  const [draft, setDraft] = useState<XdpSettings | null>(null)
  const [networkLists, setNetworkLists] = useState<NamedList[]>([])
  const [ja4Lists, setJa4Lists] = useState<NamedList[]>([])
  const [listenerRows, setListenerRows] = useState<ListenerRow[]>([])
  const [listenersLoaded, setListenersLoaded] = useState(false)
  const [saving, setSaving] = useState(false)
  const portsDirty = useRef(false)

  const load = useCallback(
    async (resetDraft: boolean) => {
      try {
        const res = await xdpGuard.status()
        const data = res.data as XdpStatus
        setStatus(data)
        if (resetDraft) {
          portsDirty.current = false
          setDraft(data.settings)
        }
      } catch (err) {
        addNotification({
          type: 'error',
          title: t('pages:systemPolicyAgent.xdp.title'),
          message: getErrorDetail(err, t('common:errors.loadFailed')),
        })
      }
    },
    [addNotification, t],
  )

  const loadLists = useCallback(async () => {
    try {
      const [net, ja4, listenerRes] = await Promise.all([
        securityLists.network.list(),
        securityLists.ja4.list(),
        listeners.list(),
      ])
      setNetworkLists(Array.isArray(net.data) ? net.data : [])
      setJa4Lists(Array.isArray(ja4.data) ? ja4.data : [])
      setListenerRows(Array.isArray(listenerRes.data) ? listenerRes.data : [])
      setListenersLoaded(true)
    } catch (err) {
      addNotification({
        type: 'error',
        title: t('pages:systemPolicyAgent.xdp.title'),
        message: getErrorDetail(err, t('common:errors.loadFailed')),
      })
    }
  }, [addNotification, t])

  useEffect(() => {
    load(true)
    loadLists()
    const id = setInterval(() => load(false), 5000)
    return () => clearInterval(id)
  }, [load, loadLists])

  useEffect(() => {
    if (!listenersLoaded || !status || portsDirty.current) return
    const listenerPorts = listenerPortGroups(listenerRows).map((g) => g.port)
    if (!shouldMigrateLegacyPorts(status.settings.ports, listenerPorts, status.ports_user_configured === true)) {
      return
    }
    setDraft((cur) => (cur && !samePorts(cur.ports, listenerPorts) ? { ...cur, ports: listenerPorts } : cur))
  }, [listenersLoaded, listenerRows, status])

  if (!status || !draft) return null

  const x = (k: string, opts?: Record<string, unknown>) =>
    opts ? t(`pages:systemPolicyAgent.xdp.${k}`, opts) : t(`pages:systemPolicyAgent.xdp.${k}`)
  const agent = status.agent
  const ready = status.preflight.ready
  const sidecar = agent?.sidecar
  const stats = Object.entries(agent?.stats ?? {})
  const cidrOptions = mergeListOptions(
    networkLists.map((l) => ({ name: l.name })),
    draft.cidr_lists,
    x('listMissing'),
  )
  const ja4tOptions = mergeListOptions(
    ja4Lists.map((l) => ({ name: l.name, hint: x('ja4tCount', { count: ja4tCount(l) }) })),
    draft.ja4t_lists,
    x('listMissing'),
  )
  const portOptions = mergeListOptions(
    listenerPortGroups(listenerRows).map((g) => ({
      name: String(g.port),
      hint: g.names.join(', '),
    })),
    draft.ports.map(String),
    x('portNotOnListener'),
  )

  const save = async () => {
    if (!draft.ports.length) {
      addNotification({ type: 'error', title: x('title'), message: x('portsRequired') })
      return
    }
    setSaving(true)
    try {
      const res = await xdpGuard.updateSettings({
        ...draft,
        ports: draft.ports,
        cidr_lists: draft.cidr_lists,
        ja4t_lists: draft.ja4t_lists,
        allow_cidrs: (draft.allow_cidrs ?? []).map((v) => v.trim()).filter(Boolean),
      })
      setDraft(res.data)
      addNotification({ type: 'success', title: x('title'), message: x('saved') })
      void notifyConfigChanged()
      await load(true)
      await loadLists()
    } catch (err) {
      addNotification({ type: 'error', title: x('title'), message: getErrorDetail(err) })
    } finally {
      setSaving(false)
    }
  }

  const restart = async () => {
    try {
      await restartService('xdp-guard')
      addNotification({ type: 'success', title: x('title'), message: x('restarted') })
    } catch (err) {
      addNotification({ type: 'error', title: x('title'), message: getErrorDetail(err) })
    }
  }

  const modeSelect = (label: string, key: 'mode' | 'ja4t_mode', tooltip: string) => (
    <label className="block text-sm">
      <LabelWithTooltip tooltip={tooltip} className="flex items-center gap-1.5" textClassName="text-xs text-muted-foreground">
        {label}
      </LabelWithTooltip>
      <select
        className="input w-full mt-1"
        aria-label={label}
        value={draft[key]}
        onChange={(e) => setDraft({ ...draft, [key]: e.target.value as XdpMode })}
      >
        <option value="off">{x('modeOff')}</option>
        <option value="monitor">{x('modeMonitor')}</option>
        <option value="enforce" disabled={!ready && draft[key] !== 'enforce'}>
          {x('modeEnforce')}
        </option>
      </select>
    </label>
  )

  return (
    <div className="rounded-lg border border-border bg-card shadow-sm p-4 space-y-4" data-testid="xdp-guard-card">
      <div className="flex items-center justify-between gap-2">
        <h3 className="text-sm font-semibold text-secondary-foreground flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-primary" /> {x('title')}
        </h3>
        <div className="flex items-center gap-2">
          <Badge variant={!status.settings.enabled ? 'default' : ready ? 'success' : 'warning'}>
            {!status.settings.enabled ? x('disabled') : ready ? x('ready') : x('notReady')}
          </Badge>
          <button className="btn-secondary text-xs" onClick={restart}>
            {x('restart')}
          </button>
        </div>
      </div>
      <p className="text-sm text-muted-foreground">{x('description')}</p>

      {status.realip_active && (
        <p className="text-xs rounded-md border border-amber-800/50 bg-amber-900/10 text-amber-300 px-3 py-2">
          {x('realipNote')}
        </p>
      )}

      <div>
        <h4 className="text-xs font-semibold text-muted-foreground mb-1">{x('preflight')}</h4>
        <ul className="space-y-1 text-xs">
          {status.preflight.checks.map((c) => (
            <li key={c.id} className="flex items-start gap-2">
              <Badge size="sm" variant={c.ok ? (c.level === 'warn' ? 'warning' : 'success') : 'error'}>
                {c.ok ? (c.level === 'warn' ? x('warning') : 'OK') : 'FAIL'}
              </Badge>
              <span>{c.message}</span>
            </li>
          ))}
        </ul>
      </div>

      {agent?.active && (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-4 gap-3">
            <Stat label={x('mirroredIps')} value={agent.mirrored?.ips ?? 0} />
            <Stat label={x('mirroredJa4t')} value={agent.mirrored?.ja4t ?? 0} />
            <Stat label={x('mirroredCidrs')} value={agent.mirrored?.cidrs ?? 0} />
            {status.settings.mirror_crowdsec && <Stat label={x('mirroredCrowdsec')} value={agent.mirrored?.crowdsec ?? 0} />}
            <Stat
              label={x('skippedRows')}
              value={agent.mirrored?.skipped_list_rows ?? 0}
              warn={(agent.mirrored?.skipped_list_rows ?? 0) > 0}
            />
            <Stat
              label={x('queueOverflow')}
              value={agent.queue?.overflow ?? 0}
              warn={(agent.queue?.overflow ?? 0) > 0}
            />
            <Stat
              label={x('writeErrors')}
              value={agent.queue?.errors ?? 0}
              warn={(agent.queue?.errors ?? 0) > 0}
            />
            <Stat label={x('reconciles')} value={agent.queue?.reconciles ?? 0} />
          </div>

          {sidecar?.ifaces && sidecar.ifaces.length > 0 && (
            <div className="overflow-x-auto">
              <h4 className="text-xs font-semibold text-muted-foreground mb-1">{x('interfaces')}</h4>
              <table className="w-full text-xs text-start">
                <thead className="text-muted-foreground border-b border-border">
                  <tr>
                    <th className="py-1 pe-2">{x('iface')}</th>
                    <th className="py-1 pe-2">{x('attachMode')}</th>
                    <th className="py-1">{x('lastError')}</th>
                  </tr>
                </thead>
                <tbody>
                  {sidecar.ifaces.map((i) => (
                    <tr key={i.name} className="border-b border-border/40">
                      <td className="py-1.5 pe-2 font-mono">{i.name}</td>
                      <td className="py-1.5 pe-2">{x(['native', 'generic'].includes(i.mode) ? i.mode : 'unknown')}</td>
                      <td className="py-1.5 text-muted-foreground">{i.error || '-'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {(agent.occupancy?.length ?? 0) > 0 && (
            <div className="overflow-x-auto">
              <h4 className="text-xs font-semibold text-muted-foreground mb-1">{x('occupancy')}</h4>
              <table className="w-full text-xs text-start">
                <thead className="text-muted-foreground border-b border-border">
                  <tr>
                    <th className="py-1 pe-2">{x('map')}</th>
                    <th className="py-1">{x('used')}</th>
                  </tr>
                </thead>
                <tbody>
                  {agent.occupancy!.map((o) => (
                    <tr key={o.map} className="border-b border-border/40">
                      <td className="py-1.5 pe-2 font-mono">{o.map}</td>
                      <td className="py-1.5 tabular-nums">
                        {o.used} / {o.capacity}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {stats.length > 0 && (
            <div className="overflow-x-auto">
              <h4 className="text-xs font-semibold text-muted-foreground mb-1">{x('drops')}</h4>
              <table className="w-full text-xs text-start">
                <thead className="text-muted-foreground border-b border-border">
                  <tr>
                    <th className="py-1 pe-2">{x('reason')}</th>
                    <th className="py-1 pe-2">{x('packets')}</th>
                    <th className="py-1">{x('bytes')}</th>
                  </tr>
                </thead>
                <tbody>
                  {stats.map(([name, s]) => (
                    <tr key={name} className="border-b border-border/40">
                      <td className="py-1.5 pe-2 font-mono">{name}</td>
                      <td className="py-1.5 pe-2 tabular-nums">{s.packets}</td>
                      <td className="py-1.5 tabular-nums">{s.bytes}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}

      {(agent?.last_error || sidecar?.last_error) && (
        <p className="text-xs text-amber-300 break-all">
          {x('lastError')}: {agent?.last_error || sidecar?.last_error}
        </p>
      )}

      <div className="space-y-3 border-t border-border pt-3">
        <h4 className="text-xs font-semibold text-muted-foreground">{x('settings')}</h4>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            className="rounded border-border"
            checked={draft.enabled}
            onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })}
          />
          {x('enable')}
          <InfoTooltip content={x('tooltips.enable')} />
        </label>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {modeSelect(x('ipMode'), 'mode', x('tooltips.ipMode'))}
          {modeSelect(x('ja4tMode'), 'ja4t_mode', x('tooltips.ja4tMode'))}
          <div>
            <ListMultiSelect
              label={x('ports')}
              tooltip={x('tooltips.ports')}
              options={portOptions}
              selected={draft.ports.map(String)}
              onChange={(vals) => {
                portsDirty.current = true
                setDraft({ ...draft, ports: vals.map(Number).sort((a, b) => a - b) })
              }}
              emptyLabel={x('portsEmpty')}
              noneLabel={x('listsNone')}
            />
            <span className="text-xs text-muted-foreground">{x('portsHint')}</span>
          </div>
          <label className="block text-sm">
            <LabelWithTooltip tooltip={x('tooltips.maxTtl')} className="flex items-center gap-1.5" textClassName="text-xs text-muted-foreground">
              {x('maxTtl')}
            </LabelWithTooltip>
            <input
              type="number"
              className="input w-full mt-1"
              aria-label={x('maxTtl')}
              value={draft.max_ttl_secs}
              onChange={(e) => setDraft({ ...draft, max_ttl_secs: Number(e.target.value) })}
            />
          </label>
          <label className="block text-sm">
            <LabelWithTooltip tooltip={x('tooltips.sampleRate')} className="flex items-center gap-1.5" textClassName="text-xs text-muted-foreground">
              {x('sampleRate')}
            </LabelWithTooltip>
            <input
              type="number"
              className="input w-full mt-1"
              aria-label={x('sampleRate')}
              value={draft.sample_rate}
              onChange={(e) => setDraft({ ...draft, sample_rate: Number(e.target.value) })}
            />
          </label>
          <div className="self-end space-y-2 pb-2">
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                className="rounded border-border"
                checked={draft.mirror_rate_bans}
                onChange={(e) => setDraft({ ...draft, mirror_rate_bans: e.target.checked })}
              />
              {x('mirrorRate')}
              <InfoTooltip content={x('tooltips.mirrorRate')} />
            </label>
            <label className="flex items-center gap-2 text-sm cursor-pointer">
              <input
                type="checkbox"
                className="rounded border-border"
                checked={draft.mirror_crowdsec ?? false}
                onChange={(e) => setDraft({ ...draft, mirror_crowdsec: e.target.checked })}
              />
              {x('mirrorCrowdsec')}
              <InfoTooltip content={x('tooltips.mirrorCrowdsec')} />
            </label>
          </div>
          <ListMultiSelect
            label={x('cidrLists')}
            tooltip={x('tooltips.cidrLists')}
            options={cidrOptions}
            selected={draft.cidr_lists}
            onChange={(cidr_lists) => setDraft({ ...draft, cidr_lists })}
            emptyLabel={x('listsEmptyNetwork')}
            noneLabel={x('listsNone')}
          />
          <ListMultiSelect
            label={x('ja4tLists')}
            tooltip={x('tooltips.ja4tLists')}
            options={ja4tOptions}
            selected={draft.ja4t_lists}
            onChange={(ja4t_lists) => setDraft({ ...draft, ja4t_lists })}
            emptyLabel={x('listsEmptyJa4')}
            noneLabel={x('listsNone')}
          />
        </div>
        <p className="text-xs text-muted-foreground">{x('listsHint')}</p>
        <label className="block text-sm">
          <LabelWithTooltip tooltip={x('tooltips.allowCidrs')} className="flex items-center gap-1.5" textClassName="text-xs text-muted-foreground">
            {x('allowCidrs')}
          </LabelWithTooltip>
          <textarea
            className="input w-full mt-1 font-mono"
            rows={3}
            aria-label={x('allowCidrs')}
            placeholder="203.0.113.0/24"
            value={(draft.allow_cidrs ?? []).join('\n')}
            onChange={(e) => setDraft({ ...draft, allow_cidrs: e.target.value.split('\n') })}
          />
          <span className="text-xs text-muted-foreground">{x('allowCidrsHint')}</span>
        </label>
        <button className="btn-primary text-sm" onClick={save} disabled={saving}>
          {x('save')}
        </button>
      </div>
    </div>
  )
}
