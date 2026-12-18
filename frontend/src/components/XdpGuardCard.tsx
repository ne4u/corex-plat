import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ShieldAlert } from 'lucide-react'
import { xdpGuard, restartService, getErrorDetail } from '../services/api'
import { useNotifications } from '../contexts/NotificationContext'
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
  cidr_lists: string[]
  ja4t_lists: string[]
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
  mirrored?: { ips?: number; ja4t?: number; cidrs?: number; skipped_list_rows?: number }
  queue?: { overflow?: number; errors?: number; reconciles?: number }
  stats?: Record<string, { packets: number; bytes: number }>
  occupancy?: Array<{ map: string; used: number; capacity: number }>
  sidecar?: { kernel?: string; last_error?: string | null; ifaces?: IfaceStatus[] } | null
}

interface XdpStatus {
  settings: XdpSettings
  realip_active: boolean
  agent: AgentXdp | null
  preflight: { ready: boolean; checks: Check[] }
}

const parseList = (v: string) =>
  v
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)

function Stat({ label, value, warn }: { label: string; value: string | number; warn?: boolean }) {
  return (
    <div className="rounded-md border border-border/60 bg-background/40 px-3 py-2">
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className={`mt-0.5 text-sm font-semibold tabular-nums ${warn ? 'text-amber-400' : ''}`}>{value}</div>
    </div>
  )
}

export default function XdpGuardCard() {
  const { t } = useTranslation(['pages', 'common'])
  const { addNotification } = useNotifications()
  const [status, setStatus] = useState<XdpStatus | null>(null)
  const [draft, setDraft] = useState<XdpSettings | null>(null)
  const [ports, setPorts] = useState('')
  const [cidrLists, setCidrLists] = useState('')
  const [ja4tLists, setJa4tLists] = useState('')
  const [saving, setSaving] = useState(false)

  const load = useCallback(
    async (resetDraft: boolean) => {
      try {
        const res = await xdpGuard.status()
        const data = res.data as XdpStatus
        setStatus(data)
        if (resetDraft) {
          setDraft(data.settings)
          setPorts(data.settings.ports.join(', '))
          setCidrLists(data.settings.cidr_lists.join(', '))
          setJa4tLists(data.settings.ja4t_lists.join(', '))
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

  useEffect(() => {
    load(true)
    const id = setInterval(() => load(false), 5000)
    return () => clearInterval(id)
  }, [load])

  if (!status || !draft) return null

  const x = (k: string) => t(`pages:systemPolicyAgent.xdp.${k}`)
  const agent = status.agent
  const ready = status.preflight.ready
  const sidecar = agent?.sidecar
  const stats = Object.entries(agent?.stats ?? {})

  const save = async () => {
    setSaving(true)
    try {
      const portList = parseList(ports).map((p) => Number(p))
      const res = await xdpGuard.updateSettings({
        ...draft,
        ports: portList,
        cidr_lists: parseList(cidrLists),
        ja4t_lists: parseList(ja4tLists),
      })
      setDraft(res.data)
      addNotification({ type: 'success', title: x('title'), message: x('saved') })
      await load(true)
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

  const modeSelect = (label: string, key: 'mode' | 'ja4t_mode') => (
    <label className="block text-sm">
      <span className="text-xs text-muted-foreground">{label}</span>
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
        </label>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          {modeSelect(x('ipMode'), 'mode')}
          {modeSelect(x('ja4tMode'), 'ja4t_mode')}
          <label className="block text-sm">
            <span className="text-xs text-muted-foreground">{x('ports')}</span>
            <input
              className="input w-full mt-1 font-mono"
              aria-label={x('ports')}
              value={ports}
              onChange={(e) => setPorts(e.target.value)}
            />
            <span className="text-xs text-muted-foreground">{x('portsHint')}</span>
          </label>
          <label className="block text-sm">
            <span className="text-xs text-muted-foreground">{x('maxTtl')}</span>
            <input
              type="number"
              className="input w-full mt-1"
              aria-label={x('maxTtl')}
              value={draft.max_ttl_secs}
              onChange={(e) => setDraft({ ...draft, max_ttl_secs: Number(e.target.value) })}
            />
          </label>
          <label className="block text-sm">
            <span className="text-xs text-muted-foreground">{x('sampleRate')}</span>
            <input
              type="number"
              className="input w-full mt-1"
              aria-label={x('sampleRate')}
              value={draft.sample_rate}
              onChange={(e) => setDraft({ ...draft, sample_rate: Number(e.target.value) })}
            />
          </label>
          <label className="flex items-center gap-2 text-sm cursor-pointer self-end pb-2">
            <input
              type="checkbox"
              className="rounded border-border"
              checked={draft.mirror_rate_bans}
              onChange={(e) => setDraft({ ...draft, mirror_rate_bans: e.target.checked })}
            />
            {x('mirrorRate')}
          </label>
          <label className="block text-sm">
            <span className="text-xs text-muted-foreground">{x('cidrLists')}</span>
            <input
              className="input w-full mt-1 font-mono"
              aria-label={x('cidrLists')}
              value={cidrLists}
              onChange={(e) => setCidrLists(e.target.value)}
            />
          </label>
          <label className="block text-sm">
            <span className="text-xs text-muted-foreground">{x('ja4tLists')}</span>
            <input
              className="input w-full mt-1 font-mono"
              aria-label={x('ja4tLists')}
              value={ja4tLists}
              onChange={(e) => setJa4tLists(e.target.value)}
            />
          </label>
        </div>
        <p className="text-xs text-muted-foreground">{x('listsHint')}</p>
        <button className="btn-primary text-sm" onClick={save} disabled={saving}>
          {x('save')}
        </button>
      </div>
    </div>
  )
}
