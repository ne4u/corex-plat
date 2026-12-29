import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Clock, Plus, WandSparkles } from 'lucide-react'
import { businessLogic, listeners, rateLimits, settings, xdpGuard } from '../services/api'
import { LoadState } from '../components/apiArmor/shared'
import type { LogicLogin } from '../components/businessLogic/model'
import { TabHeader } from '../components/pageProtect/layout'
import LimitDialog, { LimitFields } from '../components/rateLimits/LimitDialog'
import LimitTable from '../components/rateLimits/LimitTable'
import { Button } from '../components/ui'
import RateLimitWizard from '../components/wizard/RateLimitWizard'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'
import { missesCrowdsec, XdpState } from '../lib/crowdsec'
import { countsOf, LimitsData, onHits, pathOf, RateLimit } from '../lib/rateLimits'
import { moveRule } from '../lib/securityRules'

/** For the filter: only limits that name no listener. */
const UNSCOPED = 'global'

async function loadData(): Promise<LimitsData> {
  const [{ data: limits }, edges, noAsn, noLogins] = await Promise.all([
    rateLimits.list(), listeners.list(),
    // Of what cannot be loaded, nothing is known to be missing.
    settings.getGeoipStatus().then(
      ({ data }) => !(data.databases ?? []).some((one: { name: string; exists: boolean }) => one.name === 'ASN' && one.exists), () => false,
    ),
    businessLogic.logins().then(({ data }) => !(data as LogicLogin[]).some(({ enabled }) => enabled), () => false),
  ])
  const crowdsecOff = await missesCrowdsec((limits as RateLimit[]).filter((r) => r.limit_type === 'advanced'))
  return { limits, listeners: edges.data, noAsn, noLogins, crowdsecOff }
}

// Asks the agent, so the page does not wait for it.
const loadXdp = (): Promise<XdpState | null> => xdpGuard.status().then((res) => res.data, () => null)

export default function RateLimits() {
  const { t } = useTranslation(['pages', 'common'])
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const { data: xdp } = useLoad(loadXdp)
  const [dialog, setDialog] = useState<{ limit?: RateLimit; isNew: boolean } | null>(null)
  const [wizard, setWizard] = useState(false)
  const [search, setSearch] = useState('')
  const [listener, setListener] = useState('')

  const limits = data?.limits ?? []
  const text = search.trim().toLowerCase()
  const isShown = (r: RateLimit) =>
    (!text || [r.name, r.expression, pathOf(r)].some((one) => one?.toLowerCase().includes(text)))
    && (!listener || !r.listener_id || String(r.listener_id) === listener)
  const shown = limits.filter(isShown)

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const save = async (fields: LimitFields) => {
    const { limit, isNew } = dialog!
    if (limit && !isNew) await rateLimits.update(limit.id, { ...fields })
    else await rateLimits.create({ ...fields })
    await changed()
  }

  const tableOf = (afterWaf: boolean) => {
    const inTable = (r: RateLimit) => onHits(countsOf(r)) === afterWaf
    const rows = shown.filter(inTable)
    return rows.length > 0 && (
      <LimitTable
        data={data!}
        rows={rows}
        all={limits.filter(inTable)}
        busy={busy}
        onMove={(limit, target) => void run(limit.name, async () => {
          await rateLimits.reorder(moveRule(limits.map(({ id }) => id), limit.id, target.id))
          await changed()
        })}
        onEdit={(limit) => setDialog({ limit, isNew: false })}
        onCopy={(limit) => setDialog({ limit, isNew: true })}
        onToggle={(limit, enabled) => void run(limit.name, async () => {
          await rateLimits.update(limit.id, { enabled })
          await changed()
        })}
        onRemove={(limit) => void confirmDelete(t('rateLimits.confirmDelete', { name: limit.name }), () => rateLimits.remove(limit.id), changed)}
      />
    )
  }
  const before = tableOf(false)
  const after = tableOf(true)

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><Clock className="h-5 w-5 text-primary" /> {t('rateLimits.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" icon={WandSparkles} onClick={() => setWizard(true)}>{t('wizards.common.launch')}</Button>
          <Button icon={Plus} disabled={!data} onClick={() => setDialog({ isNew: true })}>{t('rateLimits.addRateLimit')}</Button>
        </div>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('rateLimits.description')}</p>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && limits.length === 0 && (
        <p className="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">{t('rateLimits.noLimitsYet')}</p>
      )}

      {limits.length > 0 && (
        <div className="flex flex-wrap items-center gap-2">
          <input type="search" className="input !w-64" aria-label={t('rateLimits.search')} placeholder={t('rateLimits.search')} value={search} onChange={(e) => setSearch(e.target.value)} />
          <select className="input !w-auto" aria-label={t('rateLimits.listener')} value={listener} onChange={(e) => setListener(e.target.value)}>
            <option value="">{t('rateLimits.showAll')}</option>
            <option value={UNSCOPED}>{t('rateLimits.globalOnly')}</option>
            {data?.listeners.map((one) => <option key={one.id} value={one.id}>{t('securityRules.usedOn', { name: one.name })}</option>)}
          </select>
          <span className="ms-auto text-sm text-muted-foreground">
            {shown.length < limits.length
              ? t('rateLimits.shownOf', { shown: shown.length, total: limits.length })
              : t('rateLimits.limitsOn', { on: limits.filter(({ enabled }) => enabled).length, total: limits.length })}
          </span>
        </div>
      )}
      {limits.length > 0 && shown.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{t('rateLimits.noMatches')}</p>}

      {/* The usual case, no limit that counts hits, needs no title. */}
      {before && after && <TabHeader title={t('rateLimits.phases.before')} />}
      {before}
      {after && <TabHeader title={t('rateLimits.phases.after')} description={t('rateLimits.phases.afterText')} />}
      {after}

      {data && dialog && <LimitDialog data={data} xdp={xdp} limit={dialog.limit} isNew={dialog.isNew} onSave={save} onClose={() => setDialog(null)} />}
      {wizard && <RateLimitWizard onClose={() => setWizard(false)} onDone={() => void changed()} />}
    </div>
  )
}
