import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { History, Plus, RefreshCw } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Coverage, coverageOf, limitsBeside, modeOf, problemsOf, WafData, WafPolicy } from '../../lib/waf'
import { cn } from '../../lib/utils'
import OrderedTable, { OrderedTableProps } from '../OrderedTable'
import { Problem, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton } from '../ui'
import CrsMissing from './CrsMissing'

const MODE_VARIANT = { block: 'success', detect: 'warning', off: 'default' } as const
const LINK = 'text-primary hover:underline'

export interface Health {
  agent_reachable: boolean
  agent_latency_ms: number | null
  config_present: boolean
  last_error: string | null
}

export function ModeBadge({ policy }: { policy: WafPolicy }) {
  const { t } = useTranslation('pages')
  const mode = modeOf(policy)
  return <Badge size="sm" variant={MODE_VARIANT[mode]} className="whitespace-nowrap">{t(`waf.modes.${mode}`)}</Badge>
}

function Signatures({ policy, data, busy, onRefresh }: { policy: WafPolicy; data: WafData; busy: boolean; onRefresh: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const known = ['crs', 'custom', 'remote'].includes(policy.rule_set)
  return (
    <>
      <div className="flex items-center gap-1">
        {known ? t(`pages:waf.ruleSets.${policy.rule_set}`) : policy.rule_set}
        {policy.rule_set === 'crs' && data.crs?.active_version && ` ${data.crs.active_version}`}
        {policy.rule_set === 'remote' && <IconButton icon={RefreshCw} aria-label={t('pages:waf.policies.download')} disabled={busy} onClick={onRefresh} />}
      </div>
      <div className="mt-1 text-xs text-muted-foreground">
        {policy.rule_set === 'remote' && policy.rule_set_last_updated_at && <div>{t('pages:waf.policies.downloaded', { time: formatDateTime(policy.rule_set_last_updated_at) })}</div>}
        {policy.rule_set !== 'custom' && policy.sec_rules?.trim() && <div>{t('pages:waf.policies.plusOwn')}</div>}
      </div>
    </>
  )
}

interface Props extends OrderedTableProps<WafPolicy> {
  data: WafData
  health: Health | null
  onAdd: (listenerId?: number) => void
  onVersions: (policy: WafPolicy) => void
  onRefresh: (policy: WafPolicy) => void
}

export default function PoliciesTab({ data, health, onAdd, onVersions, onRefresh, ...table }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const coverage = coverageOf(data)
  const { policies } = data

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:waf.tabs.policies')} description={t('pages:waf.policies.description')} />

      {health && !health.agent_reachable && <Warning>{t('pages:waf.status.agentDown')}</Warning>}
      <CrsMissing data={data} />

      {policies.length === 0 ? (
        <div className="space-y-3 rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">
          <p>{t('pages:waf.policies.empty')}</p>
          <Button icon={Plus} onClick={() => onAdd()}>{t('pages:waf.addPolicy')}</Button>
        </div>
      ) : (
        <OrderedTable
          {...table}
          extra={(policy) => <IconButton icon={History} aria-label={t('pages:waf.versions.title')} onClick={() => onVersions(policy)} />}
          headers={(
            <>
              <Th>{t('pages:securityRules.tableHeaders.name')}</Th>
              <Th>{t('pages:waf.policies.protects')}</Th>
              <Th>{t('pages:waf.policies.signatures')}</Th>
              <Th>{t('pages:waf.policies.onAttack')}</Th>
              <Th>{t('pages:waf.policies.sensitivity')}</Th>
            </>
          )}
          cells={(p, dim) => {
            const covers = coverage.filter(({ decides, adds }) => decides === p || adds.includes(p))
            // Then its own mode and sensitivity count for nothing.
            const deciders = covers.length > 0 && covers.every(({ decides }) => decides !== p) ? [...new Set(covers.map(({ decides }) => decides!.name))].join(', ') : ''
            const exceptions = data.exceptions.filter((ex) => ex.waf_rule_id === p.id).length
            const mode = modeOf(p)
            return (
              <>
                <td className={cn(dim, 'max-w-64 [overflow-wrap:anywhere]')}>
                  <div className="font-medium">{p.name}</div>
                  {exceptions > 0 && <div className="mt-1 text-xs"><Link to={`/waf?tab=exceptions&policy=${p.id}`} className={LINK}>{t('pages:waf.policies.exceptions', { number: exceptions })}</Link></div>}
                  {/* The one about the CRS is above the table. */}
                  {problemsOf(p, data).filter((problem) => problem !== 'crsMissing').map((problem) => (
                    <Problem key={problem}>{t(`pages:waf.problems.${problem}`)}{problem === 'remoteFailed' && ` ${p.rule_set_last_error}`}{problem === 'badSignature' && ` ${p.signature_problem}`}</Problem>
                  ))}
                </td>
                <td className={dim}>
                  {p.listener_id === null ? t('pages:rateLimits.modal.allListeners') : data.listeners.find(({ id }) => id === p.listener_id)?.name ?? `#${p.listener_id}`}
                  <div className="mt-1 space-y-0.5 text-xs text-muted-foreground">
                    {p.backend_id !== null && <div>{t('pages:waf.policies.backend', { name: data.backends.find(({ id }) => id === p.backend_id)?.name ?? `#${p.backend_id}` })}</div>}
                    {p.path_pattern && p.path_pattern !== '/' && <div>{t('pages:waf.policies.onlyPath', { path: p.path_pattern.replace(/\*+$/, '') })}</div>}
                    {p.content_types && <div>{t('pages:waf.policies.onlyTypes', { types: p.content_types })}</div>}
                  </div>
                </td>
                <td className={dim}><Signatures policy={p} data={data} busy={table.busy} onRefresh={() => onRefresh(p)} /></td>
                {deciders ? (
                  <td colSpan={2} className={cn(dim, 'max-w-56 text-xs text-muted-foreground')}>{t('pages:waf.policies.onlyAdds', { names: deciders })}{p.rate_enabled && limitsBeside(p, covers.map(({ decides, adds }) => [decides!, ...adds])) && ` ${t('pages:waf.policies.limitApplies')}`}</td>
                ) : (
                  <>
                    <td className={dim}>
                      <ModeBadge policy={p} />
                      <div className="mt-1 text-xs text-muted-foreground">
                        {mode === 'block' && p.action !== 'block' && <div>{t(`pages:waf.actions.${p.action}`)}</div>}
                        {mode === 'block' && p.action === 'block' && <div>{t('pages:waf.policies.status', { status: p.status_code ?? 403 })}</div>}
                        {mode === 'detect' && <Link to={`/logs?tab=events&module=waf&result=wouldBlock${p.listener_id ? `&listener=${p.listener_id}` : ''}`} className={LINK}>{t('pages:waf.policies.wouldBlock')}</Link>}
                        {p.fail_open && <div>{t('pages:waf.policies.failOpen')}</div>}
                      </div>
                    </td>
                    <td className={cn(dim, 'whitespace-nowrap')}>
                      {p.rule_set === 'crs' ? (
                        <>
                          {t(`pages:waf.levels.${p.paranoia_level}`)}
                          <div className="mt-1 text-xs text-muted-foreground">{t('pages:waf.policies.fromScore', { score: p.inbound_anomaly_threshold })}</div>
                        </>
                      ) : '—'}
                    </td>
                  </>
                )}
              </>
            )
          }}
        />
      )}

      {policies.length > 0 && coverage.length > 0 && <Listeners coverage={coverage} onAdd={onAdd} />}

      {health?.agent_reachable && (
        <p className="text-xs text-muted-foreground">
          {t('pages:waf.status.agentUp', { ms: Math.round(health.agent_latency_ms ?? 0) })}
          {health.last_error && ` ${health.last_error}`}
        </p>
      )}
    </div>
  )
}

/** Several policies can be for one listener. This is what comes of it. */
function Listeners({ coverage, onAdd }: { coverage: Coverage[]; onAdd: (listenerId: number) => void }) {
  const { t } = useTranslation('pages')
  return (
    <div className="space-y-2">
      <TabHeader title={t('waf.coverage.title')} description={t('waf.coverage.description')} />
      <TableCard className="min-w-[40rem]">
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="ps-4">{t('waf.coverage.listener')}</Th>
            <Th>{t('waf.coverage.result')}</Th>
            <Th>{t('waf.coverage.decides')}</Th>
            <Th>{t('waf.coverage.adds')}</Th>
          </tr>
        </thead>
        <tbody>
          {coverage.map(({ listener, decides, adds }) => (
            <tr key={listener.id} className="border-b border-border last:border-0">
              <td className="py-2.5 pe-4 ps-4 font-medium">{listener.name}</td>
              <td className="py-2.5 pe-4">{decides ? <ModeBadge policy={decides} /> : <Badge size="sm" variant="error">{t('waf.coverage.none')}</Badge>}</td>
              <td className="py-2.5 pe-4">
                {decides ? decides.name : <button type="button" className={LINK} onClick={() => onAdd(listener.id)}>{t('waf.addPolicy')}</button>}
              </td>
              <td className="py-2.5 pe-4 text-muted-foreground">{adds.map(({ name }) => name).join(', ') || '—'}</td>
            </tr>
          ))}
        </tbody>
      </TableCard>
    </div>
  )
}
