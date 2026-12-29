import { useTranslation } from 'react-i18next'
import { Send } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { ha } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import AutoRefresh from '../logging/AutoRefresh'
import { useAutoRefresh } from '../logging/useAutoRefresh'
import { EmptyRow, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import HaForm from './HaForm'

interface Health {
  ha_enabled: boolean
  swarm_mode?: boolean
  haproxy_instances: { name: string; url: string; available: boolean; version?: string | null; current_connections?: number | null; keepalived_state?: string | null; error?: string | null }[]
  valkey_nodes: { role: string; host: string; available: boolean; error?: string | null }[]
  agent_instances: { name: string; state: string; error?: string | null }[]
  error?: string | null
}

const load = (): Promise<Health> => ha.getHealth().then(({ data }) => data)

/** Several nodes that stand in for each other: how they are, and how they are set up. */
export default function HaTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data: health, error, reload } = useLoad(load)
  const refresh = useAutoRefresh(reload, 5000, 'system.autoRefresh')
  const { busy, run } = useAction()

  const apply = () => void run(t('pages:systemHa.title'), async () => {
    const { data } = await ha.apply()
    await reload()
    if (data.status !== 'ok') throw new Error(data.error || t('pages:systemHa.applyFailed'))
  }, t('pages:systemHa.applySuccess'))

  const nodes = health && [
    ...health.haproxy_instances.map(({ name, url, available, version, current_connections: connections, keepalived_state: vip, error: problem }) => ({
      kind: 'edge',
      name,
      up: available,
      // The node that holds the virtual address.
      role: vip || (health.swarm_mode ? t('pages:systemHa.swarmVip') : ''),
      details: [url, version && `v${version}`, connections != null && `${t('pages:systemHa.connections')}: ${connections}`],
      problem,
    })),
    ...health.agent_instances.map(({ name, state, error: problem }) => ({ kind: 'agent', name, up: state === 'UP', role: '', details: [], problem })),
    ...health.valkey_nodes.map(({ host, role, available, error: problem }) => ({ kind: 'valkey', name: host, up: available, role, details: [], problem })),
  ]

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:systemHa.title')} description={t('pages:systemHa.description')}>
        {health?.ha_enabled && (
          <>
            <Button size="sm" variant="secondary" icon={Send} disabled={busy} onClick={apply}>{t(busy ? 'pages:systemHa.applying' : 'pages:systemHa.apply')}</Button>
            <AutoRefresh {...refresh} />
          </>
        )}
      </TabHeader>
      <LoadState loaded={!!health} error={error || health?.error || ''} onRetry={() => void reload()} />
      {health && !health.ha_enabled && !health.error && (
        <Warning>
          <p>{t('pages:systemHa.disabled')}</p>
          <p className="text-muted-foreground">{t('pages:systemHa.disabledHint')}</p>
        </Warning>
      )}

      {health?.ha_enabled && nodes && (
        <>
          <TableCard className="min-w-[40rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:systemHa.node')}</Th>
                <Th>{t('pages:systemHa.kind')}</Th>
                <Th>{t('common:table.status')}</Th>
                <Th>{t('common:actions.details')}</Th>
              </tr>
            </thead>
            <tbody>
              {nodes.length === 0 && <EmptyRow colSpan={4}>{t('pages:systemHa.noNodes')}</EmptyRow>}
              {nodes.map(({ kind, name, up, role, details, problem }, i) => (
                <tr key={i} className="border-b border-border align-top last:border-0">
                  <td className="py-2.5 pe-4 ps-4 font-medium [overflow-wrap:anywhere]">{name}</td>
                  <td className="py-2.5 pe-4">{t(`pages:systemHa.kinds.${kind}`)}</td>
                  <td className="space-x-1.5 whitespace-nowrap py-2.5 pe-4 rtl:space-x-reverse">
                    <Badge variant={up ? 'success' : 'error'}>{t(up ? 'common:status.up' : 'common:status.down')}</Badge>
                    {role && <Badge variant={/^master$/i.test(role) ? 'info' : 'default'}>{role}</Badge>}
                  </td>
                  <td className="py-2.5 pe-4 text-muted-foreground [overflow-wrap:anywhere]">
                    {details.filter(Boolean).join(' · ') || !problem && '–'}
                    {problem && <p className="text-red-400"><bdi>{problem}</bdi></p>}
                  </td>
                </tr>
              ))}
            </tbody>
          </TableCard>
          <HaForm swarm={!!health.swarm_mode} />
        </>
      )}
    </div>
  )
}
