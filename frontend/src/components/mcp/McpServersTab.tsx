import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ListTree, Package, Pencil, Plus, RefreshCw, Trash2 } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { usePollWhenVisible } from '../../hooks/usePollWhenVisible'
import { McpServer, serverName, Team, teamName } from '../../lib/mcp'
import { cn } from '../../lib/utils'
import { mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Dot, EmptyRow, Problem, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, Menu, Switch } from '../ui'
import MarketplaceDialog from './MarketplaceDialog'
import ServerDetails from './ServerDetails'
import ServerDialog, { ServerFields } from './ServerDialog'
import { NoTeam } from './shared'

const load = async (): Promise<{ servers: McpServer[]; teams: Team[] }> => {
  const [servers, teams] = await Promise.all([mcp.servers.list(), mcp.teams.list()])
  return { servers: servers.data, teams: teams.data }
}

/** Its first check is not over yet. */
const isPending = (server: McpServer) => server.enabled && !server.last_catalog_at && !server.last_error

function Status({ server }: { server: McpServer }) {
  const { t } = useTranslation(['pages', 'common'])
  if (!server.enabled) return <span className="text-muted-foreground">{t('common:status.off')}</span>
  const health = server.health_status
  if (health === 'healthy') return <Badge size="sm" variant="success">{t('pages:mcpGateway.servers.health.healthy')}</Badge>
  if (health === 'unhealthy' || server.last_error) return <Badge size="sm" variant="error">{t('pages:mcpGateway.servers.health.unhealthy')}</Badge>
  if (health === 'stopped') return <Badge size="sm" variant="warning">{t('pages:mcpGateway.servers.health.stopped')}</Badge>
  if (health === 'starting' || isPending(server)) return <Badge size="sm" variant="info">{t('pages:mcpGateway.servers.health.starting')}</Badge>
  return <Badge size="sm">{t('common:status.unknown')}</Badge>
}

type Open = { kind: 'form' | 'details'; id?: number } | { kind: 'packages' }

export default function McpServersTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const [open, setOpen] = useState<Open | null>(null)
  usePollWhenVisible(reload, 3000, !!data?.servers.some(isPending))

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.servers.${key}`, values)
  const servers = data?.servers ?? []
  const teams = data?.teams ?? []
  const close = () => setOpen(null)
  const opened = open && 'id' in open ? servers.find(({ id }) => id === open.id) : undefined

  const save = async (fields: ServerFields) => {
    if (opened) await mcp.servers.update(opened.id, fields)
    else await mcp.servers.create(fields)
    // Forgets the tokens, too.
    if (opened && fields.oauth_enabled === false) await mcp.oauth.disable(opened.id)
    await reload()
  }
  const check = (server: McpServer) => void run(serverName(server), async () => {
    const { data: result } = await mcp.servers.test(server.id)
    await reload()
    if (!result.ok) throw new Error(result.error || text('testFailed'))
  }, text('health.healthy'))

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} count={servers.length ? String(servers.length) : undefined} description={text('description')}>
        <Button variant="secondary" icon={Package} disabled={!teams.length} onClick={() => setOpen({ kind: 'packages' })}>{text('browse')}</Button>
        <Button icon={Plus} disabled={!teams.length} onClick={() => setOpen({ kind: 'form' })}>{text('add')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && !teams.length && <NoTeam />}

      {data && (
        <TableCard className="min-w-[52rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('common:table.name')}</Th>
              <Th className="text-start">{text('address')}</Th>
              <Th className="w-72 text-start">{t('common:table.status')}</Th>
              <Th className="w-20 text-start">{t('common:table.enabled')}</Th>
              <Th className="w-12"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {servers.length === 0 && <EmptyRow colSpan={5}>{text('empty')}</EmptyRow>}
            {servers.map((server) => {
              const name = serverName(server)
              const dim = cn('py-3 pe-4 align-top', !server.enabled && 'opacity-60')
              return (
                <tr key={server.id} className="border-b border-border last:border-0">
                  <td className={cn(dim, 'ps-4')}>
                    <button type="button" className="text-start font-medium [overflow-wrap:anywhere] hover:text-primary hover:underline" onClick={() => setOpen({ kind: 'details', id: server.id })}>{name}</button>
                    <SecondLine><span dir="ltr" className="font-mono">{server.namespace}--…</span><Dot />{teamName(teams, server.team_id)}</SecondLine>
                  </td>
                  <td className={dim}>
                    <code dir="ltr" className="line-clamp-2 text-xs [overflow-wrap:anywhere] rtl:text-end" title={server.url ?? undefined}>
                      {server.transport_type === 'stdio' ? [server.command, ...(server.args ?? [])].join(' ') : server.url}
                    </code>
                    <SecondLine>
                      {server.transport_type === 'stdio' ? text('runsHere') : text(`authTypes.${server.oauth_enabled ? 'oauth' : server.auth_type}`)}
                      {server.installed_version && <><Dot />{server.installed_version}</>}
                    </SecondLine>
                    {server.oauth_enabled && <Problem>{text('oauthNote')}</Problem>}
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Status server={server} />
                    {server.enabled && server.last_error && <p className="mt-1 line-clamp-3 text-xs text-red-400 [overflow-wrap:anywhere]" title={server.last_error}>{server.last_error}</p>}
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Switch
                      aria-label={t('pages:businessLogic.toggleLabel', { name })}
                      checked={server.enabled}
                      disabled={busy}
                      onChange={(enabled) => void run(name, async () => {
                        await mcp.servers.update(server.id, { enabled })
                        await reload()
                      })}
                    />
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Menu
                      aria-label={`${t('common:table.actions')}: ${name}`}
                      items={[
                        { label: text('details'), icon: ListTree, onSelect: () => setOpen({ kind: 'details', id: server.id }) },
                        { label: text('checkNow'), icon: RefreshCw, disabled: busy || !server.enabled, onSelect: () => check(server) },
                        { label: t('common:actions.edit'), icon: Pencil, onSelect: () => setOpen({ kind: 'form', id: server.id }) },
                        {
                          label: t('common:actions.delete'), icon: Trash2, danger: true, separated: true,
                          onSelect: () => void confirmDelete(text('confirmDelete', { name }), () => mcp.servers.delete(server.id), reload),
                        },
                      ]}
                    />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </TableCard>
      )}

      {open?.kind === 'form' && <ServerDialog key={open.id} teams={teams} server={opened} onSave={save} onClose={close} />}
      {open?.kind === 'details' && opened && <ServerDetails server={opened} onChecked={reload} onClose={close} />}
      {open?.kind === 'packages' && <MarketplaceDialog teams={teams} servers={servers} onAdded={reload} onClose={close} />}
    </div>
  )
}
