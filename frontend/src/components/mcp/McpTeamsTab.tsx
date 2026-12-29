import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2, Users } from 'lucide-react'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import type { Team } from '../../lib/mcp'
import { mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Button, Menu } from '../ui'
import { MembersDialog, TeamDialog, TeamFields } from './TeamDialogs'

const THINGS = ['servers', 'identities', 'policies', 'filters', 'skills'] as const
type Thing = (typeof THINGS)[number]
interface Data { teams: Team[]; members: Record<number, number>; things: Record<Thing, { team_id: number }[]> }

const load = async (): Promise<Data> => {
  const teams: Team[] = (await mcp.teams.list()).data
  const [servers, identities, policies, dlp, guardrails, skills, ...members] = (await Promise.all([
    mcp.servers.list(), mcp.identities.list(), mcp.policies.list(), mcp.dlpRules.list(), mcp.guardrails.list(), mcp.skills.list(),
    ...teams.map(({ id }) => mcp.teams.listMembers(id)),
  ])).map(({ data }) => data)
  return {
    teams,
    members: Object.fromEntries(teams.map(({ id }, i) => [id, members[i].length])),
    things: { servers, identities, policies, filters: [...dlp, ...guardrails], skills },
  }
}

/** Everything belongs to a team, and is only there for its identities. */
export default function McpTeamsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ kind: 'form' | 'members'; team?: Team } | null>(null)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.teams.${key}`, values)
  const save = async (fields: TeamFields) => {
    if (dialog?.team) await mcp.teams.update(dialog.team.id, { ...fields })
    else await mcp.teams.create({ ...fields })
    await reload()
    void notifyConfigChanged()
  }

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} count={data?.teams.length ? String(data.teams.length) : undefined} description={text('description')}>
        <Button icon={Plus} onClick={() => setDialog({ kind: 'form' })}>{text('add')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[48rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('common:table.name')}</Th>
              <Th className="text-end">{text('members')}</Th>
              {THINGS.map((thing) => <Th key={thing} className="text-end">{t(`pages:mcpGateway.tabs.${thing}`)}</Th>)}
              <Th className="w-12"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.teams.length === 0 && <EmptyRow colSpan={8}>{text('empty')}</EmptyRow>}
            {data.teams.map((team) => (
              <tr key={team.id} className="border-b border-border last:border-0">
                <td className="py-3 pe-4 ps-4 align-top">
                  <div className="font-medium [overflow-wrap:anywhere]">{team.name}</div>
                  {team.description && <SecondLine className="whitespace-normal">{team.description}</SecondLine>}
                </td>
                <td className="py-3 pe-4 text-end align-top tabular-nums">
                  <button type="button" className="hover:text-primary hover:underline" aria-label={text('membersTitle', { name: team.name })} onClick={() => setDialog({ kind: 'members', team })}>{data.members[team.id]}</button>
                </td>
                {THINGS.map((thing) => (
                  <td key={thing} className="py-3 pe-4 text-end align-top tabular-nums text-muted-foreground">{data.things[thing].filter((one) => one.team_id === team.id).length}</td>
                ))}
                <td className="py-3 pe-4 align-top">
                  <Menu
                    aria-label={`${t('common:table.actions')}: ${team.name}`}
                    items={[
                      { label: text('members'), icon: Users, onSelect: () => setDialog({ kind: 'members', team }) },
                      { label: t('common:actions.edit'), icon: Pencil, onSelect: () => setDialog({ kind: 'form', team }) },
                      {
                        label: t('common:actions.delete'), icon: Trash2, danger: true, separated: true,
                        onSelect: () => void confirmDelete(text('confirmDelete', { name: team.name }), () => mcp.teams.delete(team.id), async () => { await reload(); void notifyConfigChanged() }),
                      },
                    ]}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}

      {dialog?.kind === 'form' && <TeamDialog team={dialog.team} onSave={save} onClose={() => setDialog(null)} />}
      {dialog?.kind === 'members' && dialog.team && <MembersDialog team={dialog.team} onChanged={reload} onClose={() => setDialog(null)} />}
    </div>
  )
}
