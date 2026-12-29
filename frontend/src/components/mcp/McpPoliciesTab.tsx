import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { McpPolicy, Team, teamName } from '../../lib/mcp'
import { moveRule } from '../../lib/securityRules'
import { mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import OrderedTable from '../OrderedTable'
import { TabHeader, Th } from '../pageProtect/layout'
import { Badge, Button } from '../ui'
import PolicyDialog, { EVERYTHING, PolicyFields } from './PolicyDialog'
import { NoTeam, TeamFilter } from './shared'

const VARIANT = { allow: 'success', deny: 'error', skip_dlp: 'warning', skip_ratelimit: 'warning', require_approval: 'info' } as const

const load = async (): Promise<{ policies: McpPolicy[]; teams: Team[] }> => {
  const [policies, teams] = await Promise.all([mcp.policies.list(), mcp.teams.list()])
  return { policies: [...policies.data].sort((a: McpPolicy, b: McpPolicy) => a.priority - b.priority), teams: teams.data }
}

export default function McpPoliciesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const [team, setTeam] = useState('')
  const [dialog, setDialog] = useState<{ policy?: McpPolicy; isNew: boolean } | null>(null)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.policies.${key}`, values)
  const policies = data?.policies ?? []
  const teams = data?.teams ?? []
  // The order only matters within a team.
  const rows = policies.filter(({ team_id: id }) => !team || String(id) === team)
  const open = teams.filter(({ id }) => (!team || String(id) === team) && !policies.some((one) => one.enabled && one.team_id === id))

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }
  const save = async (fields: PolicyFields) => {
    const { policy, isNew } = dialog!
    if (policy && !isNew) await mcp.policies.update(policy.id, fields)
    else await mcp.policies.create({ ...fields, enabled: true })
    await changed()
  }

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} count={policies.length ? String(policies.length) : undefined} description={text('description')}>
        <TeamFilter teams={teams} value={team} onChange={setTeam} />
        <Button icon={Plus} disabled={!teams.length} onClick={() => setDialog({ isNew: true })}>{text('addPolicy')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && !teams.length && <NoTeam />}

      {open.length > 0 && (
        <p className="rounded-lg border border-border bg-card px-4 py-3 text-sm text-muted-foreground shadow-sm">
          {text('openTeams', { names: open.map(({ name }) => name).join(', '), count: open.length })}
        </p>
      )}
      {rows.length > 0 && (
        <OrderedTable
          rows={rows}
          all={rows}
          busy={busy}
          onMove={(policy, target) => void run(policy.name, async () => {
            await mcp.policies.reorder(moveRule(policies.map(({ id }) => id), policy.id, target.id))
            await changed()
          })}
          onEdit={(policy) => setDialog({ policy, isNew: false })}
          onCopy={(policy) => setDialog({ policy, isNew: true })}
          onToggle={(policy, enabled) => void run(policy.name, async () => {
            await mcp.policies.update(policy.id, { enabled })
            await changed()
          })}
          onRemove={(policy) => void confirmDelete(text('confirmDelete', { name: policy.name }), () => mcp.policies.delete(policy.id), changed)}
          headers={(
            <>
              <Th>{t('common:table.name')}</Th>
              <Th className="w-52">{text('action')}</Th>
              <Th className="w-40">{t('pages:mcpGateway.team')}</Th>
            </>
          )}
          cells={(policy, dim) => (
            <>
              <td className={dim}>
                <div className="font-medium [overflow-wrap:anywhere]">{policy.name}</div>
                {policy.expression.trim() === EVERYTHING
                  ? <div className="mt-1 text-xs text-muted-foreground">{text('all')}</div>
                  : <code dir="ltr" className="mt-1 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere] rtl:text-end" title={policy.expression}>{policy.expression}</code>}
              </td>
              <td className={dim}>
                <Badge size="sm" variant={VARIANT[policy.action] ?? 'default'}>{text(`actionNames.${policy.action}`)}</Badge>
                {policy.log && !policy.no_log && <div className="mt-1 text-xs text-muted-foreground">{text('logged')}</div>}
              </td>
              <td className={dim}>{teamName(teams, policy.team_id)}</td>
            </>
          )}
        />
      )}

      {dialog && <PolicyDialog teams={teams} policy={dialog.policy} isNew={dialog.isNew} onSave={save} onClose={() => setDialog(null)} />}
    </div>
  )
}
