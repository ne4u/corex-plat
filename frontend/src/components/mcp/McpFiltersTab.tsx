import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { checkName, DlpRule, Guardrail, Team, teamName } from '../../lib/mcp'
import { cn } from '../../lib/utils'
import { mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import FilterDialog, { Filter, FilterFields, FilterKind } from './FilterDialog'
import { NoTeam } from './shared'

const VARIANT = { block: 'error', redact: 'warning', tokenize: 'warning', log: 'info' } as const
const API = { dlp: mcp.dlpRules, guardrails: mcp.guardrails }

interface Data { dlp: DlpRule[]; guardrails: Guardrail[]; teams: Team[] }

const load = async (): Promise<Data> => {
  const [dlp, guardrails, teams] = await Promise.all([mcp.dlpRules.list(), mcp.guardrails.list(), mcp.teams.list()])
  return { dlp: dlp.data, guardrails: guardrails.data, teams: teams.data }
}

export default function McpFiltersTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const [dialog, setDialog] = useState<{ kind: FilterKind; filter?: Filter } | null>(null)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.filters.${key}`, values)
  const teams = data?.teams ?? []
  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }
  const save = async (fields: FilterFields) => {
    const { kind, filter } = dialog!
    if (filter) await API[kind].update(filter.id, fields)
    else await API[kind].create({ ...fields, enabled: true })
    await changed()
  }

  const section = (kind: FilterKind) => (
    <section className="space-y-3">
      <TabHeader title={text(`${kind}.title`)} count={data?.[kind].length ? String(data[kind].length) : undefined} description={text(`${kind}.description`)}>
        <Button icon={Plus} disabled={!teams.length} onClick={() => setDialog({ kind })}>{text(`${kind}.add`)}</Button>
      </TabHeader>
      <TableCard className="min-w-[52rem]">
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="ps-4 text-start">{t('common:table.name')}</Th>
            <Th className="w-56 text-start">{text('direction')}</Th>
            <Th className="w-40 text-start">{text('action')}</Th>
            <Th className="w-40 text-start">{t('pages:mcpGateway.team')}</Th>
            <Th className="w-20 text-start">{t('common:table.enabled')}</Th>
            <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
          </tr>
        </thead>
        <tbody>
          {data?.[kind].length === 0 && <EmptyRow colSpan={6}>{text(`${kind}.empty`)}</EmptyRow>}
          {data?.[kind].map((filter) => {
            const dim = cn('py-3 pe-4 align-top', !filter.enabled && 'opacity-60')
            const looksFor = checkName('detector' in filter ? filter.detector : filter.pack)
            const check = text(`checks.${looksFor}`)
            return (
              <tr key={filter.id} className="border-b border-border last:border-0">
                <td className={cn(dim, 'ps-4')}>
                  <div className="font-medium [overflow-wrap:anywhere]">{filter.name}</div>
                  <div className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]">
                    {looksFor === 'custom' ? <code dir="ltr">{filter.find_regex}</code> : check !== filter.name && check}
                  </div>
                </td>
                <td className={dim}>{text(`directions.${filter.direction}`)}</td>
                <td className={dim}><Badge size="sm" variant={VARIANT[filter.action]}>{text(`actions.${filter.action}`)}</Badge></td>
                <td className={dim}>{teamName(teams, filter.team_id)}</td>
                <td className="py-3 pe-4 align-top">
                  <Switch
                    aria-label={t('pages:businessLogic.toggleLabel', { name: filter.name })}
                    checked={filter.enabled}
                    disabled={busy}
                    onChange={(enabled) => void run(filter.name, async () => {
                      await API[kind].update(filter.id, { enabled })
                      await changed()
                    })}
                  />
                </td>
                <td className="py-3 pe-4 align-top">
                  <div className="flex justify-end gap-1">
                    <IconButton icon={Pencil} aria-label={`${t('common:actions.edit')}: ${filter.name}`} onClick={() => setDialog({ kind, filter })} />
                    <IconButton
                      icon={Trash2}
                      variant="danger"
                      aria-label={`${t('common:actions.delete')}: ${filter.name}`}
                      onClick={() => void confirmDelete(text('confirmDelete', { name: filter.name }), () => API[kind].delete(filter.id), changed)}
                    />
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>
    </section>
  )

  return (
    <div className="space-y-8">
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && !teams.length && <NoTeam />}
      {data && section('dlp')}
      {data && section('guardrails')}
      {dialog && <FilterDialog kind={dialog.kind} teams={teams} filter={dialog.filter} onSave={save} onClose={() => setDialog(null)} />}
    </div>
  )
}
