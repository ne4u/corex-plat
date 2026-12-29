import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, Globe, History, Pencil, Plus, Trash2 } from 'lucide-react'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { McpSkill, SkillVersion, Team, teamName } from '../../lib/mcp'
import { cn } from '../../lib/utils'
import { mcp } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, Menu, Switch } from '../ui'
import { NoTeam } from './shared'
import SkillDialog from './SkillDialog'
import { ImportDialog, VersionsDialog } from './SkillDialogs'

const load = async (): Promise<{ skills: McpSkill[]; teams: Team[] }> => {
  const [skills, teams] = await Promise.all([mcp.skills.list(), mcp.teams.list()])
  return { skills: skills.data, teams: teams.data }
}

/** The newest first. */
const loadVersions = async (id: number): Promise<SkillVersion[]> =>
  [...(await mcp.skills.versions.list(id)).data].sort((a: SkillVersion, b: SkillVersion) => b.version - a.version)

type Open = { kind: 'add' | 'import' } | { kind: 'edit' | 'versions'; id: number; versions: SkillVersion[] }

export default function McpSkillsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const [open, setOpen] = useState<Open | null>(null)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.skills.${key}`, values)
  const skills = data?.skills ?? []
  const teams = data?.teams ?? []
  const opened = open && 'id' in open ? skills.find(({ id }) => id === open.id) : undefined
  const close = () => setOpen(null)
  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const show = (kind: 'edit' | 'versions', skill: McpSkill) => void run(skill.name, async () => {
    setOpen({ kind, id: skill.id, versions: await loadVersions(skill.id) })
  })
  const download = (skill: McpSkill) => void run(skill.name, async () => {
    const { data: zip } = await mcp.skills.export(skill.id)
    const url = URL.createObjectURL(new Blob([zip]))
    const link = document.createElement('a')
    link.href = url
    link.download = `${skill.name}.zip`
    link.click()
    URL.revokeObjectURL(url)
  })

  return (
    <div className="space-y-4">
      <TabHeader title={text('title')} count={skills.length ? String(skills.length) : undefined} description={text('intro')}>
        <Button variant="secondary" icon={Globe} disabled={!teams.length} onClick={() => setOpen({ kind: 'import' })}>{text('import.open')}</Button>
        <Button icon={Plus} disabled={!teams.length} onClick={() => setOpen({ kind: 'add' })}>{text('add')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && !teams.length && <NoTeam />}

      {data && (
        <TableCard className="min-w-[48rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4 text-start">{t('common:table.name')}</Th>
              <Th className="w-40 text-start">{t('common:table.status')}</Th>
              <Th className="w-40 text-start">{t('pages:mcpGateway.team')}</Th>
              <Th className="w-20 text-start">{t('common:table.enabled')}</Th>
              <Th className="w-12"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {skills.length === 0 && <EmptyRow colSpan={5}>{text('empty')}</EmptyRow>}
            {skills.map((skill) => {
              const dim = cn('py-3 pe-4 align-top', !skill.enabled && 'opacity-60')
              return (
                <tr key={skill.id} className="border-b border-border last:border-0">
                  <td className={cn(dim, 'ps-4')}>
                    <div className="flex flex-wrap items-center gap-2 font-medium">
                      {skill.name}
                      {skill.tags?.map((tag) => <Badge key={tag} size="sm">{tag}</Badge>)}
                    </div>
                    {skill.description && <p className="mt-1 line-clamp-2 text-xs text-muted-foreground" title={skill.description}>{skill.description}</p>}
                    {skill.enable_when && <code dir="ltr" className="mt-1 line-clamp-1 text-xs text-muted-foreground rtl:text-end" title={skill.enable_when}>{skill.enable_when}</code>}
                  </td>
                  <td className={dim}><Badge size="sm" variant={skill.published_version_id ? 'success' : 'warning'}>{text(skill.published_version_id ? 'published' : 'draft')}</Badge></td>
                  <td className={dim}>{teamName(teams, skill.team_id)}</td>
                  <td className="py-3 pe-4 align-top">
                    <Switch
                      aria-label={t('pages:businessLogic.toggleLabel', { name: skill.name })}
                      checked={skill.enabled}
                      disabled={busy}
                      onChange={(enabled) => void run(skill.name, async () => {
                        await mcp.skills.update(skill.id, { enabled })
                        await changed()
                      })}
                    />
                  </td>
                  <td className="py-3 pe-4 align-top">
                    <Menu
                      aria-label={`${t('common:table.actions')}: ${skill.name}`}
                      items={[
                        { label: t('common:actions.edit'), icon: Pencil, disabled: busy, onSelect: () => show('edit', skill) },
                        { label: text('versions.open'), icon: History, disabled: busy, onSelect: () => show('versions', skill) },
                        { label: t('common:actions.download'), icon: Download, disabled: busy || !skill.published_version_id, onSelect: () => download(skill) },
                        {
                          label: t('common:actions.delete'), icon: Trash2, danger: true, separated: true,
                          onSelect: () => void confirmDelete(text('confirmDelete', { name: skill.name }), () => mcp.skills.delete(skill.id), changed),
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

      {open?.kind === 'add' && <SkillDialog teams={teams} onSaved={changed} onClose={close} />}
      {open?.kind === 'edit' && opened && <SkillDialog teams={teams} skill={opened} latest={open.versions[0]} onSaved={changed} onClose={close} />}
      {open?.kind === 'versions' && opened && <VersionsDialog skill={opened} versions={open.versions} onPublished={changed} onClose={close} />}
      {open?.kind === 'import' && <ImportDialog teams={teams} onSaved={changed} onClose={close} />}
    </div>
  )
}
