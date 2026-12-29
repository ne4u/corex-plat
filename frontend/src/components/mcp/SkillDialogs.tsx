import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import type { McpSkill, SkillVersion, Team } from '../../lib/mcp'
import { getErrorDetail, mcp } from '../../services/api'
import FormDialog from '../FormDialog'
import Modal from '../Modal'
import { Field, Fields, Toggle } from '../pageProtect/formFields'
import { Badge, Button } from '../ui'
import { TeamField } from './shared'

/** Sites that collect skills. */
const SITES = [
  { name: 'MCP Market', url: 'https://mcpmarket.com/tools/skills' },
  { name: 'SkillsMP', url: 'https://skillsmp.com/' },
  { name: 'SkillsLLM', url: 'https://skillsllm.com/' },
]

export function ImportDialog({ teams, onSaved, onClose }: { teams: Team[]; onSaved: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [url, setUrl] = useState('')
  const [team, setTeam] = useState(teams[0]?.id ?? 0)
  const [name, setName] = useState('')
  const [publish, setPublish] = useState(false)
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.skills.${key}`, values)
  return (
    <FormDialog
      title={text('import.title')}
      submitLabel={t('common:actions.import')}
      read={() => (url.trim() ? { url: url.trim(), team_id: team, auto_publish: publish, name: name.trim() || null } : text('errors.url'))}
      onSave={async (data) => {
        await mcp.skills.importFromUrl(data)
        await onSaved()
      }}
      onClose={onClose}
    >
      <div>
        <Field label={text('import.url')} help={text('import.urlHelp')}>
          {(id) => <input id={id} type="text" className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder="https://github.com/owner/repo/tree/main/skills/my-skill" value={url} onChange={(e) => setUrl(e.target.value)} />}
        </Field>
        <p className="mt-2 flex flex-wrap gap-x-3 text-xs text-muted-foreground">
          {text('import.sites')}
          {SITES.map((site) => <a key={site.name} className="text-primary hover:underline" href={site.url} target="_blank" rel="noopener noreferrer">{site.name}</a>)}
        </p>
      </div>
      <Fields>
        <Field label={text('import.name')} help={text('import.nameHelp')}>
          {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} onChange={setTeam} />
      </Fields>
      <Toggle label={text('import.publish')} help={text('import.publishHelp')} checked={publish} onChange={setPublish} />
    </FormDialog>
  )
}

export function VersionsDialog({ skill, versions, onPublished, onClose }: { skill: McpSkill; versions: SkillVersion[]; onPublished: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.skills.${key}`, values)

  const publish = async (version: SkillVersion) => {
    setBusy(true)
    setError('')
    try {
      await mcp.skills.publish(skill.id, version.version)
      await onPublished()
    } catch (err) {
      setError(getErrorDetail(err, t('common:errors.requestFailed')))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Modal open onClose={onClose} title={text('versions.title', { name: skill.name })}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">{text('versions.help')}</p>
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {versions.length === 0 && <p className="py-6 text-center text-sm text-muted-foreground">{text('versions.empty')}</p>}
        {versions.map((one) => {
          const label = text('versions.number', { number: one.version })
          return (
            <details key={one.id} className="rounded-lg border border-border">
              <summary className="flex cursor-pointer flex-wrap items-center gap-2 px-4 py-2.5 text-sm">
                <span className="font-medium">{label}</span>
                {skill.published_version_id === one.id && <Badge size="sm" variant="success">{text('published')}</Badge>}
                <span className="text-xs text-muted-foreground">{formatDateTime(one.created_at)}{one.created_by && ` · ${one.created_by}`}</span>
                {skill.published_version_id !== one.id && (
                  // Not the click that shows the text.
                  <Button size="sm" variant="secondary" className="ms-auto" disabled={busy} aria-label={`${t('common:actions.publish')}: ${label}`} onClick={(e) => { e.preventDefault(); void publish(one) }}>
                    {t('common:actions.publish')}
                  </Button>
                )}
              </summary>
              <pre className="max-h-80 overflow-auto whitespace-pre-wrap border-t border-border px-4 py-3 text-xs [overflow-wrap:anywhere]">{one.body}</pre>
              {!!one.files?.length && <p className="border-t border-border px-4 py-2 text-xs text-muted-foreground">{text('versions.files', { names: one.files.map(({ path }) => path).join(', ') })}</p>}
            </details>
          )
        })}
      </div>
    </Modal>
  )
}
