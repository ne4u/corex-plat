import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Paperclip, X } from 'lucide-react'
import { McpSkill, SkillFile, SkillVersion, Team, toBase64 } from '../../lib/mcp'
import { mcp } from '../../services/api'
import { MoreOptions } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Field, Fields, TextField, Toggle } from '../pageProtect/formFields'
import { Button, IconButton } from '../ui'
import { TeamField } from './shared'

/** All skills are part of the configuration that the gateway keeps in memory. */
const MAX_FILE = 1024 * 1024

const splitTags = (text: string) => text.split(',').map((tag) => tag.trim()).filter(Boolean)

interface SkillFields { skill: Record<string, unknown>; version: Record<string, unknown> | null; publish: boolean }

interface Props {
  teams: Team[]
  skill?: McpSkill
  /** The newest one, which the text starts from. */
  latest?: SkillVersion
  onSaved: () => Promise<unknown>
  onClose: () => void
}

export default function SkillDialog({ teams, skill, latest, onSaved, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const upload = useRef<HTMLInputElement>(null)
  // If only the text could not be saved, the next try must not add the skill again.
  const saved = useRef(skill?.id)
  const [team, setTeam] = useState(skill?.team_id ?? teams[0]?.id ?? 0)
  const [name, setName] = useState(skill?.name ?? '')
  const [description, setDescription] = useState(skill?.description ?? '')
  const [body, setBody] = useState(latest?.body ?? '')
  const [files, setFiles] = useState<SkillFile[]>(latest?.files ?? [])
  const [metadata, setMetadata] = useState(latest?.frontmatter ? JSON.stringify(latest.frontmatter, null, 2) : '')
  const [tags, setTags] = useState((skill?.tags ?? []).join(', '))
  const [condition, setCondition] = useState(skill?.enable_when ?? '')
  const [publish, setPublish] = useState(true)
  const [fileError, setFileError] = useState('')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.skills.${key}`, values)
  const [before] = useState(() => JSON.stringify([body, files, metadata]))
  const isNewText = JSON.stringify([body, files, metadata]) !== before

  const attach = async (chosen: File[]) => {
    setFileError('')
    const tooBig = chosen.find(({ size }) => size > MAX_FILE)
    if (tooBig) return setFileError(text('errors.fileSize', { name: tooBig.name }))
    const added = await Promise.all(chosen.map(async (file) => ({
      path: file.name, media_type: file.type || 'text/plain', content_b64: toBase64(new Uint8Array(await file.arrayBuffer())),
    })))
    setFiles((now) => [...now.filter(({ path }) => !added.some((one) => one.path === path)), ...added])
  }

  const read = (): SkillFields | string => {
    if (!/^[a-z0-9-]+$/.test(name.trim())) return text('errors.name')
    if ((!skill || isNewText) && !body.trim()) return text('errors.body')
    let frontmatter: unknown = null
    try {
      frontmatter = metadata.trim() ? JSON.parse(metadata) : null
    } catch {
      return text('errors.metadata')
    }
    if (typeof frontmatter !== 'object' || Array.isArray(frontmatter)) return text('errors.metadata')
    return {
      skill: { team_id: team, name: name.trim(), description: description.trim() || null, tags: splitTags(tags), enable_when: condition.trim() || null },
      version: isNewText ? { body, frontmatter, files: files.length ? files : null } : null,
      publish,
    }
  }

  const save = async (fields: SkillFields) => {
    if (saved.current) await mcp.skills.update(saved.current, fields.skill)
    else saved.current = (await mcp.skills.create({ ...fields.skill, enabled: true })).data.id as number
    if (fields.version) {
      const { data } = await mcp.skills.versions.create(saved.current, fields.version)
      if (fields.publish) await mcp.skills.publish(saved.current, data.version)
    }
    await onSaved()
  }

  return (
    <FormDialog title={skill ? text('editTitle', { name: skill.name }) : text('add')} read={read} onSave={save} onClose={onClose}>
      <Fields>
        <Field label={t('common:table.name')} help={text('nameHelp')}>
          {(id) => <input id={id} type="text" className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder="code-review" value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} help={text('teamHelp')} onChange={setTeam} />
      </Fields>
      <TextField label={t('common:table.description')} help={text('descriptionHelp')} value={description} onChange={setDescription} />
      <Field label={text('body')} help={text('bodyHelp')}>
        {(id) => <textarea id={id} className="input font-mono text-sm" rows={12} placeholder={text('bodyPlaceholder')} value={body} onChange={(e) => setBody(e.target.value)} />}
      </Field>
      <div className="space-y-2">
        {files.length > 0 && (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {files.map(({ path }) => (
              <li key={path} className="flex items-center justify-between gap-2 px-3 py-1.5">
                <code dir="ltr" className="text-xs [overflow-wrap:anywhere]">{path}</code>
                <IconButton icon={X} aria-label={`${t('common:actions.remove')}: ${path}`} onClick={() => setFiles(files.filter((one) => one.path !== path))} />
              </li>
            ))}
          </ul>
        )}
        <Button size="sm" variant="secondary" icon={Paperclip} onClick={() => upload.current?.click()}>{text('attach')}</Button>
        <input ref={upload} type="file" multiple hidden aria-label={text('attach')} onChange={(e) => { void attach([...(e.target.files ?? [])]); e.target.value = '' }} />
        {fileError && <p role="alert" className="text-sm text-red-400">{fileError}</p>}
      </div>
      {isNewText && <Toggle label={text('publish')} help={text(skill ? 'publishHelp' : 'publishHelpNew')} checked={publish} onChange={setPublish} />}

      <MoreOptions title={t('pages:mcpGateway.moreOptions')} used={!!(skill?.enable_when || skill?.tags?.length || latest?.frontmatter)}>
        <Field label={text('condition')} help={text('conditionHelp')}>
          {(id) => <input id={id} className="input font-mono text-sm" dir="ltr" autoComplete="off" spellCheck={false} placeholder='mcp.identity = "support-bot"' value={condition} onChange={(e) => setCondition(e.target.value)} />}
        </Field>
        <TextField label={text('tags')} help={text('tagsHelp')} value={tags} onChange={setTags} />
        <Field label={text('metadata')} help={text('metadataHelp')}>
          {(id) => <textarea id={id} className="input font-mono text-sm" dir="ltr" rows={3} spellCheck={false} placeholder='{"category": "review"}' value={metadata} onChange={(e) => setMetadata(e.target.value)} />}
        </Field>
      </MoreOptions>
    </FormDialog>
  )
}
