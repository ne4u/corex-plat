import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Check, Copy, Plus, X } from 'lucide-react'
import type { EnvRow, Team } from '../../lib/mcp'
import { Field } from '../pageProtect/formFields'
import { Warning } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'

export const TEAMS_URL = '/mcp-gateway?tab=teams'

/** Everything on the page belongs to a team, so without one nothing can be added. */
export function NoTeam() {
  const { t } = useTranslation('pages')
  return (
    <Warning action={<Link className="text-sm text-primary hover:underline" to={TEAMS_URL}>{t('mcpGateway.noTeam.open')}</Link>}>
      {t('mcpGateway.noTeam.text')}
    </Warning>
  )
}

export function TeamField({ teams, value, help, onChange }: { teams: Team[]; value: number; help?: string; onChange: (id: number) => void }) {
  const { t } = useTranslation('pages')
  return (
    <Field label={t('mcpGateway.team')} help={help}>
      {(id) => (
        <select id={id} className="input" value={value} onChange={(e) => onChange(Number(e.target.value))}>
          {teams.map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
        </select>
      )}
    </Field>
  )
}

/** With one team there is nothing to choose. */
export function TeamFilter({ teams, value, onChange }: { teams: Team[]; value: string; onChange: (id: string) => void }) {
  const { t } = useTranslation('pages')
  if (teams.length < 2) return null
  return (
    <select className="input !w-auto" aria-label={t('mcpGateway.team')} value={value} onChange={(e) => onChange(e.target.value)}>
      <option value="">{t('mcpGateway.allTeams')}</option>
      {teams.map((team) => <option key={team.id} value={team.id}>{team.name}</option>)}
    </select>
  )
}

/** Browsers have no clipboard on plain HTTP. A click selects the text there. */
export function CopyText({ text, label }: { text: string; label: string }) {
  const { t } = useTranslation('pages')
  const [copied, setCopied] = useState('')
  const copy = async () => {
    await navigator.clipboard.writeText(text)
    setCopied(text)
  }
  return (
    <div className="flex items-start gap-2">
      <pre dir="ltr" className="min-w-0 flex-1 select-all whitespace-pre-wrap rounded-lg border border-border bg-background px-3 py-2 text-start text-xs [overflow-wrap:anywhere]">{text}</pre>
      {navigator.clipboard && (
        <Button size="sm" variant="secondary" icon={copied === text ? Check : Copy} aria-label={`${t('mcpGateway.copy')}: ${label}`} onClick={() => void copy()}>
          {t(copied === text ? 'mcpGateway.copied' : 'mcpGateway.copy')}
        </Button>
      )}
    </div>
  )
}

export function EnvRows({ rows, help, onChange }: { rows: EnvRow[]; help: string; onChange: (rows: EnvRow[]) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const patch = (i: number, change: Partial<EnvRow>) => onChange(rows.map((row, n) => (n === i ? { ...row, ...change } : row)))
  return (
    <fieldset className="space-y-2">
      <legend className="label">{t('pages:mcpGateway.env.title')}</legend>
      {rows.map((row, i) => (
        <div key={i} className="flex items-center gap-2">
          <input
            className="input min-w-0 flex-1 font-mono"
            dir="ltr"
            autoComplete="off"
            spellCheck={false}
            aria-label={t('pages:mcpGateway.env.name')}
            placeholder={t('pages:mcpGateway.env.name')}
            // Under another name, there would be no value.
            readOnly={row.saved}
            value={row.name}
            onChange={(e) => patch(i, { name: e.target.value })}
          />
          <input
            className="input min-w-0 flex-1 font-mono"
            type="password"
            dir="ltr"
            autoComplete="new-password"
            aria-label={`${t('pages:mcpGateway.env.value')}: ${row.name}`}
            placeholder={t(row.saved ? 'pages:mcpGateway.savedSecret' : 'pages:mcpGateway.env.value')}
            value={row.value}
            onChange={(e) => patch(i, { value: e.target.value })}
          />
          <IconButton icon={X} aria-label={`${t('common:actions.remove')}: ${row.name}`} onClick={() => onChange(rows.filter((_, n) => n !== i))} />
        </div>
      ))}
      <button type="button" className="flex items-center gap-1 text-xs text-primary hover:underline" onClick={() => onChange([...rows, { name: '', value: '' }])}>
        <Plus className="h-3 w-3" /> {t('pages:mcpGateway.env.add')}
      </button>
      <p className="text-xs text-muted-foreground">{help}</p>
    </fieldset>
  )
}
