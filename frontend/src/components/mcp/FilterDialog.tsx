import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { checkName, type Direction, type DlpRule, type Guardrail, type Team } from '../../lib/mcp'
import FormDialog from '../FormDialog'
import { Field, Fields, Toggle } from '../pageProtect/formFields'
import { TeamField } from './shared'

/** Sensitive data in calls and answers, or prompts that attack the model. */
export type FilterKind = 'dlp' | 'guardrails'
export type Filter = DlpRule | Guardrail
export type FilterFields = Record<string, unknown> & { name: string }

const CUSTOM = 'custom'
const CHECKS = {
  dlp: ['email', 'phone', 'credit_card', 'ssn', 'ip', 'aws_key', 'private_key', 'github_token', 'slack_token', CUSTOM],
  guardrails: ['builtin:jailbreak_v1', 'builtin:instruction_override', 'builtin:obfuscation', CUSTOM],
} as const
const ACTIONS = { dlp: ['block', 'redact'], guardrails: ['block', 'redact', 'log'] } as const
const DIRECTIONS: Direction[] = ['both', 'request', 'response']

interface Props {
  kind: FilterKind
  teams: Team[]
  filter?: Filter
  onSave: (fields: FilterFields) => Promise<unknown>
  onClose: () => void
}

export default function FilterDialog({ kind, teams, filter, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const isDlp = kind === 'dlp'
  const [team, setTeam] = useState(filter?.team_id ?? teams[0]?.id ?? 0)
  const [name, setName] = useState(filter?.name ?? '')
  const [check, setCheck] = useState<string>(filter ? ('detector' in filter ? filter.detector : filter.pack) : CHECKS[kind][0])
  const [pattern, setPattern] = useState(filter?.find_regex ?? '')
  const [direction, setDirection] = useState<Direction>(filter?.direction ?? 'both')
  const [action, setAction] = useState<string>(filter?.action ?? 'block')
  const [everywhere, setEverywhere] = useState(!!filter && 'apply_to' in filter && filter.apply_to === 'all_text')

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.filters.${key}`, values)
  // The gateway does the same as for "redact", so it is only there for rules that have it.
  const actions: string[] = filter?.action === 'tokenize' ? [...ACTIONS[kind], 'tokenize'] : [...ACTIONS[kind]]

  const read = (): FilterFields | string => {
    if (check === CUSTOM && !pattern.trim()) return text('errors.pattern')
    return {
      team_id: team,
      name: name.trim() || text(`checks.${checkName(check)}`),
      direction,
      action,
      find_regex: check === CUSTOM ? pattern : null,
      ...(isDlp ? { detector: check, apply_to: everywhere ? 'all_text' : 'json_strings' } : { pack: check }),
    }
  }

  return (
    <FormDialog title={filter ? text('editTitle', { name: filter.name }) : text(`${kind}.add`)} read={read} onSave={onSave} onClose={onClose}>
      <Field label={text('looksFor')} help={isDlp && check !== CUSTOM ? undefined : text(`checkHelp.${checkName(check)}`)}>
        {(id) => (
          <select id={id} className="input" value={check} onChange={(e) => setCheck(e.target.value)}>
            {CHECKS[kind].map((one) => <option key={one} value={one}>{text(`checks.${checkName(one)}`)}</option>)}
          </select>
        )}
      </Field>
      {check === CUSTOM && (
        <Field label={text('pattern')} help={text('patternHelp')}>
          {(id) => <input id={id} className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} placeholder={isDlp ? '\\b[A-Z]{2}\\d{6}\\b' : 'reveal.*password'} value={pattern} onChange={(e) => setPattern(e.target.value)} />}
        </Field>
      )}
      <Fields>
        <Field label={text('direction')}>
          {(id) => (
            <select id={id} className="input" value={direction} onChange={(e) => setDirection(e.target.value as Direction)}>
              {DIRECTIONS.map((one) => <option key={one} value={one}>{text(`directions.${one}`)}</option>)}
            </select>
          )}
        </Field>
        <Field label={text('action')} help={text(`actionHelp.${action}`)}>
          {(id) => (
            <select id={id} className="input" value={action} onChange={(e) => setAction(e.target.value)}>
              {actions.map((one) => <option key={one} value={one}>{text(`actions.${one}`)}</option>)}
            </select>
          )}
        </Field>
      </Fields>
      {isDlp && <Toggle label={text('everywhere')} help={text('everywhereHelp')} note={everywhere && action !== 'block' ? text('everywhereNote') : undefined} checked={everywhere} onChange={setEverywhere} />}
      <Fields>
        <Field label={t('common:table.name')} help={text('nameHelp')}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" placeholder={text(`checks.${checkName(check)}`)} value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} help={text('teamHelp')} onChange={setTeam} />
      </Fields>
    </FormDialog>
  )
}
