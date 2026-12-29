import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import useLoad from '../../hooks/useLoad'
import type { McpPolicy, Team } from '../../lib/mcp'
import { mcp } from '../../services/api'
import { Section } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Field, Fields, Toggle } from '../pageProtect/formFields'
import { Button, SegmentedControl } from '../ui'
import McpPolicyExpressionBuilder, { type BuilderMetadata } from './McpPolicyExpressionBuilder'
import { isUnfinished } from './policyConditions'
import { TeamField } from './shared'

export type PolicyFields = Pick<McpPolicy, 'team_id' | 'name' | 'expression' | 'action' | 'log' | 'no_log'>

/** What matches every call. */
export const EVERYTHING = 'true'

const ACTIONS = ['allow', 'deny', 'skip_dlp', 'skip_ratelimit'] as const

interface Props {
  teams: Team[]
  /** The policy to change, or the one that a new policy is a copy of. */
  policy?: McpPolicy
  isNew: boolean
  onSave: (fields: PolicyFields) => Promise<unknown>
  onClose: () => void
}

/** Expressions to start from, with names that exist if there are any. */
const examplesOf = (metadata: BuilderMetadata | null) => {
  const server = metadata?.servers[0]?.namespace ?? 'jira'
  const tool = metadata?.tools[0] ?? `${server}__search`
  const identity = metadata?.identities[0] ?? 'support-bot'
  const network = metadata?.network_lists?.[0]
  return {
    oneServer: `mcp.server = "${server}"`,
    oneTool: `mcp.tool = "${tool}"`,
    byWord: 'mcp.tool ~ "(delete|remove|drop)"',
    oneIdentity: `mcp.identity = "${identity}"`,
    argument: 'mcp.arg["path"] contains ".."',
    ...(network && { network: `ip.src not in $network:${network}` }),
  }
}

export default function PolicyDialog({ teams, policy, isNew, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [team, setTeam] = useState(policy?.team_id ?? teams[0]?.id ?? 0)
  const loadMetadata = useCallback(async (): Promise<BuilderMetadata> => (await mcp.policies.builderMetadata(team)).data, [team])
  const { data: metadata, error, reload } = useLoad(loadMetadata)
  const [name, setName] = useState(isNew ? '' : policy?.name ?? '')
  const [all, setAll] = useState(policy?.expression.trim() === EVERYTHING)
  const [expression, setExpression] = useState(all ? '' : policy?.expression ?? '')
  const [action, setAction] = useState<McpPolicy['action']>(policy?.action ?? 'allow')
  const [log, setLog] = useState(policy ? policy.log && !policy.no_log : false)

  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.policies.${key}`, values)
  // Only agent governance has it, but a policy from there must not change by itself.
  const actions = policy?.action === 'require_approval' ? [...ACTIONS, 'require_approval' as const] : ACTIONS

  const read = (): PolicyFields | string => {
    if (!name.trim()) return text('errors.name')
    if (!all && !expression.trim()) return text('errors.expression')
    if (!all && isUnfinished(expression)) return text('errors.unfinished')
    return { team_id: team, name: name.trim(), action, expression: all ? EVERYTHING : expression.trim(), log, no_log: !log }
  }

  return (
    <FormDialog title={isNew ? text('addPolicy') : text('editTitle', { name: policy?.name })} read={read} onSave={onSave} onClose={onClose}>
      <Fields>
        <Field label={t('common:table.name')}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" placeholder={text('namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <TeamField teams={teams} value={team} help={text('teamHelp')} onChange={setTeam} />
      </Fields>

      <Section title={text('which')}>
        <SegmentedControl
          aria-label={text('which')}
          options={[{ value: 'some', label: text('some') }, { value: 'all', label: text('all') }]}
          value={all ? 'all' : 'some'}
          onChange={(value) => setAll(value === 'all')}
        />
        {!all && (metadata || error ? (
          <>
            {!expression && (
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs text-muted-foreground">{text('examples.title')}</span>
                {Object.entries(examplesOf(metadata)).map(([key, example]) => (
                  <Button key={key} size="sm" variant="secondary" title={example} onClick={() => setExpression(example)}>{text(`examples.${key}`)}</Button>
                ))}
              </div>
            )}
            <McpPolicyExpressionBuilder value={expression} onChange={setExpression} metadata={metadata} onRefreshMetadata={reload} />
          </>
        ) : <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>)}
      </Section>

      <Section title={text('then')}>
        <Field label={text('action')} help={text(`actionHelp.${action}`)}>
          {(id) => (
            <select id={id} className="input" value={action} onChange={(e) => setAction(e.target.value as McpPolicy['action'])}>
              {actions.map((one) => <option key={one} value={one}>{text(`actionNames.${one}`)}</option>)}
            </select>
          )}
        </Field>
        <Toggle label={text('logLabel')} help={text('logHelp')} checked={log} onChange={setLog} />
      </Section>
    </FormDialog>
  )
}
