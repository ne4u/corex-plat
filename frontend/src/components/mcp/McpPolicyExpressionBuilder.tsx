import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Code2, Plus, SlidersHorizontal, X } from 'lucide-react'
import { mcp } from '../../services/api'
import { Button, IconButton, Tabs } from '../ui'
import {
  FIELD_GROUPS, hasKey, isUnfinished, LISTS, NETWORKS, newCondition, operatorsOf, readExpression, WITHOUT_VALUE, writeExpression,
  type Alternatives, type Condition, type Operator,
} from './policyConditions'

export interface BuilderMetadataServer {
  id: number
  namespace: string
  name: string
  last_catalog_at?: string | null
  stale?: boolean
}

/** What the conditions can be about. */
export interface BuilderMetadata {
  methods: string[]
  servers: BuilderMetadataServer[]
  stale_servers: BuilderMetadataServer[]
  tools: string[]
  resources: string[]
  prompts: string[]
  identities: string[]
  identity_kinds: string[]
  teams: { id: number; name: string; slug: string }[]
  network_lists?: string[]
  refreshing?: boolean
}

interface Props {
  value: string
  onChange: (value: string) => void
  metadata?: BuilderMetadata | null
  onRefreshMetadata?: () => void
}

const EXAMPLE = 'mcp.server = "github" and mcp.tool ~ "^github__(get|list)_"'

const WRITTEN_FIELDS = [
  'mcp.tool', 'mcp.server', 'mcp.arg["…"]', 'mcp.prompt', 'mcp.resource', 'mcp.method',
  'mcp.identity', 'mcp.identity.kind', 'mcp.team', 'auth.claim["…"]', 'ip.src',
]
const WRITTEN_OPERATORS = [
  '=', '!=', 'in ["…", "…"]', 'not in ["…", "…"]', 'contains', 'starts_with', 'ends_with', '~', '!~', '>', '<', 'exists', 'not exists',
  'in $network:…', 'not in $network:…', 'and', 'or', 'not', '(…)',
]

/** Says which calls a policy is for, with a form or as an expression. */
export default function McpPolicyExpressionBuilder({ value, onChange, metadata, onRefreshMetadata }: Props) {
  const { t } = useTranslation('pages')
  const [seen, setSeen] = useState(value)
  const [alternatives, setAlternatives] = useState(() => readExpression(value))
  const [mode, setMode] = useState<'form' | 'text'>(alternatives ? 'form' : 'text')
  const [checked, setChecked] = useState({ text: '', error: '' })

  // It was changed elsewhere, for example by choosing an example.
  if (value !== seen) {
    setSeen(value)
    setAlternatives(readExpression(value))
  }

  const text = (key: string, values: Record<string, unknown> = {}) => t(`mcpGateway.policies.${key}`, values)

  const write = (next: string) => {
    setSeen(next)
    onChange(next)
  }

  const changeText = (next: string) => {
    setAlternatives(readExpression(next))
    write(next)
  }

  const change = (next: Alternatives) => {
    setAlternatives(next.length > 0 ? next : [[newCondition()]])
    write(next.length > 0 ? writeExpression(next) : '')
  }

  const canCheck = !!value.trim() && !isUnfinished(value)
  useEffect(() => {
    if (!canCheck) return
    let gone = false
    const timer = setTimeout(async () => {
      try {
        const { data } = await mcp.policies.validate(value)
        if (!gone) setChecked({ text: value, error: data.ok ? '' : data.error || t('mcpGateway.policies.notValid') })
      } catch {
        // Saving checks it again.
      }
    }, 400)
    return () => {
      gone = true
      clearTimeout(timer)
    }
  }, [value, canCheck, t])

  // The gateway is asking the servers for their tools.
  const refreshing = metadata?.refreshing
  useEffect(() => {
    if (!refreshing || !onRefreshMetadata) return
    const timer = setInterval(onRefreshMetadata, 3000)
    return () => clearInterval(timer)
  }, [refreshing, onRefreshMetadata])

  const isChecked = canCheck && checked.text === value

  return (
    <div className="space-y-3">
      <Tabs
        tabs={[
          { id: 'form', label: text('formTab'), icon: SlidersHorizontal },
          { id: 'text', label: text('textTab'), icon: Code2 },
        ]}
        active={mode}
        onChange={(id) => setMode(id as 'form' | 'text')}
      />
      {mode === 'text'
        ? <ExpressionText value={value} onChange={changeText} />
        : alternatives
          ? <Conditions alternatives={alternatives} metadata={metadata} onChange={change} />
          : <p className="text-sm text-muted-foreground">{text('onlyText')}</p>}
      {isChecked && checked.error && <p role="alert" className="text-xs text-red-400 [overflow-wrap:anywhere]">{checked.error}</p>}
      {isChecked && !checked.error && mode === 'text' && <p className="text-xs text-green-400">{text('valid')}</p>}
    </div>
  )
}

function Conditions({ alternatives, metadata, onChange }: { alternatives: Alternatives; metadata?: BuilderMetadata | null; onChange: (next: Alternatives) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const text = (key: string, values: Record<string, unknown> = {}) => t(`pages:mcpGateway.policies.${key}`, values)

  const change = (at: number, conditions: Condition[]) =>
    onChange(alternatives.map((one, i) => (i === at ? conditions : one)).filter((one) => one.length > 0))

  const uses = (...fields: string[]) => alternatives.some((conditions) => conditions.some((one) => fields.includes(one.field)))
  // A server that was asked before still has suggestions, though they may be old.
  const unknown = (metadata?.stale_servers ?? []).filter((server) => !server.last_catalog_at)

  return (
    <div className="space-y-3">
      {alternatives.map((conditions, at) => (
        <div key={at} className="space-y-3">
          {at > 0 && (
            <div className="flex items-center gap-3 text-xs font-medium text-muted-foreground">
              {text('or')}<span className="h-px flex-1 bg-border" />
            </div>
          )}
          {conditions.map((condition, row) => (
            <div key={row} className="space-y-3">
              {row > 0 && <p className="text-xs font-medium text-muted-foreground">{text('and')}</p>}
              <ConditionRow
                condition={condition}
                metadata={metadata}
                onChange={(next) => change(at, conditions.map((one, i) => (i === row ? next : one)))}
                onRemove={alternatives.length > 1 || conditions.length > 1 ? () => change(at, conditions.filter((_, i) => i !== row)) : undefined}
              />
            </div>
          ))}
          <Button size="sm" variant="ghost" icon={Plus} onClick={() => change(at, [...conditions, newCondition()])}>{text('addCondition')}</Button>
        </div>
      ))}
      {uses('ip.src') && <p className="text-xs text-muted-foreground">{text((metadata?.network_lists ?? []).length > 0 ? 'networkHelp' : 'noNetworks')}</p>}
      {unknown.length > 0 && uses('mcp.tool', 'mcp.prompt', 'mcp.resource') && (
        <p className="text-xs text-muted-foreground">{text(metadata?.refreshing ? 'askingServers' : 'unknownTools', { names: unknown.map((server) => server.name).join(', ') })}</p>
      )}
      <Button size="sm" variant="ghost" icon={Plus} onClick={() => onChange([...alternatives, [newCondition()]])}>{text('addAlternative')}</Button>
    </div>
  )
}

interface Option { value: string; label: string }

function ConditionRow({ condition, metadata, onChange, onRemove }: {
  condition: Condition
  metadata?: BuilderMetadata | null
  onChange: (condition: Condition) => void
  onRemove?: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const keysId = useId()
  const { field, key, operator, values } = condition
  const text = (name: string, options: Record<string, unknown> = {}) => t(`pages:mcpGateway.policies.${name}`, options)

  const same = (names: string[] = []): Option[] => names.map((name) => ({ value: name, label: name }))
  /** The only values a field can have. */
  const choices: Record<string, Option[]> = {
    'mcp.server': (metadata?.servers ?? []).map((server) => ({ value: server.namespace, label: server.name === server.namespace ? server.name : `${server.name} (${server.namespace})` })),
    'mcp.method': same(metadata?.methods),
    'mcp.team': (metadata?.teams ?? []).map((team) => ({ value: team.slug, label: team.name })),
    'mcp.identity.kind': (metadata?.identity_kinds ?? []).map((kind) => ({ value: kind, label: t(`pages:mcpGateway.identities.kinds.${kind}`) })),
  }
  const suggestions: Record<string, string[] | undefined> = {
    'mcp.tool': metadata?.tools, 'mcp.prompt': metadata?.prompts, 'mcp.resource': metadata?.resources, 'mcp.identity': metadata?.identities,
  }

  // The policies of one team only see its own calls.
  const isOffered = (name: string) => name !== 'mcp.team' || name === field || choices[name].length > 1
  const known = FIELD_GROUPS.some((group) => group.fields.some((one) => one.name === field))
  const operators = operatorsOf(field).includes(operator) ? operatorsOf(field) : [...operatorsOf(field), operator]

  const setOperator = (next: Operator) => {
    const keep = NETWORKS.includes(next) === NETWORKS.includes(operator) && !WITHOUT_VALUE.includes(next)
    onChange({ ...condition, operator: next, values: !keep ? [] : LISTS.includes(next) ? values : values.slice(0, 1) })
  }

  const valueInput = (): ReactNode => {
    if (WITHOUT_VALUE.includes(operator)) return null
    const label = text('value')
    const options = NETWORKS.includes(operator) ? same(metadata?.network_lists) : choices[field]
    if (LISTS.includes(operator)) return <ValuesInput label={label} values={values} options={options ?? same(suggestions[field])} onChange={(next) => onChange({ ...condition, values: next })} />
    const [value = ''] = values
    const setValue = (next: string) => onChange({ ...condition, values: next ? [next] : [] })
    if (options) {
      return (
        <select className="input !w-auto min-w-40 flex-[2]" aria-label={label} value={value} onChange={(e) => setValue(e.target.value)}>
          <option value="">{text('choose')}</option>
          {[...options, ...(value && !options.some((one) => one.value === value) ? same([value]) : [])].map((one) => <option key={one.value} value={one.value}>{one.label}</option>)}
        </select>
      )
    }
    const isPattern = operator === 'matches' || operator === 'matchesNot'
    return (
      <SuggestInput
        label={label}
        type={operator === 'more' || operator === 'less' ? 'number' : 'text'}
        placeholder={isPattern ? '^github__(get|list)_' : label}
        value={value}
        suggestions={isPattern ? [] : suggestions[field] ?? []}
        onChange={setValue}
      />
    )
  }

  return (
    <div className="flex items-start gap-1">
      <div className="flex min-w-0 flex-1 flex-wrap gap-2">
        <select className="input !w-auto min-w-36 flex-1" aria-label={text('field')} value={field} onChange={(e) => onChange(newCondition(e.target.value))}>
          {!known && <option value={field}>{field}</option>}
          {FIELD_GROUPS.map((group) => (
            <optgroup key={group.label} label={text(`fields.${group.label}`)}>
              {group.fields.filter((one) => isOffered(one.name)).map((one) => <option key={one.name} value={one.name}>{text(`fields.${one.label}`)}</option>)}
            </optgroup>
          ))}
        </select>
        {hasKey(field) && (
          <>
            <input
              className="input !w-auto min-w-20 flex-1 font-mono"
              aria-label={text('key')}
              placeholder={field === 'mcp.arg' ? 'path' : 'sub'}
              list={field === 'auth.claim' ? keysId : undefined}
              value={key}
              onChange={(e) => onChange({ ...condition, key: e.target.value })}
            />
            {field === 'auth.claim' && <datalist id={keysId}>{['sub', 'iss', 'aud', 'email', 'scope'].map((name) => <option key={name} value={name} />)}</datalist>}
          </>
        )}
        <select className="input !w-auto min-w-40 flex-[1.4]" aria-label={text('operator')} value={operator} onChange={(e) => setOperator(e.target.value as Operator)}>
          {operators.map((one) => <option key={one} value={one}>{text(`operators.${one}`)}</option>)}
        </select>
        {valueInput()}
      </div>
      {onRemove && <IconButton icon={X} aria-label={text('removeCondition')} className="mt-1" onClick={onRemove} />}
    </div>
  )
}

function SuggestInput({ label, type, placeholder, value, suggestions, onChange }: {
  label: string
  type: 'text' | 'number'
  placeholder: string
  value: string
  suggestions: string[]
  onChange: (value: string) => void
}) {
  const id = useId()
  return (
    <>
      <input
        className="input !w-auto min-w-40 flex-[2] font-mono"
        type={type}
        aria-label={label}
        placeholder={placeholder}
        autoComplete="off"
        list={suggestions.length > 0 ? id : undefined}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      {suggestions.length > 0 && <datalist id={id}>{suggestions.map((one) => <option key={one} value={one} />)}</datalist>}
    </>
  )
}

/** Several values, each of which can be chosen or typed. */
function ValuesInput({ label, values, options, onChange }: { label: string; values: string[]; options: Option[]; onChange: (values: string[]) => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [typed, setTyped] = useState('')
  const left = options.filter((one) => !values.includes(one.value))

  const add = (value: string) => {
    const next = value.trim()
    setTyped('')
    if (next && !values.includes(next)) onChange([...values, next])
  }

  return (
    <div className="flex min-w-40 flex-[2] flex-wrap items-center gap-1">
      {values.map((value) => (
        <span key={value} className="inline-flex max-w-full items-center gap-1 rounded bg-muted ps-2 text-xs">
          <span className="min-w-0 font-mono [overflow-wrap:anywhere]">{options.find((one) => one.value === value)?.label ?? value}</span>
          <IconButton icon={X} size="sm" aria-label={`${t('common:actions.remove')}: ${value}`} onClick={() => onChange(values.filter((one) => one !== value))} />
        </span>
      ))}
      <input
        className="input !w-auto min-w-40 flex-1 font-mono"
        aria-label={label}
        placeholder={t('pages:mcpGateway.policies.addValue')}
        autoComplete="off"
        list={id}
        value={typed}
        onChange={(e) => {
          // A value that was chosen from the list is complete, one that is being typed may go on.
          const { inputType } = e.nativeEvent as InputEvent
          const chosen = (!inputType || inputType === 'insertReplacementText') && left.some((one) => one.value === e.target.value)
          if (chosen) add(e.target.value)
          else setTyped(e.target.value)
        }}
        onKeyDown={(e) => {
          if (e.key !== 'Enter' || !typed.trim()) return
          e.preventDefault()
          add(typed)
        }}
        onBlur={() => typed.trim() && add(typed)}
      />
      <datalist id={id}>{left.map((one) => <option key={one.value} value={one.value}>{one.label}</option>)}</datalist>
    </div>
  )
}

function ExpressionText({ value, onChange }: { value: string; onChange: (value: string) => void }) {
  const { t } = useTranslation('pages')
  const input = useRef<HTMLTextAreaElement>(null)

  const insert = (part: string) => {
    const { selectionStart: start = value.length, selectionEnd: end = value.length } = input.current ?? {}
    const before = value.slice(0, start)
    const added = `${before && !/[\s(]$/.test(before) ? ' ' : ''}${part}`
    onChange(before + added + value.slice(end))
    requestAnimationFrame(() => {
      input.current?.focus()
      // The dots stand for what is to be typed.
      const dots = added.indexOf('…')
      input.current?.setSelectionRange(start + (dots < 0 ? added.length : dots), start + (dots < 0 ? added.length : dots + 1))
    })
  }

  return (
    <div className="space-y-2">
      <textarea ref={input} className="input font-mono" rows={3} aria-label={t('mcpGateway.policies.expression')} placeholder={EXAMPLE} value={value} onChange={(e) => onChange(e.target.value)} />
      {([['insertField', WRITTEN_FIELDS], ['insertOperator', WRITTEN_OPERATORS]] as const).map(([label, parts]) => (
        <div key={label} className="flex flex-wrap items-center gap-1">
          <span className="me-1 text-xs text-muted-foreground">{t(`mcpGateway.policies.${label}`)}</span>
          {parts.map((part) => (
            <button key={part} type="button" className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs hover:bg-muted/70" onClick={() => insert(part)}>{part}</button>
          ))}
        </div>
      ))}
    </div>
  )
}
