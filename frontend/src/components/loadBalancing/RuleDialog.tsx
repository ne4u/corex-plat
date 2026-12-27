import { FormEvent, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, Trash2 } from 'lucide-react'
import { backendRules, getErrorDetail } from '../../services/api'
import {
  addHosts, chunkHosts, collapseHosts, CONDITION_TYPES, conditionsOf, expandHosts, HostEntry, hostConditions, keptRuleName,
  loadLastSettings, MAX_CONDITIONS, NAMED_TYPES, OPERATORS, parseHosts, RoutingRule, RuleCondition, ruleHosts, saveLastSettings,
  toRuleFields,
} from '../../lib/routingRules'
import Modal from '../Modal'
import { Button, IconButton, SegmentedControl } from '../ui'
import HostInput from './HostInput'

interface Named {
  id: number
  name: string
  protocol?: string
  mode?: string
}

interface Props {
  /** The rule to change, or without one a new rule. */
  editing?: RoutingRule
  /** Where a new rule starts from, instead of the last settings. */
  copyOf?: RoutingRule
  listeners: Named[]
  backends: Named[]
  rules: RoutingRule[]
  onClose: () => void
  /** Loads the rules again. */
  onSaved: () => Promise<void>
}

const VALUE_EXAMPLES: Record<string, string> = { path: '/api/', host: 'example.com', src: '10.0.0.0/8' }

function initialState({ editing, copyOf, listeners, backends }: Props) {
  const source = editing ?? copyOf
  if (source) {
    const conditions = conditionsOf(source)
    const hosts = ruleHosts(conditions)
    return {
      listenerId: String(source.listener_id),
      backendId: backends.some((b) => b.id === source.backend_id) ? String(source.backend_id) : '',
      byHost: hosts !== null,
      entries: collapseHosts(hosts ?? []),
      conditions,
      enabled: source.enabled,
    }
  }
  const last = loadLastSettings()
  const known = (list: Named[], id?: string) => (list.some((item) => String(item.id) === id) ? id! : '')
  const conditionType = CONDITION_TYPES.includes(last.conditionType ?? '') ? last.conditionType! : 'path'
  const operator = OPERATORS.includes(last.operator ?? '') ? last.operator! : 'beg'
  return {
    listenerId: known(listeners, last.listenerId) || String(listeners[0]?.id ?? ''),
    backendId: known(backends, last.backendId),
    byHost: last.byHost !== false,
    entries: [] as HostEntry[],
    conditions: [{ condition_type: conditionType, condition_name: '', operator, value: '' }] as RuleCondition[],
    enabled: true,
  }
}

export default function RuleDialog(props: Props) {
  const { editing, listeners, backends, rules, onClose, onSaved } = props
  const { t } = useTranslation(['pages', 'common'])
  const [initial] = useState(() => initialState(props))
  const [listenerId, setListenerId] = useState(initial.listenerId)
  const [backendId, setBackendId] = useState(initial.backendId)
  const [byHost, setByHost] = useState(initial.byHost)
  const [entries, setEntries] = useState(initial.entries)
  const [draft, setDraft] = useState('')
  const [conditions, setConditions] = useState(initial.conditions)
  const [enabled, setEnabled] = useState(initial.enabled)
  const [error, setError] = useState('')
  const [added, setAdded] = useState('')
  const [saving, setSaving] = useState(false)
  const formRef = useRef<HTMLFormElement>(null)
  const hostRef = useRef<HTMLInputElement>(null)
  const valueRef = useRef<HTMLInputElement>(null)
  const id = useId()

  // Ready to type at once.
  useEffect(() => { (hostRef.current ?? valueRef.current)?.focus() }, [])

  const ruleCount = byHost ? chunkHosts(entries).length : 1
  const mixed = new Set(conditions.slice(1).map((c) => c.join || 'and')).size > 1

  const showInvalid = (parts: string[]) => {
    setError(parts.length > 0 ? t('pages:listeners.rules.errors.notAHost', { value: parts.join(' ') }) : '')
  }

  const switchMode = (mode: string) => {
    const toHost = mode === 'host'
    if (toHost === byHost) return
    if (toHost) {
      const hosts = ruleHosts(conditions)
      if (hosts) setEntries(collapseHosts(hosts))
    } else if (entries.length > 0) {
      const names = expandHosts(entries)
      if (names.length > MAX_CONDITIONS) {
        setError(t('pages:listeners.rules.errors.tooManyHosts', { count: MAX_CONDITIONS }))
        return
      }
      setConditions(hostConditions(names))
    }
    setError('')
    setByHost(toHost)
  }

  const setCondition = (index: number, patch: Partial<RuleCondition>) => {
    setConditions((prev) => prev.map((c, i) => (i === index ? { ...c, ...patch } : c)))
  }

  const setType = (index: number, type: string) => {
    const { operator } = conditions[index]
    // "starts with" suits a path, but hardly ever a host or an address.
    const suited = operator === 'beg' && ['host', 'src'].includes(type) ? 'eq' : operator
    setCondition(index, { condition_type: type, operator: suited })
  }

  const save = async (another: boolean) => {
    setAdded('')
    let wanted = entries
    if (byHost) {
      // Also what was typed without Enter.
      const { hosts, invalid } = parseHosts(draft)
      wanted = addHosts(entries, hosts)
      setEntries(wanted)
      setDraft(invalid.join(' '))
      showInvalid(invalid)
      if (invalid.length > 0) return
      if (wanted.length === 0) {
        setError(t('pages:listeners.rules.errors.hostRequired'))
        hostRef.current?.focus()
        return
      }
    }
    const chunks = byHost ? chunkHosts(wanted) : []
    if (editing && chunks.length > 1) {
      setError(t('pages:listeners.rules.errors.tooManyHosts', { count: MAX_CONDITIONS }))
      return
    }

    setError('')
    setSaving(true)
    const target = { listener_id: Number(listenerId), backend_id: Number(backendId), enabled }
    try {
      if (editing) {
        const fields = toRuleFields(byHost ? hostConditions(expandHosts(wanted)) : conditions)
        await backendRules.update(editing.id, { ...fields, ...target, name: keptRuleName(editing), priority: editing.priority })
      } else {
        let priority = Math.max(0, ...rules.filter((r) => r.listener_id === target.listener_id).map((r) => r.priority ?? 0))
        const parts = byHost ? chunks.map((chunk) => hostConditions(expandHosts(chunk))) : [conditions]
        for (const [i, part] of parts.entries()) {
          priority += 1
          await backendRules.create({ ...toRuleFields(part), ...target, priority })
          // If a later one fails, saving again must not add this one twice.
          if (byHost) setEntries(chunks.slice(i + 1).flat())
        }
        saveLastSettings({ listenerId, backendId, byHost, conditionType: conditions[0].condition_type, operator: conditions[0].operator })
      }
    } catch (err) {
      setError(getErrorDetail(err, t('pages:listeners.rules.errors.failedToSave')))
      setSaving(false)
      void onSaved()
      return
    }
    await onSaved()
    setSaving(false)
    if (!another) {
      onClose()
      return
    }
    const backend = backends.find((b) => String(b.id) === backendId)?.name
    setAdded(byHost
      ? t('pages:listeners.rules.addedHosts', { hosts: expandHosts(wanted).join(', '), backend })
      : t('pages:listeners.rules.added', { backend }))
    setConditions([{ ...conditions[0], value: '' }])
    const next = byHost ? hostRef : valueRef
    next.current?.focus()
  }

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!saving) void save(false)
  }

  return (
    <Modal open onClose={onClose} title={t(editing ? 'pages:listeners.rules.editTitle' : 'pages:listeners.rules.addTitle')}>
      <form ref={formRef} onSubmit={submit} className="space-y-5">
        <div className="space-y-2">
          <SegmentedControl
            aria-label={t('pages:listeners.rules.matchBy')}
            options={[
              { value: 'host', label: t('pages:listeners.rules.byHost') },
              { value: 'other', label: t('pages:listeners.rules.byOther') },
            ]}
            value={byHost ? 'host' : 'other'}
            onChange={switchMode}
          />
          {byHost ? (
            <div>
              <label className="label" htmlFor={`${id}-hosts`}>{t('pages:listeners.rules.hosts')}</label>
              <HostInput
                id={`${id}-hosts`}
                inputRef={hostRef}
                entries={entries}
                onChange={(next) => { setEntries(next); setAdded('') }}
                draft={draft}
                onDraftChange={(next) => { setDraft(next); setAdded(''); setError('') }}
                onInvalid={showInvalid}
                aria-describedby={`${id}-hosts-help`}
              />
              <p id={`${id}-hosts-help`} className="mt-1 text-xs text-muted-foreground">
                {!editing && ruleCount > 1
                  ? t('pages:listeners.rules.savedAsSeveral', { count: ruleCount, max: MAX_CONDITIONS })
                  : t('pages:listeners.rules.hostsHelp')}
              </p>
            </div>
          ) : (
            <div className="space-y-3">
              {conditions.map((c, i) => (
                <div key={i} className="flex flex-wrap items-center gap-2">
                  {i > 0 && (
                    <select className="input !w-20" aria-label={t('pages:listeners.rules.join')} value={c.join || 'and'} onChange={(e) => setCondition(i, { join: e.target.value })}>
                      <option value="and">{t('pages:listeners.rules.and')}</option>
                      <option value="or">{t('pages:listeners.rules.or')}</option>
                    </select>
                  )}
                  <select className="input !w-36" aria-label={t('pages:listeners.rules.type')} value={c.condition_type} onChange={(e) => setType(i, e.target.value)}>
                    {CONDITION_TYPES.map((type) => <option key={type} value={type}>{t(`pages:listeners.rules.types.${type}`)}</option>)}
                  </select>
                  {NAMED_TYPES.includes(c.condition_type) && (
                    <input className="input !w-36" required aria-label={t('pages:listeners.rules.name')} placeholder={t('pages:listeners.rules.name')} value={c.condition_name || ''} onChange={(e) => setCondition(i, { condition_name: e.target.value })} />
                  )}
                  <select className="input !w-48" aria-label={t('pages:listeners.rules.operator')} value={c.operator} onChange={(e) => setCondition(i, { operator: e.target.value })}>
                    {OPERATORS.map((op) => <option key={op} value={op}>{t(`pages:listeners.rules.operators.${op}`)}</option>)}
                  </select>
                  {c.operator !== 'found' && (
                    <input
                      ref={i === 0 ? valueRef : undefined}
                      className="input !w-auto min-w-40 flex-1"
                      required
                      type={c.operator === 'len' ? 'number' : 'text'}
                      min={c.operator === 'len' ? 0 : undefined}
                      max={c.operator === 'len' ? 65535 : undefined}
                      aria-label={t('pages:listeners.rules.value')}
                      placeholder={['reg', 'len'].includes(c.operator) ? undefined : VALUE_EXAMPLES[c.condition_type]}
                      value={c.value || ''}
                      onChange={(e) => { setCondition(i, { value: e.target.value }); setAdded('') }}
                    />
                  )}
                  {conditions.length > 1 && (
                    <IconButton icon={Trash2} variant="danger" aria-label={t('pages:listeners.rules.remove')} onClick={() => setConditions(conditions.filter((_, other) => other !== i))} />
                  )}
                </div>
              ))}
              {mixed && <p className="text-xs text-muted-foreground">{t('pages:listeners.rules.mixedJoins')}</p>}
              {conditions.length < MAX_CONDITIONS && (
                <Button variant="secondary" size="sm" icon={Plus} onClick={() => setConditions([...conditions, { condition_type: 'path', condition_name: '', operator: 'beg', value: '', join: 'and' }])}>
                  {t('pages:listeners.rules.addCondition')}
                </Button>
              )}
            </div>
          )}
        </div>

        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label className="label" htmlFor={`${id}-backend`}>{t('pages:listeners.rules.sendTo')}</label>
            <select id={`${id}-backend`} className="input" required value={backendId} onChange={(e) => setBackendId(e.target.value)}>
              <option value="">{t('pages:listeners.rules.selectBackend')}</option>
              {[...backends].sort((a, b) => a.name.localeCompare(b.name)).map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
            </select>
          </div>
          <div>
            <label className="label" htmlFor={`${id}-listener`}>{t('pages:listeners.rules.listener')}</label>
            <select id={`${id}-listener`} className="input" required value={listenerId} onChange={(e) => setListenerId(e.target.value)}>
              {listeners.map((l) => <option key={l.id} value={l.id}>{l.name}</option>)}
            </select>
          </div>
        </div>

        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
          {t('pages:listeners.rules.enabled')}
        </label>

        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        {added && <p role="status" className="text-sm text-green-400">{added}</p>}

        <div className="flex flex-wrap justify-end gap-2 border-t border-border pt-4">
          <Button variant="ghost" onClick={onClose}>{t('common:actions.cancel')}</Button>
          {!editing && (
            <Button variant="secondary" disabled={saving} onClick={() => { if (formRef.current?.reportValidity()) void save(true) }}>
              {t('pages:listeners.rules.saveAndAdd')}
            </Button>
          )}
          <Button type="submit" disabled={saving}>{t(saving ? 'common:actions.saving' : 'common:actions.save')}</Button>
        </div>
      </form>
    </Modal>
  )
}
