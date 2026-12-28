import { useCallback, useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import useWafWords, { CATEGORIES } from '../../hooks/useWafWords'
import {
  BLANK_EXCEPTION, canCompare, canName, CRS_TAG, eventsCovered, ExceptionFields, hasNames, Kind, kindOf, onlyScores, PARTS, pathOf, readEvents, Selected, selectedBy, selectorsOf, SignatureOptions,
  splitList, takesScores, Target, targetFields, targetsOf, WafData, WafEvent, Where, whereOf, widthOf,
} from '../../lib/waf'
import { waf, wafExceptions } from '../../services/api'
import { Field, MoreOptions, Section } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import MultiValueInput from '../MultiValueInput'
import { IconButton, SegmentedControl } from '../ui'
import ExceptionText, { Risks, WidthBadge } from './ExceptionText'

const OPERATORS = ['equals', 'startsWith', 'contains', 'regex'] as const
const NUMERIC = ['gt', 'lt'] as const
/** What a signature can be told to do instead. Everything else is written by hand. */
const CHANGES = ['pass', 'deny'] as const
const LOOK_BACK = 500

const loadOptions = (): Promise<SignatureOptions> => wafExceptions.options().then(({ data }) => data)
const loadEvents = (): Promise<WafEvent[]> => waf.logs(LOOK_BACK, { module: 'waf' }).then(({ data }) => readEvents(data))

interface Form {
  name: string
  description: string
  policy: number | null
  kind: Kind
  selected: Selected
  ids: string
  tags: string
  /** Old ones can select in several ways at once. What is chosen now replaces that. */
  asBefore: boolean
  targets: Target[]
  change: string
  where: Where
  variable: string
  operator: string
  value: string
  matcher: string
  content: string
}

const VARIABLE: Partial<Record<Where, string>> = {
  path: 'REQUEST_FILENAME', address: 'REMOTE_ADDR', host: 'REQUEST_HEADERS:Host', method: 'REQUEST_METHOD',
}

const toForm = (ex: ExceptionFields): Form => {
  const kind = kindOf(ex)
  const targets = targetsOf(ex)
  return {
    name: ex.name,
    description: ex.description ?? '',
    policy: ex.waf_rule_id,
    kind,
    selected: ex === BLANK_EXCEPTION ? 'ids' : selectedBy(ex),
    asBefore: true,
    ids: splitList(ex.rule_id).join(','),
    tags: splitList(ex.rule_tag).filter((tag) => tag !== CRS_TAG).join(','),
    targets: kind === 'field' && targets.length ? targets : [{ zone: 'ARGS', name: '' }],
    change: ex.update_action ?? (kind === 'change' ? '' : 'pass'),
    where: ex === BLANK_EXCEPTION ? 'path' : whereOf(ex),
    variable: ex.condition_variable ?? 'REQUEST_HEADERS:',
    operator: ex.condition_operator || 'equals',
    value: ex.condition_value ?? '',
    matcher: ex.matcher || 'equals',
    content: ex.value ?? '',
  }
}

/** What each part of an exception is made from in the form. */
const MADE_FROM: [(keyof ExceptionFields)[], (keyof Form)[]][] = [
  [['rule_id', 'rule_tag', 'rule_msg'], ['kind', 'selected', 'ids', 'tags']],
  [['zone', 'variable'], ['kind', 'targets']],
  [['matcher', 'value'], ['kind', 'matcher', 'content']],
  [['update_action', 'update_target'], ['kind', 'change']],
  [['condition_variable', 'condition_operator', 'condition_value'], ['kind', 'where', 'variable', 'operator', 'value']],
]
/** An old one can do nothing for a reason that the form does not show. It must not
 *  start to let requests through because somebody gave it another name. */
const keepUntouched = (fields: ExceptionFields, row: ExceptionFields, touched: Set<keyof Form>): ExceptionFields => {
  const kept = MADE_FROM.filter(([, from]) => !from.some((key) => touched.has(key))).flatMap(([parts]) => parts)
  // "comment" is saved as "remove", which takes more than IDs.
  const same = row.action === 'comment' ? kept.filter((part) => !part.startsWith('rule_')) : kept
  return { ...fields, ...Object.fromEntries(same.map((part) => [part, row[part]])) }
}

const toFields = (form: Form, row: ExceptionFields): ExceptionFields => {
  const { kind, selected, where } = form
  const always = where === 'always' || kind === 'change'
  // One from before there was a word for it keeps its own, as long as it is about the same.
  const kept = whereOf(row) === where ? row.condition_variable : null
  const before = form.asBefore && kind !== 'change' ? selectorsOf(row) : null
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    waf_rule_id: form.policy,
    action: kind === 'field' ? 'allow' : kind === 'change' ? 'update' : 'remove',
    rule_id: selected === 'ids' ? form.ids || null : before?.ids.join(',') || null,
    // Without any signature, "off" is for the whole WAF.
    rule_tag: selected === 'tags' ? form.tags || null
      : selected === 'all' && (kind === 'field' || selectorsOf(row).tags.includes(CRS_TAG)) ? CRS_TAG : before?.tags.join(',') || null,
    rule_msg: selected === 'messages' ? row.rule_msg : before?.messages.join(',') || null,
    ...(kind === 'field' ? targetFields(form.targets.map(({ zone, name }) => ({ zone, name: name.trim() }))) : { zone: null, variable: null }),
    matcher: form.matcher,
    value: kind === 'field' ? form.content || null : null,
    update_action: kind === 'change' ? form.change.trim() || null : null,
    update_target: kind === 'change' ? row.update_target : null,
    condition_variable: always ? null : where === 'other' ? form.variable.trim() : kept ?? VARIABLE[where]!,
    condition_operator: where === 'address' ? 'ipMatch' : where === 'host' || where === 'method' ? 'equals' : form.operator,
    // As it is for a path: "/a " is another one than "/a".
    condition_value: always ? null : where === 'path' ? form.value : where === 'address' ? splitList(form.value).join(',')
      : where === 'host' ? form.value.trim().toLowerCase() : where === 'method' ? form.value.trim().toUpperCase() : form.value.trim(),
  }
}

interface Props {
  data: WafData
  /** To change one that is there, or to start with. */
  exception?: ExceptionFields
  /** The request that it is made for. */
  event?: WafEvent
  isNew: boolean
  onSave: (fields: ExceptionFields) => Promise<unknown>
  onClose: () => void
}

export default function ExceptionDialog({ data, exception, event, isNew, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatLogTimestamp } = useDateTime()
  const { category } = useWafWords()
  const id = useId()
  const row = exception ?? BLANK_EXCEPTION
  const { data: options } = useLoad(loadOptions)
  const { data: events } = useLoad(loadEvents)
  const [form, setForm] = useState(() => toForm(row))
  const [sure, setSure] = useState(false)
  const [touched, setTouched] = useState<Set<keyof Form>>(new Set())
  const set = (change: Partial<Form>) => {
    setForm((now) => ({ ...now, ...change }))
    setTouched((now) => new Set([...now, ...(Object.keys(change) as (keyof Form)[])]))
    setSure(false)
  }
  const { kind, selected, where } = form
  const fields = isNew ? toFields(form, row) : keepUntouched(toFields(form, row), row, touched)
  const width = widthOf(fields)

  /** Why it cannot be saved yet. The rest is up to the server. */
  const missing = () => {
    if (!fields.name) return t('pages:waf.exceptionDialog.errors.name')
    if (selected === 'ids' && !form.ids) return t('pages:waf.exceptionDialog.errors.ids')
    if (selected === 'ids' && splitList(form.ids).some(takesScores)) return t('pages:waf.exceptionDialog.errors.score')
    if (selected === 'tags' && !form.tags) return t('pages:waf.exceptionDialog.errors.tags')
    if (kind === 'field' && form.targets.some(({ name }) => !canName(name.trim()))) return t('pages:waf.exceptionDialog.errors.fieldName')
    if (kind === 'change' && !fields.update_action) return t('pages:waf.exceptionDialog.errors.change')
    if (kind === 'off' && selected === 'all' && where === 'always') return t('pages:waf.exceptionDialog.errors.everything')
    if (fields.condition_variable !== null && !fields.condition_value) return t(`pages:waf.exceptionDialog.errors.${where === 'path' ? 'path' : 'value'}`)
    if (where === 'path' && kind !== 'change' && !fields.condition_value?.startsWith('/')) return t('pages:waf.exceptionDialog.errors.path')
    if (where === 'path' && kind !== 'change' && !canCompare(form.value, form.operator)) return t('pages:waf.exceptionDialog.errors.oddPath')
    return ''
  }

  const read = () => {
    const reason = missing()
    if (reason) return reason
    if (width === 'veryWide' && !sure) return t('pages:waf.exceptionDialog.errors.sure')
    return fields
  }

  const incomplete = !!missing()
  const covered = incomplete || !events ? null : eventsCovered(fields, events, options, data.policies, data.listeners)
  const listenerOf = data.policies.length > 1 || form.policy !== null

  return (
    <FormDialog
      title={t(`pages:waf.exceptionDialog.${isNew ? 'addTitle' : 'editTitle'}`)}
      read={read}
      onSave={onSave}
      onClose={onClose}
    >
      {event && (
        <p className="rounded-lg border border-border bg-muted/30 p-3 text-sm [overflow-wrap:anywhere]">
          {t('pages:waf.exceptionDialog.fromEvent', { path: pathOf(event.uri), client: event.client ?? '—', time: formatLogTimestamp(event.time) })}
          {' '}
          {t(`pages:waf.exceptionDialog.${kind === 'field' ? 'fromEventNarrow' : 'fromEventNoField'}`)}
          {/* The policy has a setting for these. */}
          {form.ids === '911100' && ` ${t('pages:waf.exceptionDialog.methodHint')}`}
        </p>
      )}

      <Field label={t('pages:waf.exceptionDialog.name')} htmlFor={`${id}-name`}>
        <input id={`${id}-name`} type="text" className="input" maxLength={255} value={form.name} placeholder={t('pages:waf.exceptionDialog.namePlaceholder')} onChange={(e) => set({ name: e.target.value })} />
      </Field>

      <Section title={t('pages:waf.exceptionDialog.what')}>
        <div>
          <SegmentedControl
            aria-label={t('pages:waf.exceptionDialog.what')}
            className="h-auto flex-wrap [&>button]:h-8"
            options={(['field', 'off', 'change'] as const).map((value) => ({ value, label: t(`pages:waf.exceptionDialog.kinds.${value}`) }))}
            value={kind}
            onChange={(next) => set({ kind: next, ...(next === 'change' && { selected: 'ids', where: 'always', asBefore: false }) })}
          />
          <p className="mt-1 text-xs text-muted-foreground">{t(`pages:waf.exceptionDialog.kindHints.${kind}`)}</p>
        </div>

        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <label className="label !mb-0" htmlFor={`${id}-signatures`}>{t('pages:waf.exceptionDialog.signatures')}</label>
            {kind !== 'change' && (
              <select className="input !w-auto" aria-label={t('pages:waf.exceptionDialog.chooseBy')} value={selected} onChange={(e) => set({ selected: e.target.value as Selected, asBefore: false })}>
                {(['ids', 'tags', 'all'] as const).map((one) => <option key={one} value={one}>{t(`pages:waf.exceptionDialog.by.${one}`)}</option>)}
                {/* It takes the exact text, so there is no reason to start with it. */}
                {selectedBy(row) === 'messages' && <option value="messages">{t('pages:waf.exceptionDialog.by.messages')}</option>}
              </select>
            )}
          </div>
          {selected === 'ids' && (
            <>
              <MultiValueInput
                id={`${id}-signatures`}
                value={form.ids}
                placeholder={t('pages:waf.exceptionDialog.idsPlaceholder')}
                options={(options?.rules ?? []).filter((rule) => !onlyScores(rule.id)).map((rule) => ({
                  value: rule.id,
                  hint: [rule.msg, rule.hits > 0 && t('pages:waf.exceptionDialog.hits', { hits: rule.hits })].filter(Boolean).join(' · '),
                }))}
                onChange={(ids) => set({ ids })}
              />
              <ul className="text-xs text-muted-foreground">
                {splitList(form.ids).map((one) => {
                  const msg = options?.rules.find((rule) => rule.id === one)?.msg
                  return msg && <li key={one}>{one}: {msg}</li>
                })}
              </ul>
            </>
          )}
          {selected === 'tags' && (
            <MultiValueInput
              id={`${id}-signatures`}
              value={form.tags}
              options={[...new Set([...CATEGORIES, ...(options?.tags ?? [])])].filter((tag) => tag !== CRS_TAG).map((tag) => ({ value: tag, hint: category(tag) === tag ? undefined : category(tag) }))}
              onChange={(tags) => set({ tags })}
            />
          )}
          {selected === 'messages' && <p className="text-sm">{row.rule_msg}</p>}
        </div>

        {kind === 'field' && (
          <fieldset className="space-y-2">
            <legend className="label">{t('pages:waf.exceptionDialog.fields')}</legend>
            {form.targets.map((target, i) => {
              const patch = (change: Partial<Target>) => set({ targets: form.targets.map((one, n) => (n === i ? { ...one, ...change } : one)) })
              const known = [...PARTS] as string[]
              return (
                <div key={i} className="flex items-center gap-2">
                  <select
                    className="input !w-auto min-w-0 flex-1"
                    aria-label={t('pages:waf.exceptionDialog.part')}
                    value={target.zone}
                    onChange={(e) => patch({ zone: e.target.value, ...(!hasNames(e.target.value) && { name: '' }) })}
                  >
                    {(known.includes(target.zone) ? known : [target.zone, ...known]).map((zone) => (
                      <option key={zone} value={zone}>{known.includes(zone) ? t(`pages:waf.partLabel.${zone}`) : zone}</option>
                    ))}
                  </select>
                  {hasNames(target.zone) && (
                    <input
                      type="text"
                      dir="ltr"
                      className="input !w-auto min-w-0 flex-1 font-mono"
                      aria-label={t('pages:waf.exceptionDialog.partName')}
                      placeholder={t('pages:waf.exceptionDialog.partNamePlaceholder')}
                      list={`${id}-names-${i}`}
                      autoComplete="off"
                      spellCheck={false}
                      value={target.name}
                      onChange={(e) => patch({ name: e.target.value })}
                    />
                  )}
                  <datalist id={`${id}-names-${i}`}>
                    {(options?.variables ?? []).filter(({ zone, key }) => zone === target.zone && key).map(({ key }) => <option key={key} value={key} />)}
                  </datalist>
                  {form.targets.length > 1 && (
                    <IconButton icon={X} aria-label={t('common:actions.remove')} onClick={() => set({ targets: form.targets.filter((_, n) => n !== i) })} />
                  )}
                </div>
              )
            })}
            <button type="button" className="flex items-center gap-1 text-xs text-primary hover:underline" onClick={() => set({ targets: [...form.targets, { zone: 'ARGS', name: '' }] })}>
              <Plus className="h-3 w-3" /> {t('pages:waf.exceptionDialog.addField')}
            </button>
            <p className="text-xs text-muted-foreground">{t('pages:waf.exceptionDialog.fieldsHint')}</p>
          </fieldset>
        )}

        {kind === 'change' && (
          <Field label={t('pages:waf.exceptionDialog.change')} htmlFor={`${id}-change`} hint={t('pages:waf.exceptionDialog.changeHint')}>
            <input id={`${id}-change`} type="text" dir="ltr" className="input font-mono" list={`${id}-changes`} autoComplete="off" spellCheck={false} value={form.change} onChange={(e) => set({ change: e.target.value })} />
            <datalist id={`${id}-changes`}>{CHANGES.map((one) => <option key={one} value={one}>{t(`pages:waf.exceptionDialog.changes.${one}`)}</option>)}</datalist>
          </Field>
        )}
      </Section>

      {(kind !== 'change' || listenerOf) && (
        <Section title={t('pages:waf.exceptionDialog.where')}>
          {kind !== 'change' && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t('pages:waf.exceptionDialog.requests')} htmlFor={`${id}-where`}>
                <select id={`${id}-where`} className="input" value={where} onChange={(e) => set({ where: e.target.value as Where, value: '', ...(e.target.value === 'path' && { operator: 'startsWith' }) })}>
                  {(['path', 'address', 'host', 'method', 'other', 'always'] as const).map((one) => <option key={one} value={one}>{t(`pages:waf.exceptionDialog.wheres.${one}`)}</option>)}
                </select>
              </Field>
              {where === 'other' && (
                <Field label={t('pages:waf.exceptionDialog.variable')} htmlFor={`${id}-variable`}>
                  <input id={`${id}-variable`} type="text" dir="ltr" className="input font-mono" autoComplete="off" spellCheck={false} value={form.variable} onChange={(e) => set({ variable: e.target.value })} />
                </Field>
              )}
              {(where === 'path' || where === 'other') && (
                <Field label={t('pages:waf.exceptionDialog.compare')} htmlFor={`${id}-operator`}>
                  <select id={`${id}-operator`} className="input" value={form.operator} onChange={(e) => set({ operator: e.target.value })}>
                    {(where === 'path' ? (['equals', 'startsWith'] as const) : [...OPERATORS, ...NUMERIC]).map((one) => <option key={one} value={one}>{t(`pages:waf.operators.${one}`)}</option>)}
                  </select>
                </Field>
              )}
              {where !== 'always' && (
                <div className={where === 'path' || where === 'other' ? 'sm:col-span-2' : undefined}>
                  <Field label={t(`pages:waf.exceptionDialog.values.${where}`)} htmlFor={`${id}-value`} hint={where === 'path' ? t(`pages:waf.exceptionDialog.pathHints.${form.operator === 'equals' ? 'equals' : 'startsWith'}`) : where === 'host' ? t('pages:waf.exceptionDialog.hostHint') : undefined}>
                    <input
                      id={`${id}-value`}
                      type="text"
                      dir="ltr"
                      className="input font-mono"
                      autoComplete="off"
                      spellCheck={false}
                      placeholder={{ path: '/admin/posts', address: '203.0.113.7, 10.0.0.0/8', host: 'www.example.com', method: 'PUT' }[where as string]}
                      value={form.value}
                      onChange={(e) => set({ value: e.target.value })}
                      // Copied from the address bar.
                      onBlur={() => where === 'path' && /^https?:\/\/|%[\da-f]{2}/i.test(form.value) && set({ value: pathOf(form.value.replace(/^https?:\/\/[^/]*/, '')) || '/' })}
                    />
                  </Field>
                </div>
              )}
            </div>
          )}
          <Field label={t('pages:waf.exceptionDialog.policy')} htmlFor={`${id}-policy`} hint={form.policy === null && data.policies.length > 1 ? t('pages:waf.exceptionDialog.policyHint') : undefined}>
            <select id={`${id}-policy`} className="input" value={form.policy ?? ''} onChange={(e) => set({ policy: e.target.value ? Number(e.target.value) : null })}>
              <option value="">{t('pages:waf.exceptionDialog.allPolicies')}</option>
              {data.policies.map((policy) => <option key={policy.id} value={policy.id}>{policy.name}</option>)}
            </select>
          </Field>
        </Section>
      )}

      {kind === 'field' && (
        <MoreOptions title={t('pages:businessLogic.sections.more')} used={!!row.value}>
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t('pages:waf.exceptionDialog.content')} htmlFor={`${id}-matcher`}>
              <select id={`${id}-matcher`} className="input" value={form.matcher} onChange={(e) => set({ matcher: e.target.value })}>
                {[...OPERATORS, ...NUMERIC].map((one) => <option key={one} value={one}>{t(`pages:waf.operators.${one}`)}</option>)}
              </select>
            </Field>
            <Field label={t('pages:waf.exceptionDialog.values.content')} htmlFor={`${id}-content`} hint={t('pages:waf.exceptionDialog.contentHint')}>
              <input id={`${id}-content`} type="text" dir="ltr" className="input font-mono" autoComplete="off" spellCheck={false} value={form.content} onChange={(e) => set({ content: e.target.value })} />
            </Field>
          </div>
        </MoreOptions>
      )}

      <Field label={t('pages:waf.exceptionDialog.reason')} htmlFor={`${id}-reason`}>
        <input id={`${id}-reason`} type="text" className="input" placeholder={t('pages:waf.exceptionDialog.reasonPlaceholder')} value={form.description} onChange={(e) => set({ description: e.target.value })} />
      </Field>

      <section aria-label={t('pages:waf.exceptionDialog.result')} aria-live="polite" className="space-y-3 rounded-lg border border-border bg-muted/30 p-4 text-sm">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h4 className="font-semibold">{t('pages:waf.exceptionDialog.result')}</h4>
          {!incomplete && (kind !== 'change' || width !== 'narrow') && <WidthBadge width={width} />}
        </div>
        {incomplete ? <p className="text-muted-foreground">{missing()}</p> : (
          <>
            <ExceptionText exception={fields} policies={data.policies} />
            {kind !== 'change' && <p className="text-xs text-muted-foreground">{t(`pages:waf.stillChecked.${kind}${selected === 'all' ? 'All' : ''}`)}</p>}
            <Risks exception={fields} />
            {covered && <Covered events={covered} total={events!.length} />}
            <Generated fields={fields} />
            {width === 'veryWide' && (
              <label className="flex items-start gap-2 font-medium">
                <input type="checkbox" className="mt-0.5" checked={sure} onChange={(e) => setSure(e.target.checked)} />
                {t('pages:waf.exceptionDialog.sure')}
              </label>
            )}
          </>
        )}
      </section>
    </FormDialog>
  )
}

/** Recent requests that have a hit less with it. An attack among them is a reason to think again. */
function Covered({ events, total }: { events: WafEvent[]; total: number }) {
  const { t } = useTranslation('pages')
  if (total === 0) return null
  const clients = new Set(events.map(({ client }) => client)).size
  const samples = [...new Set(events.map(({ client, uri }) => `${client} ${uri ?? ''}`))].slice(0, 5)
  return (
    <details className="text-xs text-muted-foreground">
      <summary className={events.length ? 'cursor-pointer' : 'list-none'}>
        {t(events.length ? 'waf.exceptionDialog.covered' : 'waf.exceptionDialog.coveredNone', { hits: events.length, clients, total })}
      </summary>
      {samples.length > 0 && (
        <ul dir="ltr" className="mt-1 space-y-0.5 font-mono">
          {samples.map((one) => <li key={one} className="truncate" title={one}>{one}</li>)}
        </ul>
      )}
    </details>
  )
}

/** What the WAF is told, and why the server would not take it. */
function Generated({ fields }: { fields: ExceptionFields }) {
  const { t } = useTranslation('pages')
  const [preview, setPreview] = useState<{ lines: string[]; problem: string | null } | null>(null)
  const text = JSON.stringify(fields)
  const load = useCallback(async () => {
    const { data } = await wafExceptions.preview(JSON.parse(text))
    return { lines: [...data.conditional, ...data.unconditional] as string[], problem: (data.problem ?? null) as string | null }
  }, [text])
  useEffect(() => {
    let current = true
    const timer = setTimeout(() => {
      load().then((answer) => current && setPreview(answer), () => current && setPreview(null))
    }, 400)
    return () => { current = false; clearTimeout(timer) }
  }, [load])
  if (!preview) return null
  return (
    <>
      {preview.problem && <p role="alert" className="text-red-400">{preview.problem}</p>}
      {preview.lines.length > 0 && (
        <details className="text-xs text-muted-foreground">
          <summary className="cursor-pointer">{t('waf.exceptionDialog.directives')}</summary>
          <pre dir="ltr" className="mt-1 overflow-x-auto rounded bg-background p-2 font-mono">{preview.lines.join('\n')}</pre>
        </details>
      )}
    </>
  )
}
