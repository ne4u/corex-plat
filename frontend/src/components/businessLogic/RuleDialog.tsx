import { useCallback, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { businessLogic } from '../../services/api'
import useLoad from '../../hooks/useLoad'
import { cn } from '../../lib/utils'
import ExpressionEditor from '../ExpressionEditor'
import FormDialog from '../FormDialog'
import { SegmentedControl } from '../ui'
import { DurationInput, Field, MethodsField, MoreOptions, PageFields, RefRows, ScopeFields, Section } from './fields'
import LimitsEditor from './LimitsEditor'
import LoginDialog from './LoginDialog'
import { LoginPayload } from './loginForm'
import LoginsField from './LoginsField'
import { ACTIONS, emptyScope, LogicData, LogicLogin, LogicRule, pathParams, RuleType, RuleUsage, Source, WINDOW } from './model'
import { comparesIds, hasExtras, needsBody, problemOf, RuleForm, RulePayload, toPayload, usesHistory } from './ruleForm'
import StepsEditor from './StepsEditor'

const RULE_TYPES: RuleType[] = ['claim_match', 'login_match', 'enumeration', 'unseen', 'sequence']
const OBJECT_SOURCES: Source[] = ['param', 'query', 'form', 'path', 'cookie']
const COMMON_CLAIMS = ['sub', 'user_id', 'uid', 'preferred_username', 'email', 'tenant_id', 'org_id']

/** Where the texts are that differ by type. */
const hints = (f: RuleForm) => (f.rule_type === 'enumeration' ? 'limits' : f.rule_type === 'unseen' ? 'shown' : 'form')

export default function RuleDialog({ data, rule, start, onSave, onSaveLogin, onClose }: {
  data: LogicData
  /** The rule to change. Without it, the dialog makes a new one. */
  rule?: LogicRule
  /** What the fields hold at first. */
  start: RuleForm
  onSave: (rule: RulePayload) => Promise<unknown>
  onSaveLogin: (login: LoginPayload) => Promise<LogicLogin>
  onClose: () => void
}) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [form, setForm] = useState(start)
  const [addingLogin, setAddingLogin] = useState(false)
  // Suggestions are extra: without them the form works as it is.
  const counting = rule?.rule_type === 'enumeration' ? rule.id : null
  const { data: usage } = useLoad(useCallback(async () => (counting ? (await businessLogic.usage(counting)).data as RuleUsage : null), [counting]))

  const patch = (change: Partial<RuleForm>) => setForm((f) => ({ ...f, ...change }))
  const params = pathParams(form.path)
  const { rule_type: type, action } = form

  /** No page shows what a cookie holds. */
  const setType = (rule_type: RuleType) => setForm((f) => ({
    ...f,
    rule_type,
    object_refs: f.object_refs.map((r) => (rule_type === 'unseen' && r.source === 'cookie' ? { ...r, source: 'param' } : r)),
  }))

  /** Takes the place of an ID that has no name yet. */
  const addId = (name: string, source: Source = 'param') => setForm((f) => {
    const free = f.object_refs.findIndex((r) => !r.name.trim())
    return { ...f, object_refs: free < 0 ? [...f.object_refs, { source, name }] : f.object_refs.map((r, i) => (i === free ? { source, name } : r)) }
  })

  /** In /users/:id, the ID to check is most likely there. */
  const pathDone = (path: string) => {
    const [only, ...others] = form.object_refs
    const names = pathParams(path)
    if (names.length > 0 && !others.length && only && !only.name.trim()) addId(names[names.length - 1], 'path')
  }

  const read = (): RulePayload | string => {
    const problem = problemOf(form)
    if (problem) return t(`businessLogic.errors.${problem.key}`, problem.values ?? {})
    const empty = emptyScope(form)
    if (empty) return t('businessLogic.errors.scope', { label: t(`businessLogic.form.${empty}`) })
    return toPayload(form)
  }

  const addLogin = async (login: LoginPayload) => {
    const saved = await onSaveLogin(login)
    setForm((f) => ({ ...f, login_ids: [...f.login_ids, saved.id] }))
  }

  const logins = (
    <LoginsField
      data={data}
      value={form.login_ids}
      needsUsername={type === 'login_match'}
      hint={t(`businessLogic.${type === 'unseen' ? 'shown' : 'form'}.loginsHint`)}
      onAdd={() => setAddingLogin(true)}
      onChange={(login_ids) => patch({ login_ids })}
    />
  )

  return (
    <>
      <FormDialog title={rule ? t('businessLogic.form.editTitle', { name: rule.name }) : t('businessLogic.addRule')} read={read} onSave={onSave} onClose={onClose}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t('businessLogic.table.name')} htmlFor={`${id}-name`}>
            <input id={`${id}-name`} type="text" className="input" required maxLength={120} autoComplete="off" value={form.name} onChange={(e) => patch({ name: e.target.value })} />
          </Field>
          <Field label={t('businessLogic.form.description')} htmlFor={`${id}-description`}>
            <input id={`${id}-description`} type="text" className="input" maxLength={1000} value={form.description} onChange={(e) => patch({ description: e.target.value })} />
          </Field>
        </div>

        <fieldset>
          <legend className="label">{t('businessLogic.form.type')}</legend>
          <div className="grid gap-2 sm:grid-cols-2">
            {RULE_TYPES.map((one) => (
              <label
                key={one}
                className={cn(
                  'flex cursor-pointer items-start gap-2 rounded-lg border p-3 text-sm transition-colors last:sm:col-span-2',
                  type === one ? 'border-primary bg-primary/10' : 'border-border hover:bg-muted/40'
                )}
              >
                <input type="radio" name={`${id}-type`} className="mt-0.5" checked={type === one} onChange={() => setType(one)} />
                <span>
                  <span className="font-medium">{t(`businessLogic.types.${one}`)}</span>
                  <span className="mt-0.5 block text-xs text-muted-foreground">{t(`businessLogic.typeHints.${one}`)}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        <Section title={t('businessLogic.sections.page')}>
          <PageFields
            id={id}
            value={form}
            pathHint={t('businessLogic.form.pathHint')}
            conditionsHint={t('businessLogic.form.conditionsHint')}
            usedIds={form.object_refs.map((r) => r.name)}
            onUseAsId={type === 'sequence' ? undefined : addId}
            onPathDone={pathDone}
            onChange={patch}
          />
          <MethodsField value={form.methods} onChange={(methods) => patch({ methods })} />
        </Section>

        <Section title={t('businessLogic.sections.check')}>
          {type === 'sequence' ? (
            <StepsEditor steps={form.steps} logins={logins} onChange={(steps) => patch({ steps })} />
          ) : (
            <RefRows
              rows={form.object_refs}
              sources={OBJECT_SOURCES.filter((s) => s !== 'cookie' || type !== 'unseen')}
              blank={{ source: 'param', name: '' }}
              label={t('businessLogic.form.objects')}
              addLabel={t('businessLogic.form.addObject')}
              hint={t(`businessLogic.${hints(form)}.objectsHint`)}
              params={params}
              min={1}
              onChange={(object_refs) => patch({ object_refs })}
            />
          )}
          {type === 'claim_match' && (
            <Field label={t('businessLogic.form.claim')} htmlFor={`${id}-claim`} hint={t('businessLogic.form.claimHint')}>
              <input id={`${id}-claim`} className="input font-mono" list={`${id}-claims`} required maxLength={200} spellCheck={false} value={form.claim} onChange={(e) => patch({ claim: e.target.value })} />
              <datalist id={`${id}-claims`}>{COMMON_CLAIMS.map((c) => <option key={c} value={c} />)}</datalist>
            </Field>
          )}
          {type === 'enumeration' && <LimitsEditor value={form} usage={usage} logins={logins} onChange={patch} />}
          {(type === 'login_match' || type === 'unseen') && logins}
          {type === 'unseen' && (
            <Field label={t('businessLogic.shown.window')} htmlFor={`${id}-shown`} hint={t('businessLogic.shown.windowHint')}>
              <DurationInput id={`${id}-shown`} {...WINDOW} value={form.shown_seconds} onChange={(shown_seconds) => patch({ shown_seconds })} />
            </Field>
          )}
          {comparesIds(form) && (
            <div className="space-y-1">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.ignore_case} onChange={(e) => patch({ ignore_case: e.target.checked })} />
                {t('businessLogic.form.ignoreCase')}
              </label>
              {type === 'login_match' && <p className="text-xs text-muted-foreground">{t('businessLogic.form.ignoreCaseHint')}</p>}
            </div>
          )}
        </Section>

        <Section title={t('businessLogic.sections.result')}>
          <div>
            <span className="label" id={`${id}-action`}>{t('businessLogic.table.action')}</span>
            <SegmentedControl
              aria-labelledby={`${id}-action`}
              options={ACTIONS.map((value) => ({ value, label: t(`businessLogic.actions.${value}`) }))}
              value={action}
              onChange={(value) => patch({ action: value })}
            />
            <p className="mt-1 text-xs text-muted-foreground">
              {t(`businessLogic.actionHints.${action}`)}{action !== 'log' && ` ${t('businessLogic.form.agentDown')}`}
            </p>
          </div>
          {action === 'block' && (
            <div className="grid gap-4 sm:grid-cols-2">
              <Field label={t('businessLogic.form.status')} htmlFor={`${id}-status`}>
                <input id={`${id}-status`} className="input" type="number" required min={400} max={599} value={form.status_code || ''} onChange={(e) => patch({ status_code: Number(e.target.value) })} />
              </Field>
              {type !== 'sequence' && (
                <Field label={t('businessLogic.form.ban')} htmlFor={`${id}-ban`} hint={t('businessLogic.form.banHint')}>
                  <DurationInput id={`${id}-ban`} optional max={90 * 86400} value={form.ban_seconds} onChange={(ban_seconds) => patch({ ban_seconds })} />
                </Field>
              )}
            </div>
          )}
          {(usesHistory(form) || type === 'enumeration') && (
            <p className={cn('text-xs', action === 'log' ? 'text-muted-foreground' : 'text-amber-400')}>{t(`businessLogic.${hints(form)}.rolloutHint`)}</p>
          )}
        </Section>

        <ScopeFields {...data} value={form} readsBodies={needsBody(form)} onChange={patch} />

        <MoreOptions title={t('businessLogic.sections.more')} used={hasExtras(start)}>
          {type !== 'sequence' && (
            <Field label={t('businessLogic.form.allowedValues')} htmlFor={`${id}-allowed`} hint={t('businessLogic.form.allowedValuesHint')}>
              <textarea id={`${id}-allowed`} className="input font-mono text-xs !h-20" placeholder={'me\nself'} value={form.allowed_values} onChange={(e) => patch({ allowed_values: e.target.value })} />
            </Field>
          )}
          <div role="group" aria-labelledby={`${id}-exempt`} className="space-y-2">
            <div>
              <span className="label" id={`${id}-exempt`}>{t('businessLogic.form.exempt')}</span>
              <p className="text-xs text-muted-foreground">{t('businessLogic.form.exemptHint')}</p>
            </div>
            <ExpressionEditor value={form.exempt_expression} onChange={(exempt_expression) => patch({ exempt_expression })} validate={businessLogic.validateExemption} requestOnly stage="logic" />
          </div>
          {comparesIds(form) && (
            <Field label={t(`businessLogic.form.${type === 'login_match' ? 'missingLogin' : 'missingClaim'}`)} htmlFor={`${id}-missing`} hint={t('businessLogic.form.missingClaimHint')}>
              <select id={`${id}-missing`} className="input" value={form.missing_claim} onChange={(e) => patch({ missing_claim: e.target.value as RuleForm['missing_claim'] })}>
                <option value="violation">{t('businessLogic.form.missingViolation')}</option>
                <option value="ignore">{t('businessLogic.form.missingIgnore')}</option>
              </select>
            </Field>
          )}
          {usesHistory(form) && (
            <Field label={t('businessLogic.form.unavailable')} htmlFor={`${id}-unavailable`} hint={t('businessLogic.form.unavailableHint')}>
              <select id={`${id}-unavailable`} className="input" value={form.on_unavailable} onChange={(e) => patch({ on_unavailable: e.target.value as RuleForm['on_unavailable'] })}>
                <option value="allow">{t('businessLogic.form.unavailableAllow')}</option>
                <option value="deny">{t('businessLogic.form.missingViolation')}</option>
              </select>
            </Field>
          )}
        </MoreOptions>

        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={form.enabled} onChange={(e) => patch({ enabled: e.target.checked })} />
          {t('businessLogic.form.enabled')}
        </label>
      </FormDialog>
      {addingLogin && <LoginDialog data={data} onSave={addLogin} onClose={() => setAddingLogin(false)} />}
    </>
  )
}
