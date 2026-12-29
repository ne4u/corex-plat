import { useCallback, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { isHttp } from '../../lib/apiArmor'
import { pageLabels } from '../../lib/responsePages'
import { ACTION_GROUPS, actionKey, hasLogSwitch, readsResponse, RulesData, SecurityRule, SKIP_ALL } from '../../lib/securityRules'
import { securityRules } from '../../services/api'
import { Field, MoreOptions } from '../businessLogic/fields'
import ExpressionEditor from '../ExpressionEditor'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'

export type RuleFields = Omit<SecurityRule, 'id' | 'priority' | 'updated_at'>

const LINK = 'text-primary hover:underline'
const REDIRECTS: Record<number, string> = {
  301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 307: 'Temporary Redirect', 308: 'Permanent Redirect',
}
const DEFAULT_REDIRECT = 302
const DEFAULT_STATUS = 403

/** What happens to a request that matches, as decide_request and response_verdict in policy-agent/src/agent.rs do it. */
function effectKey(action: string, response: boolean) {
  if (action === 'log') return 'log'
  if (!response) return actionKey(action === SKIP_ALL ? 'allow' : action)
  if (action === 'challenge') return 'noChallenge'
  if (['allow', SKIP_ALL, 'skip_rules_waf'].includes(action)) return 'responsePastWaf'
  return action.startsWith('skip_') ? 'responseSkipRules' : 'responseReplace'
}

interface Props {
  data: RulesData
  /** The rule to change, or the one that a new rule is a copy of. */
  rule?: SecurityRule
  isNew: boolean
  /** The name that a new rule starts with. */
  suggestedName?: string
  onSave: (fields: RuleFields) => Promise<unknown>
  onClose: () => void
}

export default function RuleDialog({ data, rule, isNew, suggestedName = '', onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common', 'nav'])
  const id = useId()
  const [name, setName] = useState(isNew ? suggestedName : rule?.name ?? '')
  const [expression, setExpression] = useState(rule?.expression ?? '')
  const [action, setAction] = useState(rule?.action ?? 'block')
  const [status, setStatus] = useState(String(rule?.status_code ?? ''))
  // Saved in one field. Kept apart here, or the address of a redirect would become that of the challenge page.
  const [target, setTarget] = useState(rule?.action === 'redirect' ? rule.redirect_url ?? '' : '')
  const [challengeUrl, setChallengeUrl] = useState(rule?.action === 'challenge' ? rule.redirect_url ?? '' : '')
  const [redirectCode, setRedirectCode] = useState(rule?.redirect_code ?? DEFAULT_REDIRECT)
  const [pageId, setPageId] = useState(rule?.error_page_id ?? null)
  const [mode, setMode] = useState(rule?.challenge_mode ?? 'captcha')
  const [scope, setScope] = useState(() => (rule?.listener_ids?.length ? rule.listener_ids : null))
  const [log, setLog] = useState(rule?.log ?? true)
  const [noLog, setNoLog] = useState(rule?.no_log ?? false)
  const [enabled, setEnabled] = useState(isNew || !rule ? true : rule.enabled)

  const response = readsResponse(expression)
  const group = ACTION_GROUPS.find(({ actions }) => (actions as readonly string[]).includes(action))?.id ?? 'pass'
  const hasStatus = action === 'block' || action === 'custom_response'
  const pages = data.pages ?? []
  const labels = pageLabels(pages)
  const effect = t(`pages:securityRules.effects.${effectKey(action, response)}`)

  // Whether an expression can work also depends on the action.
  const validate = useCallback((text: string) => securityRules.validate(text, action), [action])

  const choosePage = (next: number | null) => {
    const code = (one: number | null) => String(pages.find((page) => page.id === one)?.code ?? '')
    // A page for 503 should go out as 503, unless another status was typed.
    if (!status || status === code(pageId)) setStatus(code(next))
    setPageId(next)
  }

  const read = (): RuleFields | string => {
    const own = name.trim()
    if (!own) return t('pages:securityRules.errors.name')
    if (data.rules.some((r) => r.name === own && (isNew || r.id !== rule?.id))) return t('pages:securityRules.errors.taken')
    if (!expression.trim()) return t('pages:securityRules.errors.expression')
    if (response && action === 'challenge') return effect
    const code = status.trim() ? Number(status) : null
    if (hasStatus && code !== null && !(Number.isInteger(code) && code >= 200 && code <= 599)) return t('pages:securityRules.errors.status')
    if (action === 'redirect' && !target.trim()) return t('pages:securityRules.errors.url')
    if (action === 'custom_response' && !pages.some((page) => page.id === pageId)) return t('pages:securityRules.errors.page')
    if (scope?.length === 0) return t('pages:businessLogic.errors.scope', { label: t('pages:securityRules.tableHeaders.listeners') })
    const url = action === 'redirect' ? target : action === 'challenge' ? challengeUrl : ''
    return {
      name: own, enabled, expression, action, listener_ids: scope ?? [], log, no_log: noLog, challenge_mode: mode,
      status_code: hasStatus ? code : null,
      redirect_url: url.trim() || null,
      redirect_code: action === 'redirect' ? redirectCode : null,
      error_page_id: action === 'custom_response' ? pageId : null,
    }
  }

  const next = (saved: RuleFields) => {
    setName('')
    setExpression('')
    return t('pages:securityRules.modal.added', { name: saved.name })
  }

  const option = (one: string) => (
    <option key={one} value={one} disabled={response && one === 'challenge'}>{t(`pages:securityRules.actions.${actionKey(one)}`)}</option>
  )

  return (
    <FormDialog
      title={t(`pages:securityRules.modal.${isNew ? 'addTitle' : 'editTitle'}`)}
      read={read}
      onSave={onSave}
      onNext={isNew ? next : undefined}
      onClose={onClose}
    >
      <Field label={t('pages:securityRules.modal.name')} htmlFor={`${id}-name`}>
        <input id={`${id}-name`} type="text" className="input" autoComplete="off" placeholder={t('pages:securityRules.modal.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>

      <div>
        <ExpressionEditor value={expression} onChange={setExpression} validate={validate} />
        {response && <p className="mt-2 text-xs text-muted-foreground">{t('pages:securityRules.modal.responseHint')}</p>}
      </div>

      <div className="space-y-4">
        <div>
          <Field label={t('pages:securityRules.modal.action')} htmlFor={`${id}-action`}>
            <select id={`${id}-action`} className="input" aria-describedby={`${id}-effect`} value={action} onChange={(e) => setAction(e.target.value)}>
              {ACTION_GROUPS.map(({ id: one, actions }) => (
                <optgroup key={one} label={t(`pages:securityRules.groups.${one}`)}>
                  {actions.map(option)}
                  {one === 'pass' && rule?.action === SKIP_ALL && option(SKIP_ALL)}
                </optgroup>
              ))}
            </select>
          </Field>
          <p id={`${id}-effect`} className="mt-1 text-xs text-muted-foreground">
            {effect}
            {group === 'pass' && !response && ` ${t('pages:securityRules.effects.earlier')}`}
          </p>
        </div>

        {action === 'redirect' && (
          <div className="grid gap-4 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <Field label={t('pages:securityRules.modal.redirectUrl')} htmlFor={`${id}-url`}>
                <input id={`${id}-url`} type="text" dir="ltr" className="input" placeholder="https://example.com/blocked" value={target} onChange={(e) => setTarget(e.target.value)} />
              </Field>
            </div>
            <Field label={t('pages:securityRules.modal.redirectCode')} htmlFor={`${id}-code`}>
              <select id={`${id}-code`} className="input" value={redirectCode} onChange={(e) => setRedirectCode(Number(e.target.value))}>
                {[...new Set([...Object.keys(REDIRECTS).map(Number), redirectCode])].map((code) => (
                  <option key={code} value={code}>{[code, REDIRECTS[code]].filter(Boolean).join(' ')}</option>
                ))}
              </select>
            </Field>
          </div>
        )}

        {action === 'challenge' && (
          <div>
            <Field label={t('pages:securityRules.modal.challengeMode')} htmlFor={`${id}-mode`} hint={mode === 'pow' ? t('pages:securityRules.challengeModes.powHint') : undefined}>
              <select id={`${id}-mode`} className="input" value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
                {(['captcha', 'pow'] as const).map((one) => <option key={one} value={one}>{t(`pages:securityRules.challengeModes.${one}`)}</option>)}
              </select>
            </Field>
            <p className="mt-1 text-xs text-muted-foreground">
              {t('pages:securityRules.challengeNote')} <Link to="/captcha" className={LINK}>{t('pages:securityRules.captchaPage')}</Link>
            </p>
          </div>
        )}

        {hasStatus && (
          <div className="grid gap-4 sm:grid-cols-3">
            {action === 'custom_response' && (
              <div className="sm:col-span-2">
                <Field label={t('pages:securityRules.modal.customResponsePage')} htmlFor={`${id}-page`}>
                  <select id={`${id}-page`} className="input" value={pageId ?? ''} onChange={(e) => choosePage(e.target.value ? Number(e.target.value) : null)}>
                    <option value="">{t('pages:securityRules.modal.selectPage')}</option>
                    {pages.map((page) => <option key={page.id} value={page.id}>{labels.get(page.id)}</option>)}
                  </select>
                </Field>
                {pages.length === 0 && (
                  <p className="mt-1 text-xs text-muted-foreground">
                    {t('pages:securityRules.modal.noPages')} <Link to="/global-options?tab=pages" className={LINK}>{t('nav:items.globalOptions')}</Link>
                  </p>
                )}
              </div>
            )}
            <Field label={t('pages:securityRules.modal.statusCode')} htmlFor={`${id}-status`}>
              <input id={`${id}-status`} type="number" className="input" min={200} max={599} placeholder={String(DEFAULT_STATUS)} value={status} onChange={(e) => setStatus(e.target.value)} />
            </Field>
          </div>
        )}
      </div>

      <ScopeField
        label={t('pages:securityRules.tableHeaders.listeners')}
        options={data.listeners.filter((one) => isHttp(one) || scope?.includes(one.id))}
        value={scope}
        onChange={setScope}
        none={t('pages:securityRules.modal.noListeners')}
      />

      <MoreOptions title={t('pages:businessLogic.sections.more')} used={noLog || !!challengeUrl || (!!rule && !log && hasLogSwitch(action))}>
        {action === 'challenge' && (
          <Field label={t('pages:securityRules.modal.challengeUrl')} htmlFor={`${id}-challenge`} hint={t('pages:securityRules.modal.challengeUrlHint')}>
            <input id={`${id}-challenge`} type="text" dir="ltr" className="input" value={challengeUrl} onChange={(e) => setChallengeUrl(e.target.value)} />
          </Field>
        )}
        {hasLogSwitch(action) && (
          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" className="mt-0.5" checked={log} onChange={(e) => setLog(e.target.checked)} />
            {t('pages:securityRules.modal.log')}
          </label>
        )}
        <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-0.5" checked={noLog} onChange={(e) => setNoLog(e.target.checked)} />
          <span>
            {t('pages:securityRules.modal.noLog')}
            <span className="block text-xs text-muted-foreground">{t('pages:securityRules.modal.noLogHint')}</span>
          </span>
        </label>
      </MoreOptions>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t('pages:securityRules.modal.enabled')}
      </label>
    </FormDialog>
  )
}
