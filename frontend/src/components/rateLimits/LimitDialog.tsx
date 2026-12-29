import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { isHttp } from '../../lib/apiArmor'
import { XdpState } from '../../lib/crowdsec'
import {
  ACTION_GROUPS, burstOf, canCount, couldDropInKernel, Counts, COUNTS, countsOf, DEFAULT_HEADER, DEFAULT_MATCH, DEFAULTS, defaultStatus, dropsInKernel, exemptsAll,
  isKnownKey, KEY_GROUPS, keyOf, keyProblem, LimitsData, numbersOf, pathOf, RateLimit, refuses, TYPE_OF,
} from '../../lib/rateLimits'
import { rateLimits } from '../../services/api'
import { DurationInput, Field, MoreOptions, Section } from '../businessLogic/fields'
import { formatSeconds, METHODS } from '../businessLogic/model'
import ExpressionEditor from '../ExpressionEditor'
import FormDialog from '../FormDialog'
import { Problem } from '../pageProtect/layout'
import { SegmentedControl } from '../ui'

export type LimitFields = Partial<Omit<RateLimit, 'id' | 'updated_at'>> & { name: string }

const LINK = 'text-primary hover:underline'
const isWhole = (text: string, min: number, max = 2 ** 31 - 1) => {
  const number = Number(text)
  return !!text.trim() && Number.isInteger(number) && number >= min && number <= max
}

interface Props {
  data: LimitsData
  xdp: XdpState | null
  /** The limit to change, or the one that a new limit is a copy of. */
  limit?: RateLimit
  isNew: boolean
  onSave: (fields: LimitFields) => Promise<unknown>
  onClose: () => void
}

export default function LimitDialog({ data, xdp, limit: row, isNew, onSave, onClose }: Props) {
  const { t, i18n } = useTranslation(['pages', 'common'])
  const id = useId()
  const advanced = row?.limit_type === 'advanced'
  const [start] = useState(() => (row ? numbersOf(row) : DEFAULTS.requests))
  const [name, setName] = useState(isNew ? '' : row?.name ?? '')
  const [counts, setCounts] = useState<Counts>(row ? countsOf(row) : 'requests')
  const [match, setMatch] = useState(String(row?.match_status_code ?? DEFAULT_MATCH))
  const [path, setPath] = useState(row ? pathOf(row) : '')
  const [method, setMethod] = useState(row?.method ?? '')
  const [expression, setExpression] = useState((advanced && row.expression) || '')
  const [agent, setAgent] = useState((advanced && row.user_agent) || '')
  const [some, setSome] = useState(!!(path || method || expression || agent))
  const [limit, setLimit] = useState(String(start.limit))
  const [window, setWindow] = useState(start.window)
  const [lasts, setLasts] = useState(start.lasts)
  const [burst, setBurst] = useState(String((row && burstOf(row)) || ''))
  const [key, setKey] = useState(row ? keyOf(row) : 'src')
  const [header, setHeader] = useState(row?.rate_header ?? '')
  const [action, setAction] = useState(row?.action || 'block')
  const [status, setStatus] = useState(String(row?.response_code ?? ''))
  const [listener, setListener] = useState(row?.listener_id ?? null)
  const [algorithm, setAlgorithm] = useState(row?.algorithm ?? 'sliding')
  const [consistency, setConsistency] = useState(row?.consistency ?? 'strict')
  const [log, setLog] = useState(row?.log ?? true)
  const [noLog, setNoLog] = useState(row?.no_log ?? false)
  const [enabled, setEnabled] = useState(isNew || !row ? true : row.enabled)

  const stops = refuses(action) || action === 'challenge'
  const hadAgent = advanced && !!row.user_agent
  // It lets everything through, so there is nothing to count. One that starts later can still be changed.
  const numbered = action !== 'allow' || (row?.action === 'allow' && !exemptsAll(row))
  // For others it is rather a mistake, as it stops everybody. One that is there already is meant.
  const least = counts !== 'waf' && (action === 'allow' || (!!row && start.limit === 0)) ? 0 : 1
  const hasBurst = numbered && counts !== 'waf'
  // While a block goes on, nothing is counted.
  const showsRefused = counts === 'requests' && !(stops && lasts)
  const total = Number(limit) + Number(burst)
  const startsLate = action === 'allow' && numbered && total > 0
  const dropped = lasts > 0 && dropsInKernel(action, key, xdp, data.listeners.find((one) => one.id === listener)?.bind_port)
  const keyIssue = keyProblem(key, data)
  const number = (n: number) => n.toLocaleString(i18n.language)

  const changeCounts = (next: Counts) => {
    const [from, to] = [DEFAULTS[counts], DEFAULTS[next]]
    // Other numbers are usual there. What was typed stays.
    if (limit === String(from.limit)) setLimit(String(to.limit))
    if (window === from.window) setWindow(to.window)
    if (lasts === from.lasts) setLasts(to.lasts)
    if (!canCount(key, next)) setKey('src')
    if (next !== 'requests' && action === 'allow') setAction('block')
    setCounts(next)
  }

  const read = (): LimitFields | string => {
    const own = name.trim()
    if (!own) return t('pages:securityRules.errors.name')
    if (data.limits.some((r) => r.name === own && (isNew || r.id !== row?.id))) return t('pages:rateLimits.errors.taken')
    if (counts === 'responses' && !isWhole(match, 100, 599)) return t('pages:rateLimits.errors.match')
    const only = {
      path_pattern: (some && path.trim()) || null,
      method: (some && method) || null,
      expression: (some && counts === 'requests' && expression.trim()) || null,
      user_agent: (some && counts === 'requests' && agent.trim()) || null,
    }
    if (some && !Object.values(only).some(Boolean)) return t(`pages:rateLimits.errors.${counts === 'requests' ? 'scope' : 'scopeSimple'}`)
    if (only.path_pattern && !only.path_pattern.startsWith('/')) return t('pages:rateLimits.errors.path')
    if (numbered && !isWhole(limit, least)) return t('pages:rateLimits.errors.limit')
    if (numbered && window < 1) return t('pages:rateLimits.errors.window')
    if (hasBurst && burst.trim() && !isWhole(burst, 0)) return t('pages:rateLimits.errors.burst')
    if (refuses(action) && status.trim() && !isWhole(status, 200, 599)) return t('pages:securityRules.errors.status')
    return {
      name: own, enabled, listener_id: listener, action, algorithm, consistency, log, no_log: noLog, ...only,
      url_path: null,
      limit_type: counts !== 'requests' ? TYPE_OF[counts] : only.expression || only.user_agent ? 'advanced' : 'basic',
      rate_key: key,
      rate_header: (key in DEFAULT_HEADER && header.trim()) || null,
      response_code: refuses(action) && status.trim() ? Number(status) : null,
      ...(counts === 'responses' && { match_status_code: Number(match) }),
      ...(counts === 'waf'
        ? { waf_event_threshold: Number(limit), waf_window_seconds: window, waf_block_duration: lasts }
        : { events: numbered ? Number(limit) : 0, burst: numbered ? Number(burst) : 0, window_seconds: window || DEFAULTS[counts].window, duration_seconds: lasts }),
    }
  }

  const next = (saved: LimitFields) => {
    setName('')
    return t('pages:securityRules.modal.added', { name: saved.name })
  }

  return (
    <FormDialog
      title={t(`pages:rateLimits.modal.${isNew ? 'addTitle' : 'editTitle'}`)}
      read={read}
      onSave={onSave}
      onNext={isNew ? next : undefined}
      onClose={onClose}
    >
      <Field label={t('pages:securityRules.modal.name')} htmlFor={`${id}-name`}>
        <input id={`${id}-name`} type="text" className="input" autoComplete="off" placeholder={t('pages:rateLimits.modal.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
      </Field>

      <Section title={t('pages:rateLimits.modal.what')}>
        <div className="grid gap-4 sm:grid-cols-3">
          <div className={counts === 'responses' ? 'sm:col-span-2' : 'sm:col-span-3'}>
            <Field label={t('pages:rateLimits.modal.counts')} htmlFor={`${id}-counts`}>
              <select id={`${id}-counts`} className="input" aria-describedby={`${id}-counts-hint`} value={counts} onChange={(e) => changeCounts(e.target.value as Counts)}>
                {COUNTS.map((one) => <option key={one} value={one}>{t(`pages:rateLimits.counts.${one}`)}</option>)}
              </select>
            </Field>
          </div>
          {counts === 'responses' && (
            <Field label={t('pages:securityRules.modal.statusCode')} htmlFor={`${id}-match`}>
              <input id={`${id}-match`} type="number" className="input" min={100} max={599} value={match} onChange={(e) => setMatch(e.target.value)} />
            </Field>
          )}
          <p id={`${id}-counts-hint`} className="-mt-3 text-xs text-muted-foreground sm:col-span-3">{t(`pages:rateLimits.countsHints.${counts}`)}</p>
        </div>

        <div>
          <span className="label" id={`${id}-some`}>{t('pages:rateLimits.modal.which')}</span>
          <SegmentedControl
            aria-labelledby={`${id}-some`}
            options={[{ value: 'all', label: t('common:scope.all') }, { value: 'some', label: t('common:scope.some') }]}
            value={some ? 'some' : 'all'}
            onChange={(choice) => setSome(choice === 'some')}
          />
        </div>
        {some && (
          <>
            <div className="grid gap-4 sm:grid-cols-3">
              <div className="sm:col-span-2">
                <Field label={t('pages:rateLimits.modal.path')} htmlFor={`${id}-path`}>
                  <input id={`${id}-path`} type="text" dir="ltr" className="input font-mono" autoComplete="off" spellCheck={false} placeholder="/login" value={path} onChange={(e) => setPath(e.target.value)} />
                </Field>
              </div>
              <Field label={t('pages:rateLimits.modal.method')} htmlFor={`${id}-method`}>
                <select id={`${id}-method`} className="input" value={method} onChange={(e) => setMethod(e.target.value)}>
                  <option value="">{t('common:scope.all')}</option>
                  {[...new Set([...METHODS, ...(row?.method ? [row.method] : [])])].map((one) => <option key={one}>{one}</option>)}
                </select>
              </Field>
            </div>
            {counts === 'requests' && hadAgent && (
              <Field label={t('pages:rateLimits.modal.userAgent')} htmlFor={`${id}-agent`}>
                <input id={`${id}-agent`} type="text" dir="ltr" className="input" value={agent} onChange={(e) => setAgent(e.target.value)} />
              </Field>
            )}
            {counts === 'requests' && <ExpressionEditor value={expression} onChange={setExpression} validate={rateLimits.validate} requestOnly />}
            <p className="text-xs text-muted-foreground">{t('pages:rateLimits.modal.allApply')}</p>
          </>
        )}
      </Section>

      <Section title={t('pages:rateLimits.limit')}>
        {numbered && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t(`pages:rateLimits.modal.limits.${counts}`)} htmlFor={`${id}-limit`}>
              <input id={`${id}-limit`} type="number" className="input" min={least} value={limit} onChange={(e) => setLimit(e.target.value)} />
            </Field>
            <Field label={t('pages:rateLimits.modal.window')} htmlFor={`${id}-window`}>
              <DurationInput id={`${id}-window`} value={window} onChange={setWindow} />
            </Field>
            <div className="sm:col-span-2">
              <Field label={t('pages:rateLimits.modal.key')} htmlFor={`${id}-key`}>
                <select id={`${id}-key`} className="input" aria-describedby={`${id}-key-hint`} value={key} onChange={(e) => setKey(e.target.value)}>
                  {KEY_GROUPS.map(({ id: group, keys }) => (
                    <optgroup key={group} label={t(`pages:rateLimits.keyGroups.${group}`)}>
                      {keys.filter((one) => canCount(one, counts) || one === key).map((one) => <option key={one} value={one}>{t(`pages:rateLimits.keys.${one}`)}</option>)}
                    </optgroup>
                  ))}
                  {!isKnownKey(key) && <option>{key}</option>}
                </select>
              </Field>
              <p id={`${id}-key-hint`} className="mt-1 text-xs text-muted-foreground">
                {[isKnownKey(key) && key, key in DEFAULT_HEADER && 'forged', !['src', 'path'].includes(key) && 'fallback']
                  .filter(Boolean).map((hint) => t(`pages:rateLimits.keyHints.${hint}`)).join(' ')}
              </p>
              {keyIssue && <Problem>{t(`pages:rateLimits.problems.${keyIssue}`)}</Problem>}
            </div>
            {key in DEFAULT_HEADER && (
              <div className="sm:col-span-2">
                <Field label={t('pages:rateLimits.modal.header')} htmlFor={`${id}-header`}>
                  <input id={`${id}-header`} type="text" dir="ltr" className="input font-mono" autoComplete="off" spellCheck={false} placeholder={DEFAULT_HEADER[key]} value={header} onChange={(e) => setHeader(e.target.value)} />
                </Field>
              </div>
            )}
          </div>
        )}

        <div>
          <Field label={t(`pages:rateLimits.modal.${numbered ? 'action' : 'actionAlways'}`)} htmlFor={`${id}-action`}>
            <select id={`${id}-action`} className="input" aria-describedby={`${id}-effect`} value={action} onChange={(e) => setAction(e.target.value)}>
              {ACTION_GROUPS.filter(({ id: group }) => group !== 'pass' || counts === 'requests' || action === 'allow').map(({ id: group, actions }) => (
                <optgroup key={group} label={t(`pages:securityRules.groups.${group}`)}>
                  {actions.map((one) => <option key={one} value={one}>{t(`pages:rateLimits.actions.${one}`)}</option>)}
                </optgroup>
              ))}
            </select>
          </Field>
          <p id={`${id}-effect`} className="mt-1 text-xs text-muted-foreground">
            {t(`pages:rateLimits.effects.${startsLate ? 'allowOver' : dropped && action === 'tarpit' ? 'tarpitDropped' : action}`)}
            {startsLate && !Number(burst) && ` ${t('pages:rateLimits.effects.allowZero')}`}
            {action === 'challenge' && <> {t('pages:securityRules.challengeNote')} <Link to="/captcha" className={LINK}>{t('pages:securityRules.captchaPage')}</Link></>}
          </p>
        </div>

        {stops && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t(`pages:rateLimits.modal.${action === 'challenge' ? 'challengeFor' : 'refuseFor'}`)} htmlFor={`${id}-lasts`} hint={lasts ? undefined : t('pages:rateLimits.modal.whileOverHint')}>
              <DurationInput id={`${id}-lasts`} optional value={lasts} onChange={setLasts} />
            </Field>
            {refuses(action) && (
              <Field label={t('pages:rateLimits.modal.status')} htmlFor={`${id}-status`}>
                <input id={`${id}-status`} type="number" className="input" min={200} max={599} placeholder={String(defaultStatus(counts))} value={status} onChange={(e) => setStatus(e.target.value)} />
              </Field>
            )}
            {dropped && action === 'block' && (
              <p className="text-xs text-muted-foreground sm:col-span-2">{t('pages:rateLimits.modal.xdp')}</p>
            )}
            {refuses(action) && lasts > 0 && couldDropInKernel(key, xdp) && (
              <p className="text-xs text-muted-foreground sm:col-span-2">
                {t('pages:rateLimits.modal.xdpOff')} <Link to="/system?tab=hostDefense" className={LINK}>{t('pages:crowdsec.xdp.open')}</Link>
              </p>
            )}
          </div>
        )}
      </Section>

      <Field label={t('pages:rateLimits.listener')} htmlFor={`${id}-listener`}>
        <select id={`${id}-listener`} className="input" value={listener ?? ''} onChange={(e) => setListener(e.target.value ? Number(e.target.value) : null)}>
          <option value="">{t('pages:rateLimits.modal.allListeners')}</option>
          {data.listeners.filter((one) => isHttp(one) || one.id === listener).map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
        </select>
      </Field>

      {(numbered || stops) && (
        <MoreOptions
          title={t('pages:businessLogic.sections.more')}
          used={!!row && (burstOf(row) > 0 || row.algorithm === 'gcra' || row.consistency === 'local' || (stops && (row.log === false || !!row.no_log)))}
        >
          {hasBurst && (
            <Field
              label={t('pages:rateLimits.modal.burst')}
              htmlFor={`${id}-burst`}
              hint={t(`pages:rateLimits.modal.burstHints.${algorithm}`, { limit: number(Number(limit)), total: number(total), window: formatSeconds(window, i18n.language) })}
            >
              <input id={`${id}-burst`} type="number" className="input" min={0} placeholder="0" value={burst} onChange={(e) => setBurst(e.target.value)} />
            </Field>
          )}
          {numbered && (
            <>
              <Field
                label={t('pages:rateLimits.modal.algorithm')}
                htmlFor={`${id}-algorithm`}
                hint={[t(`pages:rateLimits.algorithmHints.${algorithm}`), showsRefused && t(`pages:rateLimits.refusedHints.${algorithm}`)].filter(Boolean).join(' ')}
              >
                <select id={`${id}-algorithm`} className="input" value={algorithm} onChange={(e) => setAlgorithm(e.target.value as typeof algorithm)}>
                  {(['sliding', 'gcra'] as const).map((one) => <option key={one} value={one}>{t(`pages:rateLimits.algorithms.${one}`)}</option>)}
                </select>
              </Field>
              <Field label={t('pages:rateLimits.modal.consistency')} htmlFor={`${id}-consistency`} hint={t('pages:rateLimits.modal.consistencyHint')}>
                <select id={`${id}-consistency`} className="input" value={consistency} onChange={(e) => setConsistency(e.target.value as typeof consistency)}>
                  {(['strict', 'local'] as const).map((one) => <option key={one} value={one}>{t(`pages:rateLimits.consistencies.${one}`)}</option>)}
                </select>
              </Field>
            </>
          )}
          {stops && (
            <>
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5" checked={log} onChange={(e) => setLog(e.target.checked)} />
                {t('pages:rateLimits.modal.log')}
              </label>
              <label className="flex items-start gap-2 text-sm">
                <input type="checkbox" className="mt-0.5" checked={noLog} onChange={(e) => setNoLog(e.target.checked)} />
                {t('pages:rateLimits.modal.noLog')}
              </label>
            </>
          )}
        </MoreOptions>
      )}

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t('pages:rateLimits.modal.enabled')}
      </label>
    </FormDialog>
  )
}
