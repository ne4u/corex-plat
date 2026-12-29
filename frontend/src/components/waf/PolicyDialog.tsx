import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { DEFAULT_HEADER } from '../../lib/rateLimits'
import { cn } from '../../lib/utils'
import { Engine, HitAction, isPathStart, isTypeList, limitsBeside, Mode, modeOf, policiesFor, wafListeners, WafData, WafPolicy } from '../../lib/waf'
import { DurationInput, Field, MoreOptions, Section } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { Problem, Warning } from '../pageProtect/layout'

export type PolicyFields = Partial<Omit<WafPolicy, 'id' | 'priority' | 'updated_at'>> & { name: string }

const LINK = 'text-primary hover:underline'
const LEVELS = [1, 2, 3, 4] as const
/** The CRS allows these from the start. */
const USUAL_METHODS = ['GET', 'HEAD', 'POST', 'OPTIONS']
const MORE_METHODS = ['PUT', 'PATCH', 'DELETE']
const RATE_KEYS = ['src', 'login', 'user_id', 'header', 'path', 'asn'] as const

const BLANK: Omit<WafPolicy, 'id' | 'priority' | 'updated_at'> = {
  name: '', enabled: true, listener_id: null, backend_id: null, rule_set: 'crs', rule_set_url: null, rule_set_sha256: null, rule_set_auto_update: false,
  rule_set_update_interval_hours: 24, rule_set_last_updated_at: null, rule_set_last_error: null,
  // What it would block shows up in the events, before it blocks anybody.
  engine: 'DetectionOnly',
  paranoia_level: 1, inbound_anomaly_threshold: 5, outbound_anomaly_threshold: 4, sec_rules: null, action: 'block', redirect_url: null, status_code: 403,
  path_pattern: null, http_methods: null, content_types: null, rate_enabled: false, rate_events: 100, rate_window_seconds: 60, rate_key: 'src',
  rate_header: null, rate_action: 'block', rate_duration_seconds: 0, rate_consistency: 'strict', rate_algorithm: 'sliding', fail_open: false,
  allow_large_bodies: false,
}

const ENGINES: Record<Mode, Engine> = { detect: 'DetectionOnly', block: 'On', off: 'Off' }
const isWhole = (text: string, min: number, max = 2 ** 31 - 1) => /^\d+$/.test(text.trim()) && Number(text) >= min && Number(text) <= max

/** A choice between things that each need a sentence. */
function Choice<T extends string | number>({ name, value, options, onChange }: {
  name: string
  value: T
  options: { value: T; label: string; hint: string }[]
  onChange: (value: T) => void
}) {
  return (
    <div className="space-y-2">
      {options.map((one) => (
        <label key={one.value} className={cn('flex cursor-pointer items-start gap-3 rounded-lg border p-3 text-sm', value === one.value ? 'border-primary bg-primary/5' : 'border-border hover:bg-muted/30')}>
          <input type="radio" className="mt-0.5" name={name} checked={value === one.value} onChange={() => onChange(one.value)} />
          <span>
            <span className="font-medium">{one.label}</span>
            <span className="mt-0.5 block text-xs text-muted-foreground">{one.hint}</span>
          </span>
        </label>
      ))}
    </div>
  )
}

interface Props {
  data: WafData
  /** The policy to change, or the one that a new policy is a copy of. */
  policy?: WafPolicy
  /** What a new one starts with. */
  start?: Partial<WafPolicy>
  isNew: boolean
  onSave: (fields: PolicyFields) => Promise<unknown>
  onClose: () => void
}

/** Settings of the limit that new policies do without. The first option is the usual one. */
const OLDER = [
  { field: 'rate_action', label: 'action', words: 'actions', options: ['block', 'challenge'] },
  { field: 'rate_algorithm', label: 'algorithm', words: 'algorithms', options: ['sliding', 'gcra'] },
  { field: 'rate_consistency', label: 'consistency', words: 'consistencies', options: ['strict', 'local'] },
] as const

export default function PolicyDialog({ data, policy, start, isNew, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [row] = useState(() => ({ ...BLANK, ...policy, ...(isNew && policy && { name: '' }), ...start }))
  const [name, setName] = useState(row.name)
  const [listener, setListener] = useState(row.listener_id)
  const [backend, setBackend] = useState(row.backend_id)
  const [enabled, setEnabled] = useState(row.enabled)
  // "Let through" is the same as detecting, with an engine that is on.
  const [mode, setMode] = useState<Mode>(row.engine === 'Off' ? 'off' : row.engine === 'DetectionOnly' ? 'detect' : 'block')
  const [action, setAction] = useState<HitAction>(row.action)
  const [redirect, setRedirect] = useState(row.redirect_url ?? '')
  const [status, setStatus] = useState(String(row.status_code ?? 403))
  const [ruleSet, setRuleSet] = useState(row.rule_set)
  const [url, setUrl] = useState(row.rule_set_url ?? '')
  const [sha, setSha] = useState(row.rule_set_sha256 ?? '')
  const [autoUpdate, setAutoUpdate] = useState(row.rule_set_auto_update)
  const [every, setEvery] = useState(String(row.rule_set_update_interval_hours))
  const [own, setOwn] = useState(row.sec_rules ?? '')
  const [level, setLevel] = useState(row.paranoia_level)
  const [score, setScore] = useState(String(row.inbound_anomaly_threshold))
  const [outScore, setOutScore] = useState(String(row.outbound_anomaly_threshold))
  const [path, setPath] = useState(row.path_pattern ?? '')
  const [types, setTypes] = useState(row.content_types ?? '')
  const [methods, setMethods] = useState(() => (row.http_methods ?? '').toUpperCase().split(/[,\s]+/).filter((one) => one && !USUAL_METHODS.includes(one)))
  const [failOpen, setFailOpen] = useState(row.fail_open)
  const [large, setLarge] = useState(row.allow_large_bodies)
  const [rate, setRate] = useState(row.rate_enabled)
  const [events, setEvents] = useState(String(row.rate_events))
  const [window, setWindow] = useState(row.rate_window_seconds)
  const [key, setKey] = useState(row.rate_key)
  const [header, setHeader] = useState(row.rate_header ?? '')
  const [lasts, setLasts] = useState(row.rate_duration_seconds)
  // From older versions. Offered only where one of them is in use.
  const [older, setOlder] = useState({ rate_action: row.rate_action, rate_consistency: row.rate_consistency, rate_algorithm: row.rate_algorithm })

  const edges = wafListeners(data.listeners)
  const passes = mode === 'detect' || (mode === 'block' && (action === 'allow' || action === 'log'))
  const usesCrs = ruleSet === 'crs'

  // Which others are for the same traffic. This one is where it is, or the last one.
  const me = { ...row, id: isNew ? -1 : policy?.id ?? -1, priority: 0, updated_at: null, enabled: true, listener_id: listener, backend_id: backend } as WafPolicy
  const all = isNew ? [...data.policies, me] : data.policies.map((one) => (one.id === me.id ? me : one))
  const orders = edges.map((edge) => ({ edge, policies: policiesFor(edge, all) })).filter(({ policies }) => policies.includes(me))
  const overruled = orders.filter(({ policies }) => policies[0] !== me)

  const read = (): PolicyFields | string => {
    const wrong = (what: string) => t(`pages:waf.policyDialog.errors.${what}`)
    if (!name.trim()) return wrong('name')
    if (ruleSet === 'remote' && !/^https:\/\/\S+$/.test(url.trim())) return wrong('url')
    if (ruleSet === 'custom' && !own.trim()) return wrong('own')
    if (mode === 'block' && action === 'redirect' && !redirect.trim()) return wrong('redirect')
    if (mode === 'block' && !isWhole(status, 400, 599)) return wrong('status')
    if (usesCrs && (!isWhole(score, 1) || !isWhole(outScore, 1))) return wrong('score')
    if (path.trim() && !isPathStart(path.trim())) return wrong('path')
    if (!isTypeList(types)) return wrong('types')
    if (ruleSet === 'remote' && autoUpdate && !isWhole(every, 1)) return wrong('every')
    if (rate && !isWhole(events, 1)) return wrong('events')
    if (rate && mode === 'block' && action === 'allow') return wrong('rateAllow')
    return {
      name: name.trim(), enabled, listener_id: listener, backend_id: backend,
      engine: ENGINES[mode], action, redirect_url: redirect.trim() || null, status_code: isWhole(status, 400, 599) ? Number(status) : 403,
      rule_set: ruleSet, rule_set_url: url.trim() || null, rule_set_sha256: sha.trim() || null, rule_set_auto_update: autoUpdate,
      rule_set_update_interval_hours: isWhole(every, 1) ? Number(every) : 24, sec_rules: own.trim() ? own : null,
      paranoia_level: level, inbound_anomaly_threshold: isWhole(score, 1) ? Number(score) : 5, outbound_anomaly_threshold: isWhole(outScore, 1) ? Number(outScore) : 4,
      path_pattern: path.trim() || null, content_types: types.trim() || null, http_methods: methods.join(',') || null,
      fail_open: failOpen, allow_large_bodies: large,
      rate_enabled: rate, rate_events: isWhole(events, 1) ? Number(events) : 100, rate_window_seconds: window || 60, rate_key: key,
      rate_header: header.trim() || null, rate_duration_seconds: lasts,
      // What the dialog does not show goes with a copy, too.
      ...older,
    }
  }

  return (
    <FormDialog title={t(`pages:waf.policyDialog.${isNew ? 'addTitle' : 'editTitle'}`)} read={read} onSave={onSave} onClose={onClose}>
      <div className="grid gap-4 sm:grid-cols-2">
        <Field label={t('pages:waf.policyDialog.name')} htmlFor={`${id}-name`}>
          <input id={`${id}-name`} type="text" className="input" maxLength={255} placeholder={t('pages:waf.policyDialog.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label={t('pages:waf.policyDialog.listener')} htmlFor={`${id}-listener`}>
          <select id={`${id}-listener`} className="input" value={listener ?? ''} onChange={(e) => setListener(e.target.value ? Number(e.target.value) : null)}>
            <option value="">{t('pages:rateLimits.modal.allListeners')}</option>
            {data.listeners.filter((one) => edges.includes(one) || one.id === listener).map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
          </select>
        </Field>
        {overruled.length > 0 && (
          <div className="sm:col-span-2">
            <Problem>{t('pages:waf.policyDialog.overruled', { listeners: overruled.map(({ edge }) => edge.name).join(', '), names: [...new Set(overruled.map(({ policies }) => policies[0].name))].join(', ') })}{rate && limitsBeside(me, orders.map(({ policies }) => policies)) && ` ${t('pages:waf.policies.limitApplies')}`}</Problem>
          </div>
        )}
      </div>

      <Section title={t('pages:waf.policyDialog.mode')}>
        <Choice
          name={`${id}-mode`}
          value={mode}
          onChange={setMode}
          options={(['detect', 'block', 'off'] as const).map((value) => ({ value, label: t(`pages:waf.modes.${value}`), hint: t(`pages:waf.modeHints.${value}`) }))}
        />
        {!isNew && modeOf(row) === 'detect' && mode === 'block' && !passes && (
          <Warning action={<Link to="/logs?tab=events&module=waf&result=wouldBlock" className={LINK} onClick={onClose}>{t('pages:waf.policyDialog.lookFirst')}</Link>}>
            {t('pages:waf.policyDialog.startsBlocking')}
          </Warning>
        )}
        {mode === 'block' && (
          <div className="grid gap-4 sm:grid-cols-2">
            <Field label={t('pages:waf.policyDialog.action')} htmlFor={`${id}-action`} hint={t(`pages:waf.actionHints.${action}`)}>
              <select id={`${id}-action`} className="input" value={action} onChange={(e) => setAction(e.target.value as HitAction)}>
                {(['block', 'redirect', 'challenge', 'allow', 'log'] as const).map((one) => <option key={one} value={one}>{t(`pages:waf.actions.${one}`)}</option>)}
              </select>
            </Field>
            {action === 'redirect' ? (
              <Field label={t('pages:waf.policyDialog.redirect')} htmlFor={`${id}-redirect`}>
                <input id={`${id}-redirect`} type="text" dir="ltr" className="input" placeholder="https://www.example.com/blocked" value={redirect} onChange={(e) => setRedirect(e.target.value)} />
              </Field>
            ) : action === 'challenge' ? (
              <Field label={t('pages:securityRules.modal.challengeUrl')} htmlFor={`${id}-redirect`} hint={t('pages:securityRules.modal.challengeUrlHint')}>
                <input id={`${id}-redirect`} type="text" dir="ltr" className="input" value={redirect} onChange={(e) => setRedirect(e.target.value)} />
              </Field>
            ) : action === 'block' && (
              <Field label={t('pages:waf.policyDialog.status')} htmlFor={`${id}-status`} hint={t('pages:waf.policyDialog.statusHint')}>
                <input id={`${id}-status`} type="text" inputMode="numeric" className="input" value={status} onChange={(e) => setStatus(e.target.value)} />
              </Field>
            )}
            {action === 'challenge' && (
              <p className="text-xs text-muted-foreground sm:col-span-2">{t('pages:securityRules.challengeNote')} <Link to="/captcha" className={LINK}>{t('pages:securityRules.captchaPage')}</Link></p>
            )}
          </div>
        )}
      </Section>

      <Section title={t('pages:waf.policyDialog.signatures')}>
        <Field label={t('pages:waf.policyDialog.ruleSet')} htmlFor={`${id}-set`} hint={t(`pages:waf.ruleSetHints.${ruleSet}`, { defaultValue: '' })}>
          <select id={`${id}-set`} className="input" value={ruleSet} onChange={(e) => setRuleSet(e.target.value)}>
            {(['crs', 'custom', 'remote'] as const).map((one) => <option key={one} value={one}>{t(`pages:waf.ruleSets.${one}`)}</option>)}
          </select>
        </Field>
        {usesCrs && data.crs && !data.crs.files_present && (
          <Warning action={<Link to="/waf?tab=crs" className={LINK} onClick={onClose}>{t('pages:waf.openCrs')}</Link>}>{t('pages:waf.problems.crsMissing')}</Warning>
        )}
        {ruleSet === 'remote' && (
          <>
            <Field label={t('pages:waf.policyDialog.url')} htmlFor={`${id}-url`} hint={t('pages:waf.policyDialog.urlHint')}>
              <input id={`${id}-url`} type="text" dir="ltr" className="input font-mono" placeholder="https://" value={url} onChange={(e) => setUrl(e.target.value)} />
            </Field>
            <Field label={t('pages:waf.policyDialog.sha')} htmlFor={`${id}-sha`} hint={t('pages:waf.policyDialog.shaHint')}>
              <input id={`${id}-sha`} type="text" dir="ltr" className="input font-mono" value={sha} onChange={(e) => setSha(e.target.value)} />
            </Field>
            <div className="flex flex-wrap items-center gap-2 text-sm">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={autoUpdate} onChange={(e) => setAutoUpdate(e.target.checked)} />
                {t('pages:waf.policyDialog.autoUpdate')}
              </label>
              {autoUpdate && (
                <label className="flex items-center gap-2">
                  {t('pages:waf.policyDialog.every')}
                  <input type="text" inputMode="numeric" className="input !w-20" value={every} onChange={(e) => setEvery(e.target.value)} />
                </label>
              )}
            </div>
          </>
        )}
        {ruleSet === 'custom' ? <OwnSignatures id={`${id}-own`} value={own} onChange={setOwn} /> : (
          <MoreOptions title={t('pages:waf.policyDialog.own')} used={!!row.sec_rules}>
            <OwnSignatures id={`${id}-own`} value={own} onChange={setOwn} />
          </MoreOptions>
        )}
      </Section>

      {usesCrs && (
        <Section title={t('pages:waf.policyDialog.sensitivity')}>
          <Choice
            name={`${id}-level`}
            value={level}
            onChange={setLevel}
            options={LEVELS.map((value) => ({ value, label: t(`pages:waf.levels.${value}`), hint: t(`pages:waf.levelHints.${value}`) }))}
          />
          {!isNew && level > row.paranoia_level && <Problem>{t('pages:waf.policyDialog.moreSensitive')}</Problem>}
          <Field label={t('pages:waf.policyDialog.score')} htmlFor={`${id}-score`} hint={t('pages:waf.policyDialog.scoreHint')}>
            <input id={`${id}-score`} type="text" inputMode="numeric" className="input !w-32" value={score} onChange={(e) => setScore(e.target.value)} />
          </Field>
          {isWhole(score, 1) && Number(score) > 10 && <Problem>{t('pages:waf.policyDialog.scoreHigh')}</Problem>}
        </Section>
      )}

      <Section title={t('pages:waf.policyDialog.scope')}>
        <p className="text-xs text-muted-foreground">{t('pages:waf.policyDialog.scopeHint')}</p>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={t('pages:waf.policyDialog.path')} htmlFor={`${id}-path`}>
            <input id={`${id}-path`} type="text" dir="ltr" className="input font-mono" placeholder={t('pages:waf.policyDialog.pathPlaceholder')} autoComplete="off" spellCheck={false} value={path} onChange={(e) => setPath(e.target.value)} />
          </Field>
          <Field label={t('pages:waf.policyDialog.types')} htmlFor={`${id}-types`}>
            <input id={`${id}-types`} type="text" dir="ltr" className="input font-mono" placeholder={t('pages:waf.policyDialog.typesPlaceholder')} autoComplete="off" spellCheck={false} value={types} onChange={(e) => setTypes(e.target.value)} />
          </Field>
        </div>
        {/^\/[^*]/.test(path.trim()) && <Problem>{t('pages:waf.policyDialog.scopedPath')}</Problem>}
        {types.trim() && <Problem>{t('pages:waf.policyDialog.scopedTypes')}</Problem>}
        {usesCrs && (
          <fieldset>
            <legend className="label">{t('pages:waf.policyDialog.methods')}</legend>
            <div className="flex flex-wrap gap-x-4 gap-y-1">
              {[...USUAL_METHODS, ...MORE_METHODS, ...methods.filter((one) => !MORE_METHODS.includes(one))].map((one) => (
                <label key={one} className="flex items-center gap-1.5 font-mono text-xs">
                  <input
                    type="checkbox"
                    disabled={USUAL_METHODS.includes(one)}
                    checked={USUAL_METHODS.includes(one) || methods.includes(one)}
                    onChange={(e) => setMethods(e.target.checked ? [...methods, one] : methods.filter((other) => other !== one))}
                  />
                  {one}
                </label>
              ))}
            </div>
            <p className="mt-1 text-xs text-muted-foreground">{t('pages:waf.policyDialog.methodsHint')}</p>
          </fieldset>
        )}
      </Section>

      <MoreOptions
        title={t('pages:businessLogic.sections.more')}
        used={!!policy && (row.fail_open || row.allow_large_bodies || row.rate_enabled || row.backend_id !== null || (usesCrs && row.outbound_anomaly_threshold !== 4))}
      >
        <Field label={t('pages:waf.policyDialog.backend')} htmlFor={`${id}-backend`} hint={t('pages:waf.policyDialog.backendHint')}>
          <select id={`${id}-backend`} className="input" value={backend ?? ''} onChange={(e) => setBackend(e.target.value ? Number(e.target.value) : null)}>
            <option value="">{t('pages:waf.policyDialog.anyBackend')}</option>
            {data.backends.map((one) => <option key={one.id} value={one.id}>{one.name}</option>)}
          </select>
        </Field>
        {usesCrs && (
          <Field label={t('pages:waf.policyDialog.outScore')} htmlFor={`${id}-out`} hint={t('pages:waf.policyDialog.outScoreHint')}>
            <input id={`${id}-out`} type="text" inputMode="numeric" className="input !w-32" value={outScore} onChange={(e) => setOutScore(e.target.value)} />
          </Field>
        )}
        <Check label={t('pages:waf.policyDialog.large')} hint={t('pages:waf.policyDialog.largeHint')} checked={large} onChange={setLarge} />
        <Check label={t('pages:waf.policyDialog.failOpen')} hint={t('pages:waf.policyDialog.failOpenHint')} checked={failOpen} onChange={setFailOpen} />
        <Check label={t('pages:waf.policyDialog.rate')} hint={t('pages:waf.policyDialog.rateHint')} checked={rate} onChange={setRate} />
        {rate && (
          <div className="grid gap-4 ps-6 sm:grid-cols-2">
            <Field label={t('pages:rateLimits.modal.limits.waf')} htmlFor={`${id}-events`}>
              <input id={`${id}-events`} type="text" inputMode="numeric" className="input" value={events} onChange={(e) => setEvents(e.target.value)} />
            </Field>
            <Field label={t('pages:rateLimits.modal.window')} htmlFor={`${id}-window`}>
              <DurationInput id={`${id}-window`} value={window} onChange={setWindow} />
            </Field>
            <Field label={t('pages:rateLimits.modal.key')} htmlFor={`${id}-key`}>
              <select id={`${id}-key`} className="input" value={key} onChange={(e) => setKey(e.target.value)}>
                {RATE_KEYS.map((one) => <option key={one} value={one}>{t(`pages:rateLimits.keys.${one}`)}</option>)}
              </select>
            </Field>
            {key in DEFAULT_HEADER && (
              <Field label={t('pages:rateLimits.modal.header')} htmlFor={`${id}-header`}>
                <input id={`${id}-header`} type="text" dir="ltr" className="input font-mono" placeholder={DEFAULT_HEADER[key as keyof typeof DEFAULT_HEADER]} value={header} onChange={(e) => setHeader(e.target.value)} />
              </Field>
            )}
            <Field label={t('pages:rateLimits.modal.refuseFor')} htmlFor={`${id}-lasts`} hint={lasts ? undefined : t('pages:rateLimits.modal.whileOverHint')}>
              <DurationInput id={`${id}-lasts`} optional value={lasts} onChange={setLasts} />
            </Field>
            {OLDER.filter(({ field, options }) => row[field] !== options[0]).map(({ field, label, words, options }) => (
              <Field key={field} label={t(`pages:rateLimits.modal.${label}`)} htmlFor={`${id}-${field}`}>
                <select id={`${id}-${field}`} className="input" value={older[field]} onChange={(e) => setOlder({ ...older, [field]: e.target.value })}>
                  {options.map((one) => <option key={one} value={one}>{t(`pages:rateLimits.${words}.${one}`)}</option>)}
                </select>
              </Field>
            ))}
          </div>
        )}
      </MoreOptions>

      <label className="flex items-center gap-2 text-sm">
        <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
        {t('pages:waf.policyDialog.enabled')}
      </label>
    </FormDialog>
  )
}

function OwnSignatures({ id, value, onChange }: { id: string; value: string; onChange: (value: string) => void }) {
  const { t } = useTranslation('pages')
  return (
    <Field label={t('waf.policyDialog.ownLabel')} htmlFor={id} hint={t('waf.policyDialog.ownHint')}>
      <textarea
        id={id}
        dir="ltr"
        className="input h-32 font-mono text-xs"
        spellCheck={false}
        placeholder={'SecRule ARGS:debug "@streq 1" "id:100001,phase:2,deny,status:403,log,msg:\'Debug mode\'"'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
    </Field>
  )
}

function Check({ label, hint, checked, onChange }: { label: string; hint: string; checked: boolean; onChange: (checked: boolean) => void }) {
  return (
    <label className="flex items-start gap-2 text-sm">
      <input type="checkbox" className="mt-0.5" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span>{label}<span className="mt-0.5 block text-xs text-muted-foreground">{hint}</span></span>
    </label>
  )
}
