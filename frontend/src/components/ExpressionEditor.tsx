import { useState, useEffect, useCallback, useId, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { Code2, SlidersHorizontal, X } from 'lucide-react'
import { securityLists, riskRulesets } from '../services/api'
import ErrorBoundary from './ErrorBoundary'
import LabelWithTooltip from './LabelWithTooltip'
import { IconButton, Tabs } from './ui'
import { FIELD_CHOICES, fitsBuilder, parseToGroups, serializeGroups } from '../lib/expression-parser'
import type { BuilderCondition, BuilderGroup } from '../lib/expression-parser'

const RESPONSE_GROUP = 'securityRules.fieldGroups.response'
const RISK_GROUP = 'securityRules.fieldGroups.risk'
const LOGIC_GROUP = 'businessLogic.title'

/** Fields that are not set yet when the rules of a stage run. */
const NOT_YET: Record<'logic' | 'risk', string[]> = { logic: [LOGIC_GROUP, RISK_GROUP], risk: [RISK_GROUP] }

const FIELD_GROUPS = [
  {
    labelKey: RISK_GROUP,
    fields: [
      'risk.score', 'risk.rules_hit', 'risk.rules_hit_count', 'risk.hit_density',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.crowdsec',
    fields: [
      'crowdsec.matched', 'crowdsec.decision', 'crowdsec.scenario',
      'crowdsec.origin', 'crowdsec.score', 'crowdsec.score_source',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.request',
    fields: [
      'http.request.method', 'http.request.uri.path', 'http.request.uri',
      'http.request.full_uri', 'http.request.uri.query', 'http.host',
      'http.request.user_agent', 'http.request.referer', 'http.request.version',
      'http.request.scheme', 'http.request.tls',
      'http.request.keep_alive', 'http.request.hour',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.requestHeadersCookies',
    fields: [
      'http.request.headers', 'http.request.cookies',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.ipGeoip',
    fields: [
      'ip.src', 'ip.geoip.country', 'ip.geoip.asnum', 'ip.geoip.continent',
      'ip.geoip.city', 'ip.geoip.region', 'ip.geoip.postal_code',
      'ip.geoip.timezone', 'ip.geoip.latitude', 'ip.geoip.longitude',
      'ip.beacon_trusted',
      'http.request.geo_lang_mismatch', 'http.request.geoip.timezone_mismatch',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.tls',
    fields: [
      'http.request.tls.cipher', 'http.request.tls.version', 'http.request.ja4',
      'http.request.alpn',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.clientFingerprints',
    fields: [
      'http.request.ja4h', 'http.request.ja4t', 'http.request.h2fp', 'http.request.h3fp',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.verifiedBots',
    fields: [
      'bot.verified', 'bot.matched', 'bot.verification_pending', 'bot.slug', 'bot.name',
      'bot.category', 'bot.verification_method',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.requestFingerprint',
    fields: [
      'http.request.fingerprint', 'http.request.fingerprint.content_type',
      'http.request.fingerprint.param_keys', 'http.request.fingerprint.param_types',
      'http.request.fingerprint.param_lens', 'http.request.fingerprint.path_depth',
      'http.request.fingerprint.header_count', 'http.request.fingerprint.header_list',
      'http.request.fingerprint.auth_type', 'http.request.fingerprint.body_depth',
      'http.request.fingerprint.cipher_count', 'http.request.fingerprint.ext_count',
      'http.request.user_agent_length', 'http.request.uri_length',
      'http.request.param_count', 'http.request.version_numeric',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.graphql',
    fields: [
      'graphql.operation', 'graphql.depth', 'graphql.complexity',
      'graphql.field_count', 'graphql.alias_count', 'graphql.fragment_count',
      'graphql.query_hash', 'graphql.valid',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.apiSchema',
    fields: [
      'api.schema_valid', 'api.schema_errors',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.auth',
    fields: [
      'auth.valid', 'auth.type', 'auth.error',
      'auth.claim.sub', 'auth.claim.iss', 'auth.claim.aud', 'auth.claim',
    ],
  },
  {
    labelKey: LOGIC_GROUP,
    fields: [
      'bola.flagged', 'bola.distinct_objects', 'sequence.violated',
    ],
  },
  {
    labelKey: 'securityRules.fieldGroups.profiling',
    fields: [
      'api.profile_anomaly',
    ],
  },
  {
    labelKey: RESPONSE_GROUP,
    fields: [
      'http.response.status_code', 'http.response.headers',
    ],
  },
] as const

// Fields that stay empty unless a Feature Flags fingerprint toggle is on.
const FIELD_HINT_KEYS: Record<string, string> = {
  'http.request.ja4': 'securityRules.fieldHints.ja4',
  'http.request.ja4h': 'securityRules.fieldHints.ja4h',
  'http.request.ja4t': 'securityRules.fieldHints.ja4t',
  'http.request.h2fp': 'securityRules.fieldHints.h2fp',
  'http.request.h3fp': 'securityRules.fieldHints.h2fp',
  'bot.verified': 'securityRules.fieldHints.bot',
  'bot.matched': 'securityRules.fieldHints.bot',
  'bot.verification_pending': 'securityRules.fieldHints.botPending',
  'crowdsec.matched': 'securityRules.fieldHints.crowdsec',
  'crowdsec.decision': 'securityRules.fieldHints.crowdsec',
  'crowdsec.scenario': 'securityRules.fieldHints.crowdsec',
  'crowdsec.origin': 'securityRules.fieldHints.crowdsec',
  'crowdsec.score': 'securityRules.fieldHints.crowdsec',
  'bola.flagged': 'businessLogic.fieldsHint',
  'bola.distinct_objects': 'businessLogic.fieldsHint',
  'sequence.violated': 'businessLogic.fieldsHint',
}

/** Usual values of fields that can also have others. */
const SUGGESTIONS: Record<string, string[]> = {
  'crowdsec.decision': ['ban', 'captcha', 'throttle'],
  'crowdsec.score_source': ['cti', 'synthetic', 'none'],
}

const STRING_OPS = ['=', '!=', '~', '!~', 'contains', 'starts_with', 'ends_with', 'in', 'exists']
const INT_OPS = ['=', '!=', '>', '<', '>=', '<=', 'in']
const BOOL_OPS = ['=', '!=', 'exists']

const BOOL_FIELDS = new Set([
  'http.request.tls',
  'graphql.valid', 'api.schema_valid', 'auth.valid', 'api.profile_anomaly',
  'http.request.keep_alive', 'http.request.geo_lang_mismatch',
  'http.request.geoip.timezone_mismatch',
  'crowdsec.matched',
  'bot.verified', 'bot.matched', 'bot.verification_pending',
  'bola.flagged', 'sequence.violated',
])

const NUMERIC_FIELDS = new Set([
  'ip.geoip.latitude', 'ip.geoip.longitude',
  'ip.beacon_trusted',
  'http.response.status_code',
  'http.request.fingerprint.path_depth', 'http.request.fingerprint.header_count',
  'http.request.fingerprint.body_depth',
  'http.request.fingerprint.cipher_count', 'http.request.fingerprint.ext_count',
  'http.request.user_agent_length', 'http.request.uri_length',
  'http.request.param_count', 'http.request.version_numeric',
  'http.request.hour',
  'graphql.depth', 'graphql.complexity', 'graphql.field_count',
  'graphql.alias_count', 'graphql.fragment_count',
  'bola.distinct_objects',
  'risk.score',
  'risk.rules_hit_count',
  'risk.hit_density',
  'crowdsec.score',
])

// Fields whose `in` operator can reference a security list of the given type.
// Maps field base -> list type + API fetcher returning existing lists.
// Pattern lists are field-agnostic — any string-typed field can reference them.
interface ListRow { id: number; name: string }
const LIST_FIELD_MAP: Record<string, { type: string; fetch: () => Promise<{ data: ListRow[] }> }> = {
  'ip.src': { type: 'network', fetch: securityLists.network.list },
  'ip.geoip.asnum': { type: 'asn', fetch: securityLists.asn.list },
  'ip.geoip.country': { type: 'geo', fetch: securityLists.geo.list },
  'http.request.ja4': { type: 'ja4', fetch: securityLists.ja4.list },
  'http.request.ja4h': { type: 'ja4', fetch: securityLists.ja4.list },
  // Pattern lists — usable by any string-typed field
  'http.request.ja4t': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.h2fp': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.h3fp': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.method': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.uri.path': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.uri': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.full_uri': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.host': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.user_agent': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.referer': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.version': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.headers': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.cookies': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.tls.cipher': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.tls.version': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.alpn': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.response.status_code': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.response.headers': { type: 'pattern', fetch: securityLists.pattern.list },
  // API Armor: Request Fingerprint fields (pattern lists for allowlisting)
  'http.request.fingerprint': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.fingerprint.content_type': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.fingerprint.param_keys': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.fingerprint.param_types': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.fingerprint.header_list': { type: 'pattern', fetch: securityLists.pattern.list },
  'http.request.fingerprint.auth_type': { type: 'pattern', fetch: securityLists.pattern.list },
  // API Armor: GraphQL query hash allowlisting
  'graphql.query_hash': { type: 'pattern', fetch: securityLists.pattern.list },
  'graphql.operation': { type: 'pattern', fetch: securityLists.pattern.list },
  // API Armor: Auth fields
  'auth.type': { type: 'pattern', fetch: securityLists.pattern.list },
  'auth.error': { type: 'pattern', fetch: securityLists.pattern.list },
  'auth.claim.sub': { type: 'pattern', fetch: securityLists.pattern.list },
  'auth.claim.iss': { type: 'pattern', fetch: securityLists.pattern.list },
  'auth.claim.aud': { type: 'pattern', fetch: securityLists.pattern.list },
  // API Armor: Schema errors
  'api.schema_errors': { type: 'pattern', fetch: securityLists.pattern.list },
}

const OTHER_VALUE = '__other__'

interface RiskRulesetInfo {
  id: number
  name: string
  slug: string
}

// ---------------------------------------------------------------------------
// Expression editor (text + builder tabs)
// ---------------------------------------------------------------------------

interface ExpressionEditorProps {
  value: string
  onChange: (v: string) => void
  /** Must keep its identity between renders. */
  validate: (expression: string) => Promise<{ data: { ok: boolean; error: string | null } }>
  /** For expressions that only run on requests: offers no fields of the response. */
  requestOnly?: boolean
  /** For rules that run before the security rules: offers no fields that are set only later. */
  stage?: keyof typeof NOT_YET
  tooltip?: string
}

export default function ExpressionEditor({ value, onChange, validate: check, requestOnly = false, stage, tooltip }: ExpressionEditorProps) {
  const { t } = useTranslation(['pages', 'common'])
  // The builder would drop what it cannot show, so such an expression opens as text.
  const [tab, setTab] = useState<'text' | 'builder'>(() => fitsBuilder(value) ? 'builder' : 'text')
  // Looked at when the builder opens, not while typing into it: half a condition may not fit.
  const [fits, setFits] = useState(true)
  const [validation, setValidation] = useState<{ ok: boolean; error: string | null }>({ ok: true, error: null })
  const [validating, setValidating] = useState(false)

  const validate = useCallback(async (expr: string) => {
    if (!expr.trim()) { setValidation({ ok: true, error: null }); return }
    setValidating(true)
    try {
      const res = await check(expr)
      setValidation({ ok: res.data.ok, error: res.data.error })
    } catch {
      setValidation({ ok: false, error: t('securityRules.expression.validationFailed') })
    } finally {
      setValidating(false)
    }
  }, [t, check])

  useEffect(() => {
    const timer = setTimeout(() => validate(value), 300)
    return () => clearTimeout(timer)
  }, [value, validate])

  const openTab = (id: string) => {
    if (id === 'builder') setFits(fitsBuilder(value))
    setTab(id as 'text' | 'builder')
  }

  return (
    <div>
      {tooltip
        ? <LabelWithTooltip tooltip={tooltip} className="label">{t('securityRules.expression.label')}</LabelWithTooltip>
        : <label className="block text-sm text-muted-foreground mb-1">{t('securityRules.expression.label')}</label>}
      <Tabs
        tabs={[
          { id: 'text', label: t('securityRules.expression.textTab'), icon: Code2 },
          { id: 'builder', label: t('securityRules.expression.builderTab'), icon: SlidersHorizontal },
        ]}
        active={tab}
        onChange={openTab}
        className="mb-2"
      />

      {tab === 'text' ? (
        <div>
          <textarea
            className="input w-full font-mono text-sm"
            rows={4}
            value={value}
            onChange={e => onChange(e.target.value)}
            placeholder={t('securityRules.expression.placeholder')}
          />
          {validation.error && (
            <div className="text-red-400 text-xs mt-1">{validation.error}</div>
          )}
          {validation.ok && value && !validating && (
            <div className="text-green-400 text-xs mt-1">{t('securityRules.expression.valid')}</div>
          )}
        </div>
      ) : fits || !value.trim() ? (
        <ErrorBoundary fallbackTitle="Builder error" fallbackHint="Switch to Text mode to edit the expression manually.">
          <ExpressionBuilder value={value} onChange={onChange} requestOnly={requestOnly} stage={stage} />
          {validation.error && isComplete(value) && (
            <div className="text-red-400 text-xs mt-1">{validation.error}</div>
          )}
        </ErrorBoundary>
      ) : (
        <p className="rounded-lg border border-border bg-card/50 p-3 text-sm text-muted-foreground">{t('securityRules.expression.tooNested')}</p>
      )}
    </div>
  )
}

// ---------------------------------------------------------------------------
// Visual expression builder (DNF groups)
// ---------------------------------------------------------------------------

// Cache of security lists by type, fetched lazily when a list-capable field is used.
const _listCache: Record<string, ListRow[]> = {}
const _listFetchInflight: Partial<Record<string, Promise<void>>> = {}

function useListCache(listType: string | null): ListRow[] {
  const [, force] = useState(0)
  useEffect(() => {
    if (!listType) return
    if (_listCache[listType]) return
    if (_listFetchInflight[listType]) {
      _listFetchInflight[listType].then(() => force(x => x + 1))
      return
    }
    const entry = Object.values(LIST_FIELD_MAP).find(e => e.type === listType)
    if (!entry) return
    _listFetchInflight[listType] = entry.fetch().then(res => {
      _listCache[listType] = res.data
    }).catch(() => {
      _listCache[listType] = []
    }).finally(() => {
      delete _listFetchInflight[listType]
      force(x => x + 1)
    })
  }, [listType])
  return listType ? (_listCache[listType] || []) : []
}

/** Whether each condition has its value, so that an error is not just about one that is still missing. */
function isComplete(expression: string): boolean {
  return parseToGroups(expression).every(g => g.conditions.every(c => c.op === 'exists' || c.op === 'literal' || c.value !== ''))
}

function ExpressionBuilder({ value, onChange, requestOnly, stage }: Pick<ExpressionEditorProps, 'value' | 'onChange' | 'requestOnly' | 'stage'>) {
  const { t } = useTranslation(['pages', 'common'])
  // Fetch risk rulesets for dynamic field groups
  const [riskRulesetList, setRiskRulesetList] = useState<RiskRulesetInfo[]>([])
  useEffect(() => {
    if (stage) return
    riskRulesets.list().then(res => {
      setRiskRulesetList((res.data as RiskRulesetInfo[]).filter(rs => rs.slug !== 'default'))
    }).catch(() => { /* fallback to static field groups */ })
  }, [stage])
  // Build dynamic field groups: static FIELD_GROUPS + per-ruleset risk groups
  const dynamicFieldGroups = useMemo(() => {
    const fieldGroups = FIELD_GROUPS.filter(g => !(requestOnly && g.labelKey === RESPONSE_GROUP) && !(stage && NOT_YET[stage].includes(g.labelKey)))
    if (riskRulesetList.length === 0) return fieldGroups
    const rulesetGroups = riskRulesetList.map(rs => ({
      labelKey: `Risk: ${rs.name}`,
      fields: [
        `risk.${rs.slug}.score`,
        `risk.${rs.slug}.rules_hit`,
        `risk.${rs.slug}.rules_hit_count`,
        `risk.${rs.slug}.hit_density`,
      ],
    }))
    return [...fieldGroups, ...rulesetGroups]
  }, [riskRulesetList, requestOnly, stage])
  // Parse the current text into DNF groups for the builder UI
  // For simplicity, we provide a basic builder that constructs conditions
  // and serializes them to the text expression
  const [groups, setGroups] = useState<BuilderGroup[]>(parseToGroups(value))

  useEffect(() => {
    setGroups(parseToGroups(value))
  }, [value])

  const serialize = (newGroups: BuilderGroup[]) => {
    const text = serializeGroups(newGroups)
    onChange(text)
  }

  const addCondition = (gi: number) => {
    const newGroups = [...groups]
    newGroups[gi].conditions.push({ field: 'http.request.uri.path', op: '=', value: '', negated: false })
    setGroups(newGroups)
    serialize(newGroups)
  }

  const addGroup = () => {
    const newGroups = [...groups, { conditions: [{ field: 'http.request.uri.path', op: '=', value: '', negated: false }] }]
    setGroups(newGroups)
    serialize(newGroups)
  }

  const removeCondition = (gi: number, ci: number) => {
    const newGroups = [...groups]
    newGroups[gi].conditions.splice(ci, 1)
    if (newGroups[gi].conditions.length === 0) newGroups.splice(gi, 1)
    setGroups(newGroups)
    serialize(newGroups)
  }

  const updateCondition = (gi: number, ci: number, patch: Partial<BuilderCondition>) => {
    const newGroups = [...groups]
    newGroups[gi].conditions[ci] = { ...newGroups[gi].conditions[ci], ...patch }
    setGroups(newGroups)
    serialize(newGroups)
  }

  return (
    <div className="space-y-3 border border-border rounded-lg p-3 bg-card/50">
      {groups.map((group, gi) => (
        <div key={gi} className="space-y-2">
          {gi > 0 && <div className="text-xs text-muted-foreground font-medium uppercase">{t('securityRules.expression.or')}</div>}
          {group.conditions.map((cond, ci) => (
            <div key={ci} className="flex items-center gap-2 flex-wrap">
              {group.conditions.length > 1 && <span className="w-6 shrink-0 text-xs text-muted-foreground">{ci > 0 && t('securityRules.expression.and')}</span>}
              <label className="flex items-center gap-1 text-xs">
                <input
                  type="checkbox"
                  checked={cond.negated}
                  onChange={e => updateCondition(gi, ci, { negated: e.target.checked })}
                />
                {t('securityRules.expression.not')}
              </label>
              <select
                className="input text-xs py-1 flex-[2] min-w-48"
                aria-label={t('securityRules.expression.field')}
                value={getFieldBase(cond.field)}
                onChange={e => {
                  const newField = e.target.value
                  const validOps = getOpsForField(newField)
                  const op = validOps.includes(cond.op) ? cond.op : validOps[0]
                  const choices = getChoices(newField)
                  const value = choices && !choices.includes(cond.value) ? '' : cond.value
                  updateCondition(gi, ci, { field: newField, op, value })
                }}
              >
                {dynamicFieldGroups.map(fg => (
                  <optgroup key={fg.labelKey} label={fg.labelKey.startsWith('Risk: ') ? fg.labelKey : t(fg.labelKey)}>
                    {fg.fields.map(f => <option key={f} value={f} title={FIELD_HINT_KEYS[f] ? t(FIELD_HINT_KEYS[f]) : undefined}>{f}</option>)}
                  </optgroup>
                ))}
              </select>
              {isBracketField(cond.field) && (
                <input
                  className="input text-xs py-1 !w-32"
                  placeholder={t('securityRules.expression.headerNamePlaceholder')}
                  value={getBracketKey(cond.field)}
                  onChange={e => updateCondition(gi, ci, { field: setBracketKey(cond.field, e.target.value) })}
                />
              )}
              <select
                className="input text-xs py-1 !w-28 shrink-0"
                aria-label={t('securityRules.expression.operator')}
                value={cond.op}
                onChange={e => updateCondition(gi, ci, { op: e.target.value as string })}
              >
                {getOpsForField(cond.field).map(op => <option key={op} value={op}>{op}</option>)}
              </select>
              {cond.op !== 'exists' && (
                <ListValueInput
                  field={cond.field}
                  op={cond.op}
                  value={cond.value}
                  onChange={v => updateCondition(gi, ci, { value: v })}
                />
              )}
              <IconButton icon={X} aria-label={t('securityRules.expression.remove')} onClick={() => removeCondition(gi, ci)} />
              {FIELD_HINT_KEYS[getFieldBase(cond.field)] && group.conditions.findIndex(c => getFieldBase(c.field) === getFieldBase(cond.field)) === ci && (
                <p className="w-full text-xs text-muted-foreground">{t(FIELD_HINT_KEYS[getFieldBase(cond.field)])}</p>
              )}
            </div>
          ))}
          <button type="button" onClick={() => addCondition(gi)} className="text-xs text-primary hover:underline">{t('securityRules.expression.addCondition')}</button>
        </div>
      ))}
      <button type="button" onClick={addGroup} className="text-xs text-primary hover:underline">{t('securityRules.expression.addOrGroup')}</button>
    </div>
  )
}

// Renders the value input for a builder condition. When the op is `in` and the
// field is list-capable, shows a dropdown of existing security lists of the
// matching type (with an "Other" fallback to free text). Otherwise shows the
// plain free-text input.
function ListValueInput({
  field,
  op,
  value,
  onChange,
}: {
  field: string
  op: string
  value: string
  onChange: (v: string) => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const base = getFieldBase(field)
  const listEntry = LIST_FIELD_MAP[base]
  const useDropdown = op === 'in' && !!listEntry
  const lists = useListCache(useDropdown ? listEntry!.type : null)
  const [showOther, setShowOther] = useState(false)
  const choices = getChoices(field)
  const suggestions = SUGGESTIONS[base]
  const suggestionsId = useId()

  // Reset "Other" mode when the field or operator changes so the dropdown
  // re-derives its selection from the current value.
  useEffect(() => { setShowOther(false) }, [field, op])

  // Fields with only a few values get a dropdown instead of free text
  if (!useDropdown && choices) {
    return (
      <select
        className="input text-xs py-1 flex-1 min-w-40"
        value={value}
        onChange={e => onChange(e.target.value)}
      >
        <option value="">{t('securityRules.expression.selectPlaceholder')}</option>
        {[...new Set([...choices, value])].filter(Boolean).map(v => <option key={v} value={v}>{v}</option>)}
      </select>
    )
  }

  if (!useDropdown) {
    return (
      <>
        <input
          className="input text-xs py-1 flex-1 min-w-40"
          placeholder={t('securityRules.expression.valuePlaceholder')}
          list={suggestions && suggestionsId}
          value={value}
          onChange={e => onChange(e.target.value)}
        />
        {suggestions && <datalist id={suggestionsId}>{suggestions.map(one => <option key={one} value={one} />)}</datalist>}
      </>
    )
  }

  const listType = listEntry!.type
  const optionValues = new Set(lists.map(l => `$${listType}:${l.name}`))
  // Show the free-text input when the user picked "Other" or when the current
  // value doesn't match any known list option (e.g. a literal list or a
  // $type:name reference to a list that isn't loaded / doesn't exist).
  const derivedOther = value !== '' && !optionValues.has(value)
  const otherActive = showOther || derivedOther
  const selectValue = otherActive ? OTHER_VALUE : value

  return (
    <div className="flex items-center gap-2 flex-1 min-w-40">
      <select
        className="input text-xs py-1 flex-1 min-w-40"
        value={selectValue}
        onChange={e => {
          const v = e.target.value
          if (v === OTHER_VALUE) {
            setShowOther(true)
            onChange('')
          } else {
            setShowOther(false)
            onChange(v)
          }
        }}
      >
        <option value="">{t('securityRules.expression.selectList')}</option>
        {lists.map(l => (
          <option key={l.id} value={`$${listType}:${l.name}`}>{l.name}</option>
        ))}
        <option value={OTHER_VALUE}>{t('securityRules.expression.otherManual')}</option>
      </select>
      {otherActive && (
        <input
          className="input text-xs py-1 flex-1 min-w-40"
          placeholder="$type:name or [a, b, c]"
          value={value}
          onChange={e => onChange(e.target.value)}
        />
      )}
    </div>
  )
}

// BuilderCondition and BuilderGroup types are now imported from lib/expression-parser
// parseToGroups, serializeCondition, and serializeGroups are also imported

const BRACKET_CAPABLE_FIELDS = new Set([
  'http.request.headers',
  'http.request.cookies',
  'http.response.headers',
  'auth.claim',
])

function getFieldBase(field: string): string {
  const m = field.match(/^([\w.]+)(\[".*"\])?$/)
  return m ? m[1] : field
}

function isBracketField(field: string): boolean {
  const base = getFieldBase(field)
  return BRACKET_CAPABLE_FIELDS.has(base)
}

function getBracketKey(field: string): string {
  const m = field.match(/\["([^"]*)"\]$/)
  return m ? m[1] : ''
}

function setBracketKey(field: string, key: string): string {
  const base = getFieldBase(field)
  return key ? `${base}["${key}"]` : base
}

function getChoices(field: string): string[] | undefined {
  const base = getFieldBase(field)
  return BOOL_FIELDS.has(base) ? ['true', 'false'] : FIELD_CHOICES[base]
}

function getOpsForField(field: string): string[] {
  const base = getFieldBase(field)
  if (getChoices(field)) return BOOL_OPS
  if (NUMERIC_FIELDS.has(base)) return INT_OPS
  // Dynamic risk ruleset fields: risk.<slug>.score, .rules_hit_count, .hit_density are int
  if (/^risk\.[a-z_][a-z0-9_]*\.score$/.test(base)) return INT_OPS
  if (/^risk\.[a-z_][a-z0-9_]*\.rules_hit_count$/.test(base)) return INT_OPS
  if (/^risk\.[a-z_][a-z0-9_]*\.hit_density$/.test(base)) return INT_OPS
  // Dynamic risk ruleset fields: risk.<slug>.rules_hit is string
  if (/^risk\.[a-z_][a-z0-9_]*\.rules_hit$/.test(base)) return STRING_OPS
  return STRING_OPS
}
