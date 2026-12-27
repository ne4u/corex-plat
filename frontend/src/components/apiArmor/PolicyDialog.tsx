import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus, X } from 'lucide-react'
import { apiArmor, getErrorDetail } from '../../services/api'
import {
  algorithmName, ArmorBase, AuthPolicy, AuthType, isHttp, KEY_ALGORITHMS, KeyList, OnFailure, SECRET_ALGORITHMS, usesPublicKeys,
} from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import ScopeField from '../ScopeField'
import { Button, IconButton, SegmentedControl } from '../ui'

export type PolicyData = Omit<AuthPolicy, 'id'>

const TYPES: AuthType[] = ['jwt', 'api_key', 'both']
const FAILURES: OnFailure[] = ['block', 'challenge', 'log_only']
const SECRET_NAME = /^API_ARMOR_JWT_[A-Z0-9_]+$/

const scopeOf = (ids: number[] | undefined) => (ids?.length ? ids : null)

export default function PolicyDialog({ base, policy, keyLists, taken, onSave, onClose }: {
  base: ArmorBase
  /** The policy to change. Without it, the dialog makes a new one. */
  policy?: AuthPolicy
  keyLists: KeyList[]
  /** Names of the other policies. */
  taken: string[]
  onSave: (data: PolicyData) => Promise<unknown>
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [name, setName] = useState(policy?.name ?? '')
  const [type, setType] = useState<AuthType>(policy?.auth_type ?? 'jwt')
  const [onFailure, setOnFailure] = useState<OnFailure>(policy?.on_failure ?? 'block')
  const [listeners, setListeners] = useState(() => scopeOf(policy?.listener_ids))
  const [backends, setBackends] = useState(() => scopeOf(policy?.backend_ids))
  const [algorithm, setAlgorithm] = useState((policy?.jwt_algorithm ?? 'hs256').toLowerCase())
  const [secretEnv, setSecretEnv] = useState(policy?.jwt_secret_env ?? '')
  const [jwksUrl, setJwksUrl] = useState(policy?.jwt_jwks_url ?? '')
  const [issuer, setIssuer] = useState(policy?.jwt_issuer ?? '')
  const [audience, setAudience] = useState(policy?.jwt_audience ?? '')
  const [cookie, setCookie] = useState(policy?.jwt_cookie ?? '')
  const [claims, setClaims] = useState(policy?.jwt_claim_headers ?? [])
  const [keyHeader, setKeyHeader] = useState(policy?.api_key_header ?? 'X-API-Key')
  // With one list, there is nothing to choose.
  const [keyList, setKeyList] = useState<number | null>(policy ? policy.api_key_list_id : keyLists.length === 1 ? keyLists[0].id : null)
  // Only at first: what is typed must not fold them up.
  const [more] = useState(() => !!(policy?.jwt_cookie || policy?.jwt_claim_headers.length))
  const [lookup, setLookup] = useState<{ busy?: boolean; error?: string; found?: string }>({})

  const withToken = type !== 'api_key'
  const withKey = type !== 'jwt'
  const publicKeys = usesPublicKeys(algorithm)

  const findKeys = async () => {
    setLookup({ busy: true })
    try {
      const { jwks_uri, suggested_algorithm, algorithms } = (await apiArmor.authPolicies.oidcDiscover(issuer.trim())).data
      setJwksUrl(jwks_uri)
      if (!(algorithms ?? []).includes(algorithm)) setAlgorithm(suggested_algorithm)
      setLookup({ found: jwks_uri })
    } catch (err) {
      setLookup({ error: getErrorDetail(err, t('pages:apiArmor.auth.lookupFailed')) })
    }
  }

  const changeClaim = (index: number, change: Partial<{ claim: string; header: string }>) =>
    setClaims(claims.map((row, i) => (i === index ? { ...row, ...change } : row)))

  const read = (): PolicyData | string => {
    const text = (value: string) => value.trim() || null
    if (!name.trim()) return t('pages:apiArmor.errors.name')
    if (taken.includes(name.trim())) return t('pages:apiArmor.errors.taken')
    if (withToken && publicKeys && !jwksUrl.trim().startsWith('https://')) return t('pages:apiArmor.auth.errors.jwks')
    if (withToken && !publicKeys && !SECRET_NAME.test(secretEnv.trim())) return t('pages:apiArmor.auth.errors.secret')
    const rows = claims.map(({ claim, header }) => ({ claim: claim.trim(), header: header.trim() })).filter(({ claim, header }) => claim || header)
    if (withToken && rows.some(({ claim, header }) => !claim || !header)) return t('pages:apiArmor.auth.errors.claims')
    if (withKey && !keyHeader.trim()) return t('pages:apiArmor.auth.errors.header')
    if (withKey && !keyLists.some((list) => list.id === keyList)) return t(`pages:apiArmor.auth.errors.${keyLists.length > 0 ? 'list' : 'noLists'}`)
    if (listeners?.length === 0) return t('pages:apiArmor.errors.listener')
    if (backends?.length === 0) return t('pages:apiArmor.errors.backend')
    return {
      name: name.trim(),
      auth_type: type,
      on_failure: onFailure,
      listener_ids: listeners ?? [],
      backend_ids: backends ?? [],
      jwt_algorithm: algorithm,
      jwt_secret_env: withToken && !publicKeys ? text(secretEnv) : null,
      jwt_jwks_url: withToken && publicKeys ? text(jwksUrl) : null,
      jwt_issuer: withToken ? text(issuer) : null,
      jwt_audience: withToken ? text(audience) : null,
      jwt_cookie: withToken ? text(cookie) : null,
      jwt_claim_headers: withToken ? rows : [],
      api_key_header: withKey ? text(keyHeader) : null,
      api_key_list_id: withKey ? keyList : null,
      enabled: policy?.enabled ?? true,
    }
  }

  return (
    <FormDialog title={t(`pages:apiArmor.auth.${policy ? 'edit' : 'add'}`)} read={read} onSave={onSave} onClose={onClose}>
      <Field label={t('common:table.name')} htmlFor={`${id}-name`}>
        <input id={`${id}-name`} type="text" className="input" value={name} onChange={(e) => setName(e.target.value)} />
      </Field>
      <div>
        <span className="label" id={`${id}-type`}>{t('pages:apiArmor.auth.type')}</span>
        <SegmentedControl aria-labelledby={`${id}-type`} options={TYPES.map((value) => ({ value, label: t(`pages:apiArmor.auth.types.${value}`) }))} value={type} onChange={setType} />
      </div>

      {withToken && (
        <fieldset className="space-y-4 rounded-lg border border-border p-4">
          <legend className="px-1 text-sm font-semibold">JWT</legend>
          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <Field label={t('pages:apiArmor.auth.issuer')} htmlFor={`${id}-issuer`} hint={t('pages:apiArmor.auth.issuerHint')}>
                <input id={`${id}-issuer`} type="text" className="input" spellCheck={false} placeholder="https://idp.example.com" value={issuer} onChange={(e) => { setIssuer(e.target.value); setLookup({}) }} />
              </Field>
              <Button size="sm" variant="secondary" className="mt-2" disabled={!issuer.trim() || lookup.busy} onClick={() => void findKeys()}>
                {t(`pages:apiArmor.auth.${lookup.busy ? 'lookingUp' : 'lookUp'}`)}
              </Button>
              {lookup.error && <p role="alert" className="mt-1 text-xs text-red-400">{lookup.error}</p>}
              {lookup.found && <p role="status" className="mt-1 text-xs text-green-400 [overflow-wrap:anywhere]">{t('pages:apiArmor.auth.found', { url: lookup.found })}</p>}
            </div>
            <Field label={t('pages:apiArmor.auth.audience')} htmlFor={`${id}-audience`} hint={t('pages:apiArmor.auth.audienceHint')}>
              <input id={`${id}-audience`} type="text" className="input" spellCheck={false} value={audience} onChange={(e) => setAudience(e.target.value)} />
            </Field>
            <Field label={t('pages:apiArmor.auth.algorithm')} htmlFor={`${id}-algorithm`}>
              <select id={`${id}-algorithm`} className="input" value={algorithm} onChange={(e) => setAlgorithm(e.target.value)}>
                <optgroup label={t('pages:apiArmor.auth.withSecret')}>
                  {SECRET_ALGORITHMS.map((value) => <option key={value} value={value}>{algorithmName(value)}</option>)}
                </optgroup>
                <optgroup label={t('pages:apiArmor.auth.withKeys')}>
                  {KEY_ALGORITHMS.map((value) => <option key={value} value={value}>{algorithmName(value)}</option>)}
                </optgroup>
              </select>
            </Field>
            {publicKeys ? (
              <Field label={t('pages:apiArmor.auth.jwksUrl')} htmlFor={`${id}-jwks`} hint={t('pages:apiArmor.auth.jwksHint')}>
                <input id={`${id}-jwks`} type="text" className="input" spellCheck={false} placeholder="https://idp.example.com/.well-known/jwks.json" value={jwksUrl} onChange={(e) => setJwksUrl(e.target.value)} />
              </Field>
            ) : (
              <Field label={t('pages:apiArmor.auth.secretEnv')} htmlFor={`${id}-secret`} hint={t('pages:apiArmor.auth.secretHint')}>
                <input id={`${id}-secret`} type="text" className="input font-mono" spellCheck={false} placeholder="API_ARMOR_JWT_SECRET" value={secretEnv} onChange={(e) => setSecretEnv(e.target.value)} />
              </Field>
            )}
          </div>
          <details open={more}>
            <summary className="cursor-pointer text-sm font-medium">{t('pages:apiArmor.auth.more')}</summary>
            <div className="mt-3 space-y-4">
              <Field label={t('pages:apiArmor.auth.cookie')} htmlFor={`${id}-cookie`} hint={t('pages:apiArmor.auth.cookieHint')}>
                <input id={`${id}-cookie`} type="text" className="input" spellCheck={false} placeholder="access_token" value={cookie} onChange={(e) => setCookie(e.target.value)} />
              </Field>
              <fieldset className="space-y-2">
                <legend className="label">{t('pages:apiArmor.auth.claims')}</legend>
                <p className="text-xs text-muted-foreground">{t('pages:apiArmor.auth.claimsHint')}</p>
                {claims.map((row, i) => (
                  <div key={i} className="flex items-center gap-2">
                    <input type="text" className="input" spellCheck={false} aria-label={t('pages:apiArmor.auth.claim')} placeholder="sub" value={row.claim} onChange={(e) => changeClaim(i, { claim: e.target.value })} />
                    <input type="text" className="input" spellCheck={false} aria-label={t('pages:apiArmor.auth.header')} placeholder="X-User-Id" value={row.header} onChange={(e) => changeClaim(i, { header: e.target.value })} />
                    <IconButton icon={X} aria-label={t('common:actions.remove')} onClick={() => setClaims(claims.filter((_, other) => other !== i))} />
                  </div>
                ))}
                <Button size="sm" variant="ghost" icon={Plus} onClick={() => setClaims([...claims, { claim: '', header: '' }])}>{t('pages:apiArmor.auth.addClaim')}</Button>
              </fieldset>
            </div>
          </details>
        </fieldset>
      )}

      {withKey && (
        <fieldset className="grid gap-4 rounded-lg border border-border p-4 sm:grid-cols-2">
          <legend className="px-1 text-sm font-semibold">{t('pages:apiArmor.auth.types.api_key')}</legend>
          <Field label={t('pages:apiArmor.auth.keyHeader')} htmlFor={`${id}-header`}>
            <input id={`${id}-header`} type="text" className="input" spellCheck={false} value={keyHeader} onChange={(e) => setKeyHeader(e.target.value)} />
          </Field>
          <Field label={t('pages:apiArmor.auth.keyList')} htmlFor={`${id}-list`} hint={keyLists.length === 0 ? t('pages:apiArmor.auth.errors.noLists') : undefined}>
            <select id={`${id}-list`} className="input" value={keyList ?? ''} onChange={(e) => setKeyList(Number(e.target.value) || null)}>
              <option value="">{t('pages:apiArmor.auth.chooseList')}</option>
              {keyLists.map((list) => <option key={list.id} value={list.id}>{list.name} ({list.entries.length})</option>)}
            </select>
          </Field>
        </fieldset>
      )}

      <div>
        <span className="label" id={`${id}-failure`}>{t('pages:apiArmor.auth.onFailure')}</span>
        <SegmentedControl aria-labelledby={`${id}-failure`} options={FAILURES.map((value) => ({ value, label: t(`pages:apiArmor.auth.failure.${value}`) }))} value={onFailure} onChange={setOnFailure} />
        <p className="mt-1 text-xs text-muted-foreground">{t(`pages:apiArmor.auth.failureHint.${onFailure}`)}</p>
      </div>
      <ScopeField label={t('pages:apiArmor.scope.listenersField')} options={base.listeners.filter((l) => isHttp(l) || listeners?.includes(l.id))} value={listeners} onChange={setListeners} none={t('pages:apiArmor.scope.noListeners')} />
      <ScopeField label={t('pages:apiArmor.scope.backendsField')} options={base.backends} value={backends} onChange={setBackends} none={t('pages:apiArmor.scope.noBackends')} hint={t('pages:apiArmor.scope.both')} />
    </FormDialog>
  )
}
