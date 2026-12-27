import { FormEvent, useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { certificates, getErrorDetail } from '../../services/api'
import { Certificate, coveredByWildcard, splitNames } from '../../lib/certificates'
import { addHosts, canHaveWww, collapseHosts, expandHosts, normalizeHost, parseHosts } from '../../lib/routingRules'
import DnsAccountForm, { DnsProviderMeta } from '../DnsAccountForm'
import InfoTooltip from '../InfoTooltip'
import HostInput from '../loadBalancing/HostInput'
import Modal from '../Modal'
import { FormButtons } from '../pageProtect/layout'
import { Button } from '../ui'
import { ChoiceGroup } from '../wizard/Wizard'

export interface AcmeOptions {
  cas: { id: string; name: string; url: string; help?: string | null }[]
  default_id?: string | null
  default_name?: string | null
}

export interface DnsAccount {
  id: number
  name: string
  provider: string
}

interface Props {
  /** The certificate to change, or without one a new certificate. */
  editing?: Certificate
  ca: AcmeOptions
  dnsMeta: { client: 'acme.sh' | 'certbot'; providers: DnsProviderMeta[] }
  accounts: DnsAccount[]
  onAccountAdded: (account: DnsAccount) => void
  onClose: () => void
  /** Gets the id of a new certificate, which is still to be issued. */
  onSaved: (createdId?: number) => Promise<void>
}

const OTHER_CA = '__custom__'
const KEY_TYPES = [
  { value: 'ecdsa-p384', label: 'ECDSA P-384' },
  { value: 'ecdsa-p256', label: 'ECDSA P-256' },
  { value: 'ecdsa-p521', label: 'ECDSA P-521' },
  { value: 'rsa-4096', label: 'RSA 4096' },
  { value: 'rsa-3072', label: 'RSA 3072' },
  { value: 'rsa-2048', label: 'RSA 2048' },
  { value: 'rsa-8192', label: 'RSA 8192' },
]

export default function AcmeCertificateDialog({ editing, ca, dnsMeta, accounts, onAccountAdded, onClose, onSaved }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [domain, setDomain] = useState(editing?.domain ?? '')
  const [wildcard, setWildcard] = useState(editing?.is_wildcard ?? false)
  const [extras, setExtras] = useState(() => collapseHosts(splitNames(editing?.extra_domains)))
  const [draft, setDraft] = useState('')
  // Follows the domain until something else is typed.
  const [ownName, setOwnName] = useState(editing?.name ?? null)
  const [challenge, setChallenge] = useState(editing?.acme_challenge === 'dns' ? 'dns' : 'http')
  const [accountId, setAccountId] = useState(editing ? editing.dns_account_id ?? null : accounts.length === 1 ? accounts[0].id : null)
  const [autoRenew, setAutoRenew] = useState(editing?.auto_renew ?? true)
  const [caId, setCaId] = useState(/^https?:/.test(editing?.acme_ca ?? '') ? OTHER_CA : editing?.acme_ca ?? '')
  const [caUrl, setCaUrl] = useState(caId === OTHER_CA ? editing?.acme_ca ?? '' : '')
  const [email, setEmail] = useState(editing?.email ?? '')
  const [chosenKeyType, setKeyType] = useState(editing?.key_type ?? 'ecdsa-p384')
  const [advanced, setAdvanced] = useState(!!(caId || email || chosenKeyType !== 'ecdsa-p384'))
  const [addingAccount, setAddingAccount] = useState(false)
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const domainRef = useRef<HTMLInputElement>(null)
  const id = useId()

  // Ready to type at once.
  useEffect(() => { if (!editing) domainRef.current?.focus() }, [editing])

  const needsDns = wildcard || domain.trim().startsWith('*.')
  const byDns = needsDns || challenge === 'dns'
  const name = ownName ?? domain
  const usedCa = ca.cas.find((c) => c.id === (caId || ca.default_id))
  const noP521 = usedCa?.url.includes('letsencrypt.org') ?? false
  const keyType = noP521 && chosenKeyType === 'ecdsa-p521' ? 'ecdsa-p384' : chosenKeyType
  // From before there were accounts: the credentials belong to this certificate alone.
  const ownCredentials = !!editing?.dns_credentials_set && !editing.dns_account_id
  const providerName = (provider?: string | null) => dnsMeta.providers.find((p) => p.id === provider)?.name ?? provider ?? ''
  const www = `www.${domain}`
  const offersWww = !wildcard && normalizeHost(domain) === domain && canHaveWww(domain) && !expandHosts(extras).includes(www)

  /** The domain without what a pasted URL adds. *.example.com is the wildcard of example.com. */
  const tidyDomain = () => {
    if (editing && domain === editing.domain) return { domain, wildcard }
    const host = normalizeHost(domain.trim())
    if (!host) return null
    const tidy = host.startsWith('*.') ? { domain: host.slice(2), wildcard: true } : { domain: host, wildcard }
    setDomain(tidy.domain)
    setWildcard(tidy.wildcard)
    return tidy
  }

  const showInvalid = (parts: string[]) => {
    setError(parts.length > 0 ? t('pages:listeners.rules.errors.notAHost', { value: parts.join(' ') }) : '')
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (saving) return
    const names = tidyDomain()
    if (!names) {
      setError(t('pages:listeners.rules.errors.notAHost', { value: domain.trim() }))
      domainRef.current?.focus()
      return
    }
    // Also what was typed without Enter.
    const typed = parseHosts(draft)
    const entries = addHosts(extras, typed.hosts, false)
    setExtras(entries)
    setDraft(typed.invalid.join(' '))
    showInvalid(typed.invalid)
    if (typed.invalid.length > 0) return
    const more = expandHosts(entries).filter((host) => host !== names.domain && !(names.wildcard && coveredByWildcard(host, names.domain)))
    if (more.some((host) => host.startsWith('*.'))) {
      setError(t('pages:certificates.errors.extraWildcard'))
      return
    }
    const dnsNeeded = names.wildcard || byDns
    if (dnsNeeded && !accountId && !ownCredentials) {
      setError(t('pages:certificates.errors.dnsAccountRequired'))
      return
    }

    setError('')
    setSaving(true)
    const payload = {
      name: (ownName ?? names.domain).trim(),
      provider: 'letsencrypt',
      domain: names.domain,
      extra_domains: more.join(', '),
      is_wildcard: names.wildcard,
      acme_challenge: dnsNeeded ? 'dns' : 'http',
      auto_renew: autoRenew,
      acme_ca: (caId === OTHER_CA ? caUrl.trim() : caId) || null,
      email: email.trim() || null,
      key_type: keyType,
      ...(dnsNeeded && accountId ? { dns_account_id: accountId } : {}),
    }
    try {
      const res = editing ? await certificates.update(editing.id, payload) : await certificates.create(payload)
      await onSaved(editing ? undefined : res.data?.id)
    } catch (err) {
      setError(getErrorDetail(err, t('pages:certificates.errors.failedToSave')))
      setSaving(false)
    }
  }

  if (addingAccount) {
    return (
      <Modal open onClose={() => setAddingAccount(false)} title={t('pages:certificates.modal.addDnsAccountTitle')}>
        <DnsAccountForm
          providers={dnsMeta.providers}
          client={dnsMeta.client}
          initialProvider={editing?.dns_provider ?? ''}
          onCancel={() => setAddingAccount(false)}
          onSaved={(account) => {
            onAccountAdded(account)
            setAccountId(account.id)
            setAddingAccount(false)
            setError('')
          }}
        />
      </Modal>
    )
  }

  return (
    <Modal open onClose={onClose} title={t(editing ? 'pages:certificates.modal.editTitle' : 'pages:certificates.modal.addTitle')}>
      <form onSubmit={submit} className="space-y-5">
        <div>
          <label className="label" htmlFor={`${id}-domain`}>{t('pages:certificates.modal.domain')}</label>
          <input
            id={`${id}-domain`}
            ref={domainRef}
            className="input"
            required
            autoCapitalize="off"
            autoComplete="off"
            spellCheck={false}
            placeholder="example.com"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
            onBlur={tidyDomain}
          />
          <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <label className="flex items-center gap-2">
              <input type="checkbox" checked={wildcard} onChange={(e) => setWildcard(e.target.checked)} />
              {t('pages:certificates.modal.allSubdomains', { domain: domain.trim().replace(/^\*\./, '') || 'example.com' })}
            </label>
          </div>
        </div>

        <div>
          <label className="label" htmlFor={`${id}-extras`}>{t('pages:certificates.modal.extraNames')}</label>
          <HostInput
            id={`${id}-extras`}
            entries={extras}
            onChange={setExtras}
            draft={draft}
            onDraftChange={setDraft}
            onInvalid={showInvalid}
            placeholder={t('pages:certificates.modal.extraNamesPlaceholder')}
            autoWww={false}
            aria-describedby={`${id}-extras-help`}
          />
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
            <span id={`${id}-extras-help`}>{t('pages:certificates.modal.extraNamesHelp')}</span>
            {offersWww && (
              <button type="button" className="inline-flex items-center gap-1 text-primary hover:underline" onClick={() => setExtras(addHosts(extras, [www], false))}>
                <Plus className="h-3 w-3" /> {www}
              </button>
            )}
          </div>
        </div>

        <fieldset className="space-y-2">
          <legend className="label">{t('pages:certificates.modal.proof')}</legend>
          {needsDns ? (
            <p className="text-sm text-muted-foreground">{t('pages:certificates.modal.wildcardNeedsDns')}</p>
          ) : (
            <ChoiceGroup
              name={`${id}-challenge`}
              value={challenge}
              onChange={setChallenge}
              options={[
                { value: 'http', label: t('pages:certificates.modal.byHttp'), description: t('pages:certificates.modal.byHttpHelp') },
                { value: 'dns', label: t('pages:certificates.modal.byDns'), description: t('pages:certificates.modal.byDnsHelp') },
              ]}
            />
          )}
          {byDns && (
            <div>
              <label className="label" htmlFor={`${id}-account`}>{t('pages:certificates.modal.dnsAccountLabel')}</label>
              <div className="flex items-center gap-2">
                <select
                  id={`${id}-account`}
                  className="input"
                  value={accountId ?? ''}
                  onChange={(e) => setAccountId(e.target.value ? Number(e.target.value) : null)}
                >
                  <option value="">
                    {ownCredentials
                      ? t('pages:certificates.modal.ownCredentials', { provider: providerName(editing?.dns_provider) })
                      : t('pages:certificates.modal.dnsAccountSelect')}
                  </option>
                  {accounts.map((a) => <option key={a.id} value={a.id}>{a.name} ({providerName(a.provider)})</option>)}
                </select>
                <Button type="button" variant="secondary" className="shrink-0" onClick={() => setAddingAccount(true)}>
                  {t('pages:certificates.modal.addDnsAccount')}
                </Button>
              </div>
            </div>
          )}
        </fieldset>

        <div>
          <label className="label" htmlFor={`${id}-name`}>{t('pages:certificates.modal.name')}</label>
          <input id={`${id}-name`} className="input" required value={name} onChange={(e) => setOwnName(e.target.value)} />
        </div>

        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={autoRenew} onChange={(e) => setAutoRenew(e.target.checked)} />
          {t('pages:certificates.modal.renewAutomatically')}
        </label>

        <details open={advanced} onToggle={(e) => setAdvanced(e.currentTarget.open)} className="rounded-lg border border-border px-4 py-3">
          <summary className="cursor-pointer text-sm font-medium">{t('pages:certificates.modal.advanced')}</summary>
          <div className="mt-3 grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label className="label" htmlFor={`${id}-ca`}>{t('pages:certificates.modal.acmeCa')}</label>
              <select id={`${id}-ca`} className="input" value={caId} onChange={(e) => setCaId(e.target.value)}>
                <option value="">
                  {ca.default_name ? t('pages:certificates.modal.acmeCaDefaultNamed', { name: ca.default_name }) : t('pages:certificates.modal.acmeCaDefault')}
                </option>
                {caId && caId !== OTHER_CA && !ca.cas.some((c) => c.id === caId) && <option value={caId}>{caId}</option>}
                {ca.cas.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
                <option value={OTHER_CA}>{t('pages:certificates.modal.acmeCaOther')}</option>
              </select>
              {caId !== OTHER_CA && usedCa?.help && <p className="mt-1 text-xs text-muted-foreground">{usedCa.help}</p>}
              {caId === OTHER_CA && (
                <input
                  className="input mt-2"
                  type="url"
                  required
                  aria-label={t('pages:certificates.modal.acmeCaCustomHelp')}
                  placeholder="https://acme.example.com/directory"
                  value={caUrl}
                  onChange={(e) => setCaUrl(e.target.value)}
                />
              )}
            </div>
            <div>
              <div className="flex items-center gap-1.5">
                <label className="label" htmlFor={`${id}-email`}>{t('pages:certificates.modal.emailAddress')}</label>
                <InfoTooltip content={t('pages:certificates.tooltips.email')} />
              </div>
              <input
                id={`${id}-email`}
                type="email"
                className="input"
                placeholder={t('pages:certificates.modal.emailPlaceholder')}
                value={email}
                onChange={(e) => setEmail(e.target.value)}
              />
            </div>
            <div>
              <label className="label" htmlFor={`${id}-key-type`}>{t('pages:certificates.modal.keyType')}</label>
              <select id={`${id}-key-type`} className="input" value={keyType} onChange={(e) => setKeyType(e.target.value)}>
                {KEY_TYPES
                  .filter((o) => !noP521 || o.value !== 'ecdsa-p521')
                  .filter((o) => o.value !== 'ecdsa-p256' || keyType === 'ecdsa-p256')
                  .map((o) => (
                    <option key={o.value} value={o.value}>
                      {o.value === 'ecdsa-p256' ? t('pages:certificates.modal.retiredKeyType', { name: o.label }) : o.label}
                    </option>
                  ))}
              </select>
            </div>
          </div>
        </details>

        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        <FormButtons saving={saving} disabled={false} onCancel={onClose} />
      </form>
    </Modal>
  )
}
