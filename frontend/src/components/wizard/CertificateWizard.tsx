import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  alreadyCovered, CERT_METHODS, certificateSteps, defaultListenerId, httpsListeners,
  loadCertificateExisting, validateCertificateInput, wizardDnsProviders,
} from '../../wizards/certificate'
import DnsAccountForm from '../DnsAccountForm'
import type { CertificateExisting, CertificateInput, CertMethod } from '../../wizards/certificate'
import Wizard, { ChoiceGroup } from './Wizard'

export default function CertificateWizard({ onClose, onDone }: { onClose: () => void; onDone?: () => void }) {
  const { t } = useTranslation('pages')
  const [existing, setExisting] = useState<CertificateExisting>({ certs: [], listeners: [] })
  const [method, setMethod] = useState<CertMethod>('http')
  const [domain, setDomain] = useState('')
  const [wildcard, setWildcard] = useState(false)
  const [email, setEmail] = useState('')
  const [dnsProvider, setDnsProvider] = useState('')
  const [dnsAccountId, setDnsAccountId] = useState<number | null>(null)
  const [addingAccount, setAddingAccount] = useState(false)
  const [dnsCredentials, setDnsCredentials] = useState<Record<string, string>>({})
  const [fullchain, setFullchain] = useState('')
  const [key, setKey] = useState('')
  const [listenerId, setListenerId] = useState<number | null>(null)

  useEffect(() => {
    loadCertificateExisting().then((data) => {
      setExisting(data)
      setListenerId(defaultListenerId(data.listeners))
    }).catch(() => undefined)
  }, [])

  const input: CertificateInput = {
    method, domain, wildcard: method === 'dns' && wildcard, email, dnsProvider, dnsAccountId, dnsCredentials, fullchain, key, listenerId,
  }
  const errorText = () => {
    const err = validateCertificateInput(input, existing)
    return err ? t(`pages:wizards.certificate.errors.${err.code}`, { field: err.field }) : null
  }
  const providers = wizardDnsProviders(existing.dnsMeta, existing.dnsAccounts)
  const providerAccounts = (existing.dnsAccounts || []).filter((a) => a.provider === dnsProvider)
  const covered = domain ? alreadyCovered(input, existing.certs) : undefined
  const tlsListeners = httpsListeners(existing.listeners)

  return (
    <Wizard
      title={t('pages:wizards.certificate.title')}
      applyComment="Certificate wizard"
      onClose={onClose}
      onDone={onDone}
      reviewNote={covered ? (
        <p className="text-sm text-amber-400">{t('pages:wizards.certificate.covered', { name: covered.name })}</p>
      ) : undefined}
      pages={[
        {
          key: 'method',
          title: t('pages:wizards.certificate.methodTitle'),
          render: () => (
            <div className="space-y-4">
              <div>
                <label className="label" htmlFor="cert-domain">{t('pages:wizards.certificate.domain')}</label>
                <input id="cert-domain" className="input" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="www.example.com" />
              </div>
              <ChoiceGroup
                name="cert-method"
                value={method}
                onChange={setMethod}
                options={CERT_METHODS.map((value) => ({
                  value,
                  label: t(`pages:wizards.certificate.methods.${value}`),
                  description: t(`pages:wizards.certificate.methodHelp.${value}`),
                }))}
              />
            </div>
          ),
        },
        {
          key: 'details',
          title: t('pages:wizards.certificate.detailsTitle'),
          validate: errorText,
          render: () => (
            <div className="space-y-4">
              {method !== 'upload' && (
                <div>
                  <label className="label" htmlFor="cert-email">{t('pages:wizards.certificate.email')}</label>
                  <input id="cert-email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
                  <p className="text-xs text-muted-foreground mt-1">{t('pages:wizards.certificate.emailHelp')}</p>
                </div>
              )}
              {method === 'http' && <p className="text-sm text-muted-foreground">{t('pages:wizards.certificate.httpNote')}</p>}
              {method === 'dns' && (
                <>
                  <label className="flex items-center gap-2 text-sm">
                    <input type="checkbox" checked={wildcard} onChange={(e) => setWildcard(e.target.checked)} />
                    {t('pages:wizards.certificate.wildcard')}
                  </label>
                  <div>
                    <label className="label" htmlFor="cert-dns">{t('pages:wizards.certificate.dnsProvider')}</label>
                    <select
                      id="cert-dns"
                      className="input"
                      value={dnsProvider}
                      onChange={(e) => { setDnsProvider(e.target.value); setDnsAccountId(null); setDnsCredentials({}); setAddingAccount(false) }}
                    >
                      <option value="">{t('pages:wizards.certificate.chooseProvider')}</option>
                      {providers.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
                    </select>
                    <p className="text-xs text-muted-foreground mt-1">{t('pages:wizards.certificate.customProviderNote')}</p>
                  </div>
                  {dnsProvider && (
                    <div>
                      <label className="label" htmlFor="cert-dns-account">{t('pages:wizards.certificate.dnsAccount')}</label>
                      <select
                        id="cert-dns-account"
                        className="input"
                        value={dnsAccountId ?? ''}
                        onChange={(e) => setDnsAccountId(e.target.value ? Number(e.target.value) : null)}
                      >
                        <option value="">{t('pages:wizards.certificate.chooseAccount')}</option>
                        {providerAccounts.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
                      </select>
                      <button type="button" className="text-primary hover:underline mt-1" onClick={() => setAddingAccount(true)}>
                        {t('pages:wizards.certificate.addAccount')}
                      </button>
                    </div>
                  )}
                  {addingAccount && existing.dnsMeta && (
                    <DnsAccountForm
                      providers={existing.dnsMeta.providers}
                      client={existing.dnsMeta.client as 'acme.sh' | 'certbot'}
                      initialProvider={dnsProvider}
                      onSaved={(account) => {
                        setExisting((prev) => ({ ...prev, dnsAccounts: [...(prev.dnsAccounts || []), account] }))
                        setDnsAccountId(account.id)
                        setDnsProvider(account.provider)
                        setAddingAccount(false)
                      }}
                      onCancel={() => setAddingAccount(false)}
                    />
                  )}
                  {dnsProvider && !dnsAccountId && (
                    <p className="text-xs text-muted-foreground">{t('pages:wizards.certificate.accountHint')}</p>
                  )}
                </>
              )}
              {method === 'upload' && (
                <>
                  <div>
                    <label className="label" htmlFor="cert-fullchain">{t('pages:wizards.certificate.fullchain')}</label>
                    <textarea id="cert-fullchain" className="input font-mono text-xs" rows={6} value={fullchain} onChange={(e) => setFullchain(e.target.value)} placeholder="-----BEGIN CERTIFICATE-----" />
                  </div>
                  <div>
                    <label className="label" htmlFor="cert-key">{t('pages:wizards.certificate.key')}</label>
                    <textarea id="cert-key" className="input font-mono text-xs" rows={4} value={key} onChange={(e) => setKey(e.target.value)} placeholder="-----BEGIN PRIVATE KEY-----" />
                  </div>
                </>
              )}
            </div>
          ),
        },
        {
          key: 'attach',
          title: t('pages:wizards.certificate.attachTitle'),
          render: () => (
            <div className="space-y-2">
              <label className="label" htmlFor="cert-listener">{t('pages:wizards.certificate.attachListener')}</label>
              <select
                id="cert-listener"
                className="input"
                value={listenerId ?? ''}
                onChange={(e) => setListenerId(e.target.value ? Number(e.target.value) : null)}
              >
                <option value="">{t('pages:wizards.certificate.noAttach')}</option>
                {tlsListeners.map((l) => <option key={l.id} value={l.id}>{l.name} (:{l.bind_port})</option>)}
              </select>
              {tlsListeners.length === 0 && (
                <p className="text-xs text-muted-foreground">{t('pages:wizards.certificate.noHttpsListener')}</p>
              )}
            </div>
          ),
        },
      ]}
      buildSteps={async () => certificateSteps(input, await loadCertificateExisting())}
    />
  )
}
