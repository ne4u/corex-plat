import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import {
  baselineOf, CIPHER_BASELINES, CIPHER_GROUPS, CipherBaseline, cipherNames, CipherSuite, GROUP_NAMES, isBaseline, isValidCipherList, listOf,
  onlyTls13, readCiphers, TLS_VERSIONS,
} from '../../lib/ciphers'
import FormDialog from '../FormDialog'
import { Field, Toggle } from '../pageProtect/formFields'
import { SegmentedControl } from '../ui'
import { ChoiceGroup } from '../wizard/Wizard'
import CipherRating from './CipherRating'

interface Props {
  suite?: CipherSuite
  onSave: (data: Omit<CipherSuite, 'id'>) => Promise<unknown>
  onClose: () => void
}

export default function CipherDialog({ suite, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [name, setName] = useState(suite?.name ?? '')
  const [baseline, setBaseline] = useState<CipherBaseline>(suite ? (isBaseline(suite.baseline) ? suite.baseline : 'custom') : 'modern')
  const [ciphers, setCiphers] = useState(suite ? listOf(suite) : CIPHER_BASELINES.modern)
  const [minTls, setMinTls] = useState(suite?.min_tls_version === 'TLSv1' ? 'TLSv1.0' : suite?.min_tls_version ?? 'TLSv1.2')
  const [quantumSafe, setQuantumSafe] = useState(suite?.quantum_safe ?? true)

  const list = ciphers.trim()
  const { expression, supported } = readCiphers(list)
  const settings = { baseline, ciphers: list, min_tls_version: minTls, quantum_safe: quantumSafe }
  const own = onlyTls13(settings)

  const chooseBaseline = (next: CipherBaseline) => {
    setBaseline(next)
    if (next !== 'custom') setCiphers(CIPHER_BASELINES[next])
  }
  const changeCiphers = (next: string) => {
    setCiphers(next)
    // What is no longer the list of a standard must not carry its name.
    setBaseline(baselineOf(next))
  }
  const toggle = (cipher: string, on: boolean) => {
    const others = cipherNames(list).filter((one) => one !== cipher)
    changeCiphers((on ? [...others, cipher] : others).join(':'))
  }

  const read = () => {
    if (!name.trim()) return t('ciphers.modal.nameMissing')
    if (!isValidCipherList(list)) return t('ciphers.modal.ciphersInvalid')
    // Angie rejects the whole configuration if it supports none of them.
    const usable = !!list && (expression || supported.length > 0)
    if (!usable && !own) return t('ciphers.modal.ciphersMissing')
    return { name: name.trim(), ...settings, ciphers: usable ? list : '' }
  }

  return (
    <FormDialog title={t(suite ? 'ciphers.modal.editTitle' : 'ciphers.modal.addTitle')} read={read} onSave={onSave} onClose={onClose}>
      <Field label={t('ciphers.modal.name')}>{(field) => <input id={field} type="text" className="input" value={name} onChange={(e) => setName(e.target.value)} />}</Field>

      <div>
        <span className="label" id={`${id}-versions`}>{t('ciphers.modal.minTls')}</span>
        <SegmentedControl
          aria-labelledby={`${id}-versions`}
          options={TLS_VERSIONS.map((value) => ({ value, label: value.replace('TLSv', '') }))}
          value={minTls}
          onChange={setMinTls}
        />
        <p className="mt-1 text-xs text-muted-foreground">{t(minTls < 'TLSv1.2' ? 'ciphers.modal.oldTls' : 'ciphers.modal.minTlsHelp')}</p>
      </div>

      {own ? <p className="text-sm text-muted-foreground">{t('ciphers.modal.onlyTls13')}</p> : (
        <>
          <div>
            <span className="label" id={`${id}-baseline`}>{t('ciphers.modal.baseline')}</span>
            <ChoiceGroup
              name={`${id}-baseline`}
              aria-labelledby={`${id}-baseline`}
              value={baseline}
              onChange={chooseBaseline}
              options={(Object.keys(CIPHER_BASELINES) as CipherBaseline[]).map((value) => ({
                value, label: t(`ciphers.baselines.${value}.label`), description: t(`ciphers.baselines.${value}.help`),
              }))}
            />
          </div>
          <details open={baseline === 'custom'} className="rounded-lg border border-border">
            <summary className="cursor-pointer px-4 py-2.5 text-sm font-medium">
              {expression && list ? t('ciphers.showExpression') : t('ciphers.showCiphers', { count: supported.length })}
            </summary>
            <div className="space-y-4 border-t border-border p-4">
              {expression && list ? <p className="text-xs text-muted-foreground">{t('ciphers.modal.expressionNote')}</p> : (
                <>
                  <p className="text-xs text-muted-foreground">{t('ciphers.modal.certificateNote')}</p>
                  {GROUP_NAMES.map((group) => (
                    <fieldset key={group}>
                      <legend className="text-sm font-medium">{t(`ciphers.groups.${group}.label`)}</legend>
                      <p className="mb-2 text-xs text-muted-foreground">{t(`ciphers.groups.${group}.help`)}</p>
                      <div className="grid gap-x-6 gap-y-1.5 sm:grid-cols-2">
                        {CIPHER_GROUPS[group].map((cipher) => (
                          <label key={cipher} className="flex items-center gap-2">
                            <input type="checkbox" checked={supported.includes(cipher)} onChange={(e) => toggle(cipher, e.target.checked)} />
                            <span dir="ltr" className="font-mono text-xs [overflow-wrap:anywhere]">{cipher}</span>
                          </label>
                        ))}
                      </div>
                    </fieldset>
                  ))}
                </>
              )}
              <Field label={t('ciphers.modal.ciphers')} help={t('ciphers.modal.ciphersHint')}>
                {(field) => <textarea id={field} className="input font-mono text-xs" dir="ltr" rows={4} spellCheck={false} value={ciphers} onChange={(e) => changeCiphers(e.target.value)} />}
              </Field>
            </div>
          </details>
        </>
      )}

      <Toggle label={t('ciphers.modal.quantumSafe')} help={t('ciphers.modal.quantumSafeHelp')} checked={quantumSafe} onChange={setQuantumSafe} />
      <div className="rounded-lg bg-background p-4" role="status">
        <p className="label">{t('ciphers.tableHeaders.security')}</p>
        <CipherRating suite={settings} />
      </div>
    </FormDialog>
  )
}
