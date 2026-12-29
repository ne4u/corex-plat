import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CIPHER_BASELINES, CipherBaseline, CipherSuite, isBaseline, isValidCipherList, TLS_VERSIONS } from '../../lib/ciphers'
import FormDialog from '../FormDialog'
import { Field, Fields, Toggle } from '../pageProtect/formFields'

interface Props {
  suite?: CipherSuite
  onSave: (data: Omit<CipherSuite, 'id'>) => Promise<unknown>
  onClose: () => void
}

export default function CipherDialog({ suite, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const [name, setName] = useState(suite?.name ?? '')
  const [baseline, setBaseline] = useState<CipherBaseline>(suite ? (isBaseline(suite.baseline) ? suite.baseline : 'custom') : 'modern')
  const [ciphers, setCiphers] = useState(suite ? suite.ciphers ?? '' : CIPHER_BASELINES.modern)
  const [minTls, setMinTls] = useState(suite?.min_tls_version ?? 'TLSv1.2')
  const [quantumSafe, setQuantumSafe] = useState(suite?.quantum_safe ?? true)

  const chooseBaseline = (next: CipherBaseline) => {
    setBaseline(next)
    if (next !== 'custom') setCiphers(CIPHER_BASELINES[next])
  }
  const typeCiphers = (list: string) => {
    setCiphers(list)
    // What is no longer the list of a standard must not carry its name.
    setBaseline(list.trim() && list.trim() === CIPHER_BASELINES[baseline] ? baseline : 'custom')
  }

  const read = () => {
    if (!name.trim()) return t('ciphers.modal.nameMissing')
    if (!isValidCipherList(ciphers.trim())) return t('ciphers.modal.ciphersInvalid')
    return { name: name.trim(), baseline, ciphers: ciphers.trim(), min_tls_version: minTls, quantum_safe: quantumSafe }
  }

  return (
    <FormDialog title={t(suite ? 'ciphers.modal.editTitle' : 'ciphers.modal.addTitle')} read={read} onSave={onSave} onClose={onClose}>
      <Field label={t('ciphers.modal.name')}>{(id) => <input id={id} className="input" value={name} onChange={(e) => setName(e.target.value)} />}</Field>
      <Fields>
        <Field label={t('ciphers.modal.baseline')} help={t(`ciphers.baselines.${baseline}.help`)}>
          {(id) => (
            <select id={id} className="input" value={baseline} onChange={(e) => chooseBaseline(e.target.value as CipherBaseline)}>
              {(Object.keys(CIPHER_BASELINES) as CipherBaseline[]).map((one) => <option key={one} value={one}>{t(`ciphers.baselines.${one}.label`)}</option>)}
            </select>
          )}
        </Field>
        <Field label={t('ciphers.modal.minTls')} help={minTls < 'TLSv1.2' ? t('ciphers.modal.oldTls') : t('ciphers.modal.minTlsHelp')}>
          {(id) => (
            <select id={id} className="input" value={minTls} onChange={(e) => setMinTls(e.target.value)}>
              {TLS_VERSIONS.map((one) => <option key={one} value={one}>{one.replace('TLSv', 'TLS ')}</option>)}
            </select>
          )}
        </Field>
      </Fields>
      <Field label={t('ciphers.modal.ciphers')} help={t('ciphers.modal.ciphersHint')}>
        {(id) => <textarea id={id} className="input font-mono text-xs" dir="ltr" rows={5} spellCheck={false} value={ciphers} onChange={(e) => typeCiphers(e.target.value)} />}
      </Field>
      <Toggle label={t('ciphers.modal.quantumSafe')} help={t('ciphers.modal.quantumSafeHelp')} checked={quantumSafe} onChange={setQuantumSafe} />
    </FormDialog>
  )
}
