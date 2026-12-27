import { FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import usePemPreview, { PemValue } from '../../hooks/usePemPreview'
import { certificates, getErrorDetail } from '../../services/api'
import { Certificate } from '../../lib/certificates'
import Modal from '../Modal'
import { FormButtons } from '../pageProtect/layout'
import PemFields from './PemFields'

interface Props {
  /** The certificate to change, or without one a new certificate. */
  editing?: Certificate
  /** Only replace the certificate and key of `editing`. */
  filesOnly?: boolean
  onClose: () => void
  onSaved: () => Promise<void>
}

const KINDS = [
  { value: 'server', label: 'pages:certificates.modal.kindServer' },
  { value: 'client', label: 'pages:certificates.modal.kindClient' },
  { value: 'ca', label: 'pages:certificates.modal.kindCa' },
]

export default function CustomCertificateDialog({ editing, filesOnly, onClose, onSaved }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [pem, setPem] = useState<PemValue>({ fullchain: '', key: '' })
  // Follows the certificate until something else is typed.
  const [ownName, setOwnName] = useState(editing?.name ?? null)
  const [kind, setKind] = useState(editing?.kind || 'server')
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const { preview, problem } = usePemPreview(pem)
  const id = useId()

  const isCa = kind === 'ca'
  // It also names a folder on the server, so no slashes.
  const name = ownName ?? preview?.names[0]?.replace(/[/\\]+/g, '-') ?? ''

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (saving) return
    const fullchain = pem.fullchain.trim()
    const key = isCa ? '' : pem.key.trim()
    // When editing, both can stay as they are, but not one of them.
    if ((!editing || filesOnly || fullchain || key) && (!fullchain || (!isCa && !key))) {
      setError(t(isCa ? 'pages:certificates.errors.caRequired' : 'pages:certificates.errors.bothRequired'))
      return
    }
    setError('')
    setSaving(true)
    const files = fullchain ? { fullchain, key } : {}
    try {
      if (editing && filesOnly) await certificates.upload(editing.id, { fullchain, key })
      else if (editing) await certificates.update(editing.id, { name: name.trim(), kind, ...files })
      else await certificates.create({ name: name.trim(), kind, provider: 'custom', ...files })
      await onSaved()
    } catch (err) {
      setError(getErrorDetail(err, t('pages:certificates.errors.failedToSave')))
      setSaving(false)
    }
  }

  const title = !editing
    ? t('pages:certificates.modal.addCustomTitle')
    : filesOnly ? t('pages:certificates.files.replaceTitle', { name: editing.name }) : t('pages:certificates.modal.editTitle')

  const details = (
    <div className="grid gap-4 sm:grid-cols-2">
      <div>
        <label className="label" htmlFor={`${id}-name`}>{t('pages:certificates.modal.name')}</label>
        <input id={`${id}-name`} className="input" required value={name} onChange={(e) => setOwnName(e.target.value)} />
      </div>
      <div>
        <label className="label" htmlFor={`${id}-kind`}>{t('pages:certificates.files.usedFor')}</label>
        <select id={`${id}-kind`} className="input" value={kind} onChange={(e) => setKind(e.target.value)}>
          {KINDS.map((k) => <option key={k.value} value={k.value}>{t(k.label)}</option>)}
        </select>
        {!isCa && preview?.is_ca && !pem.key.trim() && (
          <button type="button" className="mt-1 text-xs text-primary hover:underline" onClick={() => setKind('ca')}>
            {t('pages:certificates.files.useAsCa')}
          </button>
        )}
      </div>
    </div>
  )

  return (
    <Modal open onClose={onClose} title={title}>
      <form onSubmit={submit} className="space-y-5">
        {editing && !filesOnly && (
          <>
            {details}
            <p className="border-t border-border pt-4 text-sm text-muted-foreground">{t('pages:certificates.files.keepHint')}</p>
          </>
        )}
        <PemFields kind={kind} value={pem} onChange={setPem} preview={preview} problem={problem} />
        {!editing && details}
        {error && <p role="alert" className="text-sm text-red-400">{error}</p>}
        <FormButtons saving={saving} disabled={false} onCancel={onClose} />
      </form>
    </Modal>
  )
}
