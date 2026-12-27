import { ChangeEvent, ClipboardEvent, DragEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, CheckCircle, FileUp, XCircle } from 'lucide-react'
import type { PemPreview, PemValue } from '../../hooks/usePemPreview'
import { splitPem } from '../../lib/certificates'
import { cn } from '../../lib/utils'
import { Button } from '../ui'
import ExpiryText from './ExpiryText'

interface Props {
  kind: string
  value: PemValue
  onChange: (value: PemValue) => void
  preview: PemPreview | null
  problem: string
}

const MAX_FILE_SIZE = 1024 * 1024

/** A certificate and its key, pasted or from files in any order. */
export default function PemFields({ kind, value, onChange, preview, problem }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [dragging, setDragging] = useState(false)
  const [skipped, setSkipped] = useState<string[]>([])
  const id = useId()
  const isCa = kind === 'ca'

  const readFiles = async (files: File[]) => {
    // Certificate, key and intermediates may come one after the other.
    const parts = value.fullchain.trim() ? [value.fullchain.trim()] : []
    let key = value.key
    const useless: string[] = []
    for (const file of files) {
      const found = file.size <= MAX_FILE_SIZE ? splitPem(await file.text()) : { certificates: '', key: '' }
      if (found.certificates && !parts.includes(found.certificates)) parts.push(found.certificates)
      if (found.key) key = found.key
      if (!found.certificates && !found.key) useless.push(file.name)
    }
    setSkipped(useless)
    onChange({ fullchain: parts.join('\n'), key })
  }

  const onDrop = (e: DragEvent) => {
    e.preventDefault()
    setDragging(false)
    void readFiles([...e.dataTransfer.files])
  }

  const onChoose = (e: ChangeEvent<HTMLInputElement>) => {
    const files = [...(e.target.files ?? [])]
    e.target.value = '' // So that the same file can be chosen again.
    void readFiles(files)
  }

  // A file with both often gets pasted as a whole.
  const onPaste = (e: ClipboardEvent) => {
    const found = splitPem(e.clipboardData.getData('text'))
    if (!found.certificates || !found.key) return
    e.preventDefault()
    onChange({ fullchain: found.certificates, key: found.key })
  }

  const textarea = (field: keyof PemValue, label: string, rows: number, help?: string) => (
    <div>
      <label className="label" htmlFor={`${id}-${field}`}>{label}</label>
      <textarea
        id={`${id}-${field}`}
        className="input font-mono text-xs"
        rows={rows}
        spellCheck={false}
        autoComplete="off"
        placeholder={field === 'key' ? '-----BEGIN PRIVATE KEY-----' : '-----BEGIN CERTIFICATE-----'}
        aria-describedby={help ? `${id}-${field}-help` : undefined}
        value={value[field]}
        onChange={(e) => onChange({ ...value, [field]: e.target.value })}
        onPaste={onPaste}
      />
      {help && <p id={`${id}-${field}-help`} className="mt-1 text-xs text-muted-foreground">{help}</p>}
    </div>
  )

  return (
    <div className="space-y-4">
      <div
        onDragOver={(e) => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={onDrop}
        className={cn('flex flex-wrap items-center gap-3 rounded-lg border border-dashed p-4 text-sm', dragging ? 'border-primary bg-primary/10' : 'border-subtle')}
      >
        <Button type="button" variant="secondary" icon={FileUp} onClick={() => document.getElementById(`${id}-files`)?.click()}>
          {t('pages:certificates.files.choose')}
        </Button>
        <input id={`${id}-files`} type="file" multiple className="hidden" aria-label={t('pages:certificates.files.choose')} onChange={onChoose} />
        <span className="min-w-0 flex-1 text-muted-foreground">{t(isCa ? 'pages:certificates.files.dropCa' : 'pages:certificates.files.drop')}</span>
      </div>
      {skipped.length > 0 && (
        <p role="alert" className="text-sm text-amber-400">{t('pages:certificates.files.notPem', { files: skipped.join(', ') })}</p>
      )}
      {textarea(
        'fullchain',
        t(isCa ? 'pages:certificates.modal.caCertificatePem' : 'pages:certificates.files.certificate'),
        5,
        t(isCa ? 'pages:certificates.modal.caCertificatesHelp' : 'pages:certificates.files.certificateHelp'),
      )}
      {!isCa && textarea('key', t('pages:certificates.modal.privateKey'), 4)}
      {problem && <p role="alert" className="text-sm text-red-400">{problem}</p>}
      {preview && (
        <div className="space-y-1.5 rounded-lg border border-border bg-muted/40 px-4 py-3 text-sm" data-testid="certificate-preview">
          <p className="break-words font-medium">{preview.names.join(', ') || '-'}</p>
          <p className="text-muted-foreground">
            {t('pages:certificates.files.issuedBy', { issuer: preview.issuer })} · <ExpiryText cert={preview} />
          </p>
          {!isCa && preview.key_matches !== null && (
            <p className={cn('flex items-center gap-1.5', preview.key_matches ? 'text-green-400' : 'text-red-400')}>
              {preview.key_matches ? <CheckCircle className="h-4 w-4 shrink-0" /> : <XCircle className="h-4 w-4 shrink-0" />}
              {t(preview.key_matches ? 'pages:certificates.files.keyMatches' : 'pages:certificates.files.keyDiffers')}
            </p>
          )}
          {kind === 'server' && preview.issuer_missing && (
            <p className="flex items-start gap-1.5 text-amber-400">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              {t('pages:certificates.files.issuerMissing', { issuer: preview.issuer })}
            </p>
          )}
          {isCa && !preview.is_ca && (
            <p className="flex items-start gap-1.5 text-amber-400">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" />
              {t('pages:certificates.files.notACa')}
            </p>
          )}
        </div>
      )}
    </div>
  )
}
