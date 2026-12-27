import { useTranslation } from 'react-i18next'
import { useNavigate } from 'react-router-dom'
import { Ban, FileUp, Pencil, Radar, Trash2, Upload } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { Certificate, CertificateJob, certificateNames, isRunning, renewsItself, sortCertificates } from '../../lib/certificates'
import { cn } from '../../lib/utils'
import { SecondLine, TableCard, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import ExpiryText from './ExpiryText'

interface Props {
  certs: Certificate[]
  jobs: Record<number, CertificateJob>
  onShowNames: (cert: Certificate) => void
  onShowError: (cert: Certificate) => void
  onIssue: (cert: Certificate) => void
  onCancel: (cert: Certificate) => void
  onReplaceFiles: (cert: Certificate) => void
  onEdit: (cert: Certificate) => void
  onDelete: (cert: Certificate) => void
}

const SHOWN = 3

const JOB_COLORS: Record<string, string> = {
  success: 'text-green-400',
  failed: 'text-red-400',
  running: 'text-blue-400',
  pending: 'text-amber-400',
  cancelled: 'text-muted-foreground',
}

export default function CertificateTable({ certs, jobs, onShowNames, onShowError, onIssue, onCancel, onReplaceFiles, onEdit, onDelete }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const navigate = useNavigate()

  const nameCell = (cert: Certificate) => {
    const names = certificateNames(cert)
    if (names.length === 0) return <span className="text-muted-foreground">-</span>
    // One more name takes no more room than the button for it.
    const shown = names.length === SHOWN + 1 ? names : names.slice(0, SHOWN)
    return (
      <>
        {shown.map(({ name, issued }) => (
          <div
            key={name}
            className={cn('min-w-44 max-w-80 break-words', !issued && 'text-muted-foreground')}
            title={issued || !cert.not_after ? undefined : t('pages:certificates.nameNotIssued')}
          >
            {name}{!issued && cert.not_after && ' *'}
          </div>
        ))}
        {names.length > shown.length && (
          <button type="button" onClick={() => onShowNames(cert)} className="text-xs text-primary hover:underline">
            {t('pages:certificates.moreNames', { count: names.length - shown.length })}
          </button>
        )}
      </>
    )
  }

  const usedCell = (cert: Certificate) => {
    const uses = cert.used_by ?? []
    if (uses.length === 0) return <span className="text-muted-foreground">{t('pages:certificates.notUsed')}</span>
    const shown = uses.length === SHOWN + 1 ? uses : uses.slice(0, SHOWN)
    const label = (use: { kind: string; name: string }) => t(`pages:certificates.usedBy.${use.kind}`, { name: use.name })
    return (
      <>
        {shown.map((use) => <div key={`${use.kind}-${use.id}`}>{label(use)}</div>)}
        {uses.length > shown.length && (
          <div className="text-xs text-muted-foreground" title={uses.map(label).join('\n')}>
            {t('pages:certificates.moreNames', { count: uses.length - shown.length })}
          </div>
        )}
      </>
    )
  }

  const jobCell = (cert: Certificate) => {
    const job = jobs[cert.id]
    if (!job) return <span className="text-muted-foreground">-</span>
    const label = job.action === 'renew' && ['success', 'failed'].includes(job.status)
      ? t(`pages:certificates.renewStatus.${job.status}`)
      : t(`pages:certificates.issueStatus.${job.status}`, { defaultValue: job.status })
    const time = job.updated_at || job.created_at
    const message = job.status === 'failed' ? job.message || job.error : null
    return (
      <>
        <span className={JOB_COLORS[job.status] ?? ''}>{label}</span>
        {time && <SecondLine>{formatDateTime(time)}</SecondLine>}
        {message && (
          <button
            type="button"
            onClick={() => onShowError(cert)}
            className="mt-1 block max-w-44 truncate text-xs text-red-400 underline decoration-dotted underline-offset-2 hover:text-red-300"
            title={t('pages:certificates.errorDialog.open')}
          >
            {/* Without the time that acme.sh starts each line with. */}
            {message.split('\n')[0].replace(/^\[[^\]]*\]\s*/, '')}
          </button>
        )}
      </>
    )
  }

  const actions = (cert: Certificate) => {
    const running = isRunning(jobs[cert.id])
    const acme = cert.provider === 'letsencrypt'
    return (
      <div className="flex items-center justify-end gap-2">
        {acme && running && jobs[cert.id].task_id && (
          <IconButton icon={Ban} aria-label={t('pages:certificates.cancelIssue')} onClick={() => onCancel(cert)} />
        )}
        {acme && !running && !cert.not_after && (
          <Button size="sm" onClick={() => onIssue(cert)}>{t('pages:certificates.issueModal.issue')}</Button>
        )}
        {acme && !running && cert.not_after && (
          <IconButton icon={FileUp} aria-label={t('pages:certificates.issueModal.reissue')} onClick={() => onIssue(cert)} />
        )}
        {cert.provider === 'custom' && (
          <IconButton icon={Upload} aria-label={t('pages:certificates.files.replace')} onClick={() => onReplaceFiles(cert)} />
        )}
        {/* SSL Labs looks at a website, so the certificate has to be one of a server. */}
        {(cert.kind || 'server') === 'server' && (
          <IconButton icon={Radar} aria-label={t('pages:certificates.tableHeaders.sslLabs')} onClick={() => navigate(`/certificates/${cert.id}/ssllabs`)} />
        )}
        <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => onEdit(cert)} />
        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => onDelete(cert)} />
      </div>
    )
  }

  // Not as a row: in a table this wide it would be out of sight on a phone.
  if (certs.length === 0) {
    return <p className="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground shadow-sm">{t('pages:certificates.empty')}</p>
  }

  return (
    <TableCard className="min-w-[64rem]">
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="ps-4">{t('pages:certificates.tableHeaders.name')}</Th>
          <Th>{t('pages:certificates.tableHeaders.names')}</Th>
          <Th>{t('pages:certificates.tableHeaders.expires')}</Th>
          <Th>{t('pages:certificates.tableHeaders.issuedBy')}</Th>
          <Th>{t('pages:certificates.tableHeaders.usedBy')}</Th>
          <Th>{t('pages:certificates.tableHeaders.issueStatus')}</Th>
          <Th className="pe-4 text-end">{t('common:table.actions')}</Th>
        </tr>
      </thead>
      <tbody>
        {sortCertificates(certs).map((cert) => (
          <tr key={cert.id} className="border-b border-border align-top last:border-0">
            <td className="py-3 pe-4 ps-4">
              <div className="break-words font-medium">{cert.name}</div>
              {cert.kind && cert.kind !== 'server' && <SecondLine>{t(`pages:certificates.kinds.${cert.kind}`)}</SecondLine>}
            </td>
            <td className="py-3 pe-4">{nameCell(cert)}</td>
            <td className="whitespace-nowrap py-3 pe-4">
              {cert.not_after ? <ExpiryText cert={cert} renews={renewsItself(cert)} /> : <span className="text-muted-foreground">{t('pages:certificates.notIssued')}</span>}
              {cert.provider === 'letsencrypt' && (
                <SecondLine>{t(renewsItself(cert) ? 'pages:certificates.renewsItself' : 'pages:certificates.renewsNot')}</SecondLine>
              )}
            </td>
            <td className="py-3 pe-4">{cert.provider === 'custom' ? t('pages:certificates.uploaded') : cert.ca_name || cert.provider}</td>
            <td className="py-3 pe-4">{usedCell(cert)}</td>
            <td className="py-3 pe-4">{jobCell(cert)}</td>
            <td className="py-3 pe-4">{actions(cert)}</td>
          </tr>
        ))}
      </tbody>
    </TableCard>
  )
}
