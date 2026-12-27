import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Lock, Upload, WandSparkles, Zap } from 'lucide-react'
import { certificates, dns, getErrorDetail, getTask } from '../services/api'
import useApiList from '../hooks/useApiList'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { usePollWhenVisible } from '../hooks/usePollWhenVisible'
import { useNotifications } from '../contexts/NotificationContext'
import { Certificate, CertificateJob, certificateExpiry, certificateNames, isRunning } from '../lib/certificates'
import AcmeCertificateDialog, { AcmeOptions, DnsAccount } from '../components/certificates/AcmeCertificateDialog'
import CertificateTable from '../components/certificates/CertificateTable'
import CustomCertificateDialog from '../components/certificates/CustomCertificateDialog'
import type { DnsProviderMeta } from '../components/DnsAccountForm'
import Modal from '../components/Modal'
import { Button, Menu } from '../components/ui'
import CertificateWizard from '../components/wizard/CertificateWizard'

type Dialog =
  | { type: 'wizard' | 'acme' | 'custom' | 'renew' }
  | { type: 'edit' | 'files' | 'names' | 'error'; cert: Certificate }
  | { type: 'issue'; certId: number }

const POLL_INTERVAL = 5000

export default function Certificates() {
  const { t } = useTranslation(['pages', 'common'])
  const { items, reload, loading } = useApiList<Certificate>(certificates.list)
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [dialogError, setDialogError] = useState('')
  const [busy, setBusy] = useState(false)

  const [dnsMeta, setDnsMeta] = useState<{ client: 'acme.sh' | 'certbot'; providers: DnsProviderMeta[] }>({ client: 'acme.sh', providers: [] })
  const [accounts, setAccounts] = useState<DnsAccount[]>([])
  const [ca, setCa] = useState<AcmeOptions>({ cas: [] })

  const [jobs, setJobs] = useState<Record<number, CertificateJob>>({})
  const jobsRef = useRef(jobs)
  const [renewTask, setRenewTask] = useState<number | null>(null)

  const open = (next: Dialog) => {
    setDialogError('')
    setDialog(next)
  }
  const close = () => setDialog(null)

  const refreshJobs = useCallback(async () => {
    let next: Record<number, CertificateJob>
    try {
      next = (await certificates.issueStatus()).data.statuses || {}
    } catch {
      return // The next poll tries again.
    }
    // Not only running ones: a cancelled job can still bring a certificate.
    const ended = Object.entries(jobsRef.current).some(([id, job]) => {
      const now = next[Number(id)]
      return !isRunning(now) && (now?.status !== job.status || now?.task_id !== job.task_id)
    })
    jobsRef.current = next
    setJobs(next)
    if (ended) void reload()
  }, [reload])

  useEffect(() => { void refreshJobs() }, [refreshJobs])
  // Also for jobs that were started before this page was opened.
  usePollWhenVisible(refreshJobs, POLL_INTERVAL, Object.values(jobs).some(isRunning))

  useEffect(() => {
    // Without these the dialogs still work, with fewer choices.
    certificates.dnsProviders().then((res) => setDnsMeta(res.data)).catch(() => undefined)
    dns.listAccounts().then((res) => setAccounts(res.data || [])).catch(() => undefined)
    certificates.acmeCas().then((res) => setCa(res.data)).catch(() => undefined)
  }, [])

  const issue = async (certId: number) => {
    setBusy(true)
    setDialogError('')
    try {
      await certificates.issue(certId)
      close()
      await refreshJobs()
    } catch (err) {
      setDialogError(getErrorDetail(err, t('pages:certificates.errors.failedToQueueIssueTask')))
    } finally {
      setBusy(false)
    }
  }

  const cancelIssue = async (cert: Certificate) => {
    const taskId = jobs[cert.id]?.task_id
    if (!taskId) return
    try {
      await certificates.cancelIssue(taskId)
    } catch (err) {
      addNotification({ type: 'error', title: t('pages:certificates.errors.cancelFailed'), message: getErrorDetail(err, t('common:errors.requestFailed')) })
    }
    await refreshJobs()
  }

  const renew = async () => {
    setBusy(true)
    setDialogError('')
    try {
      const res = await certificates.renew()
      setRenewTask(res.data.task_id ?? null)
      close()
    } catch (err) {
      setDialogError(getErrorDetail(err, t('pages:certificates.errors.bulkRenewFailed')))
    } finally {
      setBusy(false)
    }
  }

  usePollWhenVisible(async () => {
    let task
    try {
      task = (await getTask(renewTask!)).data
    } catch {
      return
    }
    if (isRunning(task)) return
    setRenewTask(null)
    const renewed: string[] = task.result?.renewed ?? []
    const errors: { cert: string; message?: string }[] = task.result?.errors ?? []
    const failed = errors.length > 0 || task.status !== 'success'
    addNotification({
      type: failed ? 'error' : 'success',
      title: t(failed ? 'pages:certificates.errors.bulkRenewFailed' : 'pages:certificates.renewResult.done'),
      message: [
        renewed.length > 0 && t('pages:certificates.renewResult.renewed', { names: renewed.join(', ') }),
        errors.length > 0 && t('pages:certificates.renewResult.failed', { names: errors.map((e) => e.cert).join(', ') }),
        failed && errors.length === 0 && task.result?.message,
        !failed && renewed.length === 0 && t('pages:certificates.renewResult.nothing'),
      ].filter(Boolean).join(' '),
    })
    void reload()
    void refreshJobs()
  }, POLL_INTERVAL, renewTask !== null)

  const saved = async (createdId?: number) => {
    await reload()
    if (createdId) open({ type: 'issue', certId: createdId })
    else close()
  }

  const remove = (cert: Certificate) => confirmDelete(
    t('pages:certificates.confirmDelete', { name: cert.name }),
    () => certificates.remove(cert.id),
    reload,
  )

  const issueCert = dialog?.type === 'issue' ? items.find((c) => c.id === dialog.certId) : undefined
  const isReissue = !!issueCert?.not_after
  // The dialog of another certificate starts empty, above all without the private key of this one.
  const dialogKey = dialog && `${dialog.type}-${'cert' in dialog ? dialog.cert.id : ''}`

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h2 className="text-2xl font-bold flex items-center gap-2"><Lock className="h-5 w-5 text-primary" /> {t('pages:certificates.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="secondary" disabled={renewTask !== null} onClick={() => open({ type: 'renew' })}>
            {t(renewTask !== null ? 'pages:certificates.renewing' : 'pages:certificates.bulkRenewNow')}
          </Button>
          <Menu
            label={t('common:actions.add')}
            aria-label={t('pages:certificates.addCertificate')}
            items={[
              { label: t('pages:certificates.addMenu.acme'), icon: Zap, onSelect: () => open({ type: 'acme' }) },
              { label: t('pages:certificates.addMenu.custom'), icon: Upload, onSelect: () => open({ type: 'custom' }) },
              { label: t('pages:certificates.addMenu.wizard'), icon: WandSparkles, onSelect: () => open({ type: 'wizard' }), separated: true },
            ]}
          />
        </div>
      </div>

      {loading && items.length === 0 ? (
        <p>{t('pages:certificates.loading')}</p>
      ) : (
        <CertificateTable
          certs={items}
          jobs={jobs}
          onShowNames={(cert) => open({ type: 'names', cert })}
          onShowError={(cert) => open({ type: 'error', cert })}
          onIssue={(cert) => open({ type: 'issue', certId: cert.id })}
          onCancel={cancelIssue}
          onReplaceFiles={(cert) => open({ type: 'files', cert })}
          onEdit={(cert) => open({ type: 'edit', cert })}
          onDelete={remove}
        />
      )}
      <p className="text-sm text-muted-foreground">{t('pages:certificates.bulkRenewDescription')}</p>

      {dialog?.type === 'wizard' && <CertificateWizard onClose={close} onDone={() => { void reload(); void refreshJobs() }} />}
      {(dialog?.type === 'acme' || (dialog?.type === 'edit' && dialog.cert.provider !== 'custom')) && (
        <AcmeCertificateDialog
          key={dialogKey}
          editing={'cert' in dialog ? dialog.cert : undefined}
          ca={ca}
          dnsMeta={dnsMeta}
          accounts={accounts}
          onAccountAdded={(account) => setAccounts((prev) => [...prev.filter((a) => a.id !== account.id), account])}
          onClose={close}
          onSaved={saved}
        />
      )}
      {(dialog?.type === 'custom' || dialog?.type === 'files' || (dialog?.type === 'edit' && dialog.cert.provider === 'custom')) && (
        <CustomCertificateDialog
          key={dialogKey}
          editing={'cert' in dialog ? dialog.cert : undefined}
          filesOnly={dialog.type === 'files'}
          onClose={close}
          onSaved={() => saved()}
        />
      )}

      <Modal
        open={dialog?.type === 'issue'}
        onClose={close}
        title={t(isReissue ? 'pages:certificates.issueModal.reissueTitle' : 'pages:certificates.issueModal.issueTitle')}
      >
        <div className="space-y-4">
          {issueCert && <p className="break-words font-medium">{certificateNames(issueCert).filter((n) => !n.issued || !isReissue).map((n) => n.name).join(', ') || issueCert.name}</p>}
          <p className="text-sm text-secondary-foreground">
            {t(isReissue ? 'pages:certificates.issueModal.reissueDescription' : 'pages:certificates.issueModal.issueDescription')}{' '}
            {t('pages:certificates.issueModal.backgroundNote')}
          </p>
          {dialogError && <p role="alert" className="whitespace-pre-wrap break-words text-sm text-red-400">{dialogError}</p>}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={close}>{t('pages:certificates.issueModal.cancel')}</Button>
            <Button disabled={busy} onClick={() => dialog?.type === 'issue' && issue(dialog.certId)}>
              {t(isReissue ? 'pages:certificates.issueModal.reissue' : 'pages:certificates.issueModal.issue')}
            </Button>
          </div>
        </div>
      </Modal>

      <Modal open={dialog?.type === 'renew'} onClose={close} title={t('pages:certificates.renewModal.title')}>
        <div className="space-y-4">
          <p className="text-sm text-secondary-foreground">{t('pages:certificates.renewModal.description')}</p>
          {dialogError && <p role="alert" className="text-sm text-red-400">{dialogError}</p>}
          <div className="flex justify-end gap-2">
            <Button variant="ghost" onClick={close}>{t('pages:certificates.renewModal.cancel')}</Button>
            <Button disabled={busy} onClick={renew}>{t('pages:certificates.renewModal.renewNow')}</Button>
          </div>
        </div>
      </Modal>

      {dialog?.type === 'names' && (
        <Modal open onClose={close} title={t('pages:certificates.namesTitle', { name: dialog.cert.name })}>
          <ul className="list-disc space-y-1 ps-5">
            {certificateNames(dialog.cert).map(({ name, issued }) => (
              <li key={name} className="break-all text-sm text-secondary-foreground">
                {name}{!issued && dialog.cert.not_after && <span className="text-muted-foreground"> ({t('pages:certificates.nameNotIssued')})</span>}
              </li>
            ))}
          </ul>
        </Modal>
      )}

      {dialog?.type === 'error' && (
        <Modal open onClose={close} title={t('pages:certificates.errorDialog.title', { name: dialog.cert.name })}>
          <div className="space-y-3">
            {certificateExpiry(dialog.cert, false)?.level !== 'expired' && dialog.cert.not_after && (
              <p className="text-sm text-secondary-foreground">{t('pages:certificates.errorDialog.stillServed')}</p>
            )}
            <pre className="whitespace-pre-wrap break-words rounded-lg bg-muted p-3 text-xs">
              {jobs[dialog.cert.id]?.message || jobs[dialog.cert.id]?.error}
            </pre>
          </div>
        </Modal>
      )}
    </div>
  )
}
