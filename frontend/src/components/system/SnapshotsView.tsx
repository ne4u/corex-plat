import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Eye, RefreshCw, RotateCcw } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import useLoad from '../../hooks/useLoad'
import useSettingsForm from '../../hooks/useSettingsForm'
import { getErrorDetail, snapshots } from '../../services/api'
import { LoadState, SaveBar } from '../apiArmor/shared'
import Modal from '../Modal'
import { NumberField, Section } from '../pageProtect/formFields'
import { EmptyRow, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'

interface Snapshot {
  id: number
  created_at: string
  created_by: string | null
  comment: string | null
  diff: string | null
  /** Empty once its files are deleted. */
  snapshot_path: string
}

const load = (): Promise<Snapshot[]> => snapshots.list().then(({ data }) => data ?? [])
const loadMax = async () => {
  const max = parseInt((await snapshots.getMax()).data.value, 10)
  return { max: Number.isNaN(max) ? 10 : max }
}
const saveMax = ({ max }: { max: number }) => snapshots.updateMax(max)

export default function SnapshotsView() {
  const { t } = useTranslation(['settings', 'pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification, trackTask } = useNotifications()
  const { data, error, reload } = useLoad(load)
  const { values, set, submit, load: state, bar } = useSettingsForm(loadMax, saveMax)
  const [selected, setSelected] = useState<Snapshot | null>(null)

  const revert = async (snapshot: Snapshot) => {
    const title = t('pages:snapshots.revert')
    if (!window.confirm(t('pages:snapshots.confirmRevert'))) return
    setSelected(null)
    try {
      const { data: task } = await snapshots.rollback(snapshot.id)
      const id = addNotification({ type: 'info', title, message: task.message || t('pages:snapshots.revertStarted') })
      trackTask(task.task_id, id, { title, successMessage: t('pages:snapshots.revertedSuccessfully') })
    } catch (err) {
      addNotification({ type: 'error', title, message: getErrorDetail(err, t('pages:snapshots.revertFailed')) })
    }
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:snapshots.title')} description={t('pages:snapshots.description')}>
        <Button size="sm" variant="ghost" icon={RefreshCw} onClick={() => void reload()}>{t('common:actions.refresh')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[40rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:snapshots.tableHeaders.createdAt')}</Th>
              <Th>{t('pages:snapshots.tableHeaders.createdBy')}</Th>
              <Th>{t('pages:snapshots.tableHeaders.comment')}</Th>
              <Th className="w-24"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.length === 0 && <EmptyRow colSpan={4}>{t('pages:snapshots.noSnapshots')}</EmptyRow>}
            {data.map((one) => (
              <tr key={one.id} className="border-b border-border last:border-0">
                <td className="whitespace-nowrap py-2.5 pe-4 ps-4"><bdi dir="ltr">{formatDateTime(one.created_at)}</bdi></td>
                <td className="py-2.5 pe-4">{one.created_by || '–'}</td>
                <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">{one.comment || '–'}</td>
                <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                  <IconButton size="md" icon={Eye} aria-label={t('pages:snapshots.review')} onClick={() => setSelected(one)} />
                  <IconButton
                    size="md"
                    icon={RotateCcw}
                    disabled={!one.snapshot_path}
                    aria-label={t(one.snapshot_path ? 'pages:snapshots.revert' : 'pages:snapshots.snapshotPruned')}
                    onClick={() => void revert(one)}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}

      <form onSubmit={submit} className="space-y-4">
        <LoadState {...state} />
        {values && (
          <>
            <Section title={t('settings:snapshots.title')} help={t('settings:snapshots.description')}>
              <div className="max-w-xs"><NumberField label={t('settings:snapshots.max')} min={1} max={100} value={values.max} onChange={(max) => set({ max })} /></div>
            </Section>
            {(bar.changed || bar.error) && <SaveBar {...bar} />}
          </>
        )}
      </form>

      {selected && (
        <Modal open size="xl" onClose={() => setSelected(null)} title={t('pages:snapshots.modalTitle', { date: formatDateTime(selected.created_at) })}>
          <div className="space-y-4">
            <p className="text-sm text-muted-foreground">{[selected.created_by, selected.comment].filter(Boolean).join(' · ')}</p>
            <pre dir="ltr" className="max-h-[55vh] overflow-auto rounded-lg bg-background p-4 font-mono text-xs">{selected.diff || t('pages:snapshots.noDiff')}</pre>
            <div className="flex justify-end gap-2">
              <Button variant="ghost" onClick={() => setSelected(null)}>{t('common:actions.close')}</Button>
              <Button icon={RotateCcw} disabled={!selected.snapshot_path} onClick={() => void revert(selected)}>{t('pages:snapshots.revertToThis')}</Button>
            </div>
          </div>
        </Modal>
      )}
    </div>
  )
}
