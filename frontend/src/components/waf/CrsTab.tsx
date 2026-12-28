import { FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Download, RotateCcw, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import type { CrsStatus } from '../../lib/waf'
import { waf } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton } from '../ui'

interface Snapshot { id: number; version: string; dir_version: string; file_hash: string | null; created_at: string | null; created_by: string | null }

const load = async () => {
  const [status, snapshots] = await Promise.all([waf.crs.status(), waf.crs.snapshots()])
  return { status: status.data as CrsStatus, snapshots: (snapshots.data ?? []) as Snapshot[] }
}

/** Versions of the OWASP Core Rule Set. */
export default function CrsTab({ onChanged }: { onChanged: () => Promise<unknown> }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { addNotification } = useNotifications()
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const id = useId()
  const { data, error, reload } = useLoad(load)
  const [pinned, setPinned] = useState<string | null>(null)
  const { status, snapshots = [] } = data ?? {}

  const changed = async () => {
    await reload()
    await onChanged()
  }

  /** The answer says whether the new version runs already. */
  const install = (request: () => Promise<{ data: { applied?: boolean } }>) => void run(t('pages:waf.tabs.crs'), async () => {
    const { data: answer } = await request()
    await changed()
    addNotification({ type: 'success', title: t('pages:waf.tabs.crs'), message: t(answer.applied === false ? 'pages:waf.updateWaits' : 'pages:waf.crs.installed') })
  })

  const pin = (e: FormEvent) => {
    e.preventDefault()
    void run(t('pages:waf.crs.pin'), async () => {
      await waf.crs.setPinnedVersion((pinned ?? '').trim())
      setPinned(null)
      await changed()
    })
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:waf.tabs.crs')} description={t('pages:waf.crs.description')}>
        <Button icon={Download} disabled={busy || !data} onClick={() => install(waf.crs.download)}>
          {status?.pinned_version ? t('pages:waf.crs.downloadVersion', { version: status.pinned_version }) : t('pages:waf.crs.downloadLatest')}
        </Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {status && !status.files_present && <Warning>{t(`pages:waf.crs.${status.active_version ? 'filesMissing' : 'notInstalled'}`)}</Warning>}

      {data && (
        <>
          <form onSubmit={pin} className="flex flex-wrap items-end gap-2">
            <div>
              <label className="label" htmlFor={`${id}-pin`}>{t('pages:waf.crs.pin')}</label>
              <input id={`${id}-pin`} type="text" dir="ltr" className="input !w-40" placeholder={t('pages:waf.crs.pinPlaceholder')} value={pinned ?? status?.pinned_version ?? ''} onChange={(e) => setPinned(e.target.value)} />
            </div>
            <Button type="submit" variant="secondary" disabled={busy || pinned === null}>{t('common:actions.save')}</Button>
            <p className="basis-full text-xs text-muted-foreground">{t('pages:waf.crs.pinHint')}</p>
          </form>

          <TableCard className="min-w-[40rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:waf.crs.version')}</Th>
                <Th>{t('pages:waf.crs.installedAt')}</Th>
                <Th>{t('pages:waf.crs.installedBy')}</Th>
                <Th>{t('pages:waf.crs.hash')}</Th>
                <Th className="w-56"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {snapshots.length === 0 && <EmptyRow colSpan={5}>{t('pages:waf.crs.empty')}</EmptyRow>}
              {snapshots.map((s) => {
                const active = status?.active_version === s.dir_version
                return (
                  <tr key={s.id} className="border-b border-border last:border-0">
                    <td className="py-2.5 pe-4 ps-4 font-medium">{s.version} {active && <Badge size="sm" variant="success" className="ms-1">{t('pages:waf.crs.active')}</Badge>}</td>
                    <td className="py-2.5 pe-4">{s.created_at ? formatDateTime(s.created_at) : '—'}</td>
                    <td className="py-2.5 pe-4">{s.created_by || '—'}</td>
                    <td className="py-2.5 pe-4 font-mono text-xs text-muted-foreground" title={s.file_hash ?? undefined}>{s.file_hash ? `${s.file_hash.slice(0, 12)}…` : '—'}</td>
                    <td className="py-2.5 pe-4">
                      <div className="flex items-center justify-end gap-1">
                        {!active && (
                          <>
                            <Button
                              size="sm"
                              variant="secondary"
                              icon={RotateCcw}
                              className="whitespace-nowrap"
                              disabled={busy}
                              onClick={() => window.confirm(t('pages:waf.crs.confirmUse', { version: s.version })) && install(() => waf.crs.rollback(s.id))}
                            >
                              {t('pages:waf.crs.use')}
                            </Button>
                            <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:waf.crs.confirmDelete', { version: s.version }), () => waf.crs.deleteSnapshot(s.id), changed)} />
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
        </>
      )}
    </div>
  )
}
