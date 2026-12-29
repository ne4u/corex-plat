import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Eye, Pencil, Plus, Trash2 } from 'lucide-react'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { listenersOf, replacedBy, ResponsePage } from '../../lib/responsePages'
import { errorPages, listeners, redirects, securityRules } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { EmptyRow, Problem, SecondLine, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import ResponsePageDialog from './ResponsePageDialog'

interface User { id: number; name?: string | null; error_page_id?: number | null }

const load = async () => {
  const [pages, all, redirectRules, rules] = await Promise.all([errorPages.list(), listeners.list(), redirects.list(), securityRules.list()])
  return {
    pages: ((pages.data ?? []) as ResponsePage[]).sort((a, b) => a.code - b.code || a.id - b.id),
    listeners: (all.data ?? []) as { id: number; name: string }[],
    users: [...(redirectRules.data ?? []), ...(rules.data ?? [])] as User[],
  }
}

export default function ResponsePagesTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const { busy, run } = useAction()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ page?: ResponsePage } | null>(null)
  const [preview, setPreview] = useState<{ title: string; content: string; type: string } | null>(null)

  const nameOf = ({ code, id }: ResponsePage) => `${code} · #${id}`
  const usedBy = (page: ResponsePage) => (data?.users ?? []).filter((one) => one.error_page_id === page.id).map(({ name, id }) => name || `#${id}`).join(', ')
  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }
  const save = async (fields: Omit<ResponsePage, 'id'>) => {
    if (dialog?.page) await errorPages.update(dialog.page.id, { ...fields })
    else await errorPages.create({ ...fields })
    await changed()
  }
  const remove = (page: ResponsePage) => {
    const names = usedBy(page)
    if (names) return addNotification({ type: 'error', title: nameOf(page), message: t('pages:customResponsePages.stillUsed', { names }) })
    void confirmDelete(t('pages:customResponsePages.confirmDelete', { name: nameOf(page) }), () => errorPages.remove(page.id), changed)
  }
  const show = (page: ResponsePage) => void run(t('pages:customResponsePages.actions.preview'), async () => {
    const { data: rendered } = await errorPages.preview(page.id)
    setPreview({ title: nameOf(page), content: rendered.content, type: rendered.content_type })
  })

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:customResponsePages.title')} description={t('pages:customResponsePages.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:customResponsePages.addPage')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[44rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:customResponsePages.tableHeaders.code')}</Th>
              <Th>{t('pages:customResponsePages.tableHeaders.listeners')}</Th>
              <Th>{t('pages:customResponsePages.tableHeaders.contentType')}</Th>
              <Th>{t('pages:customResponsePages.tableHeaders.usedBy')}</Th>
              <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.pages.length === 0 && <EmptyRow colSpan={5}>{t('pages:customResponsePages.noPages')}</EmptyRow>}
            {data.pages.map((page) => {
              const scope = listenersOf(page)
              const other = replacedBy(page, data.pages)
              return (
                <tr key={page.id} className="border-b border-border align-top last:border-0">
                  <td className="py-2.5 pe-4 ps-4 font-medium">{page.code}<SecondLine>#{page.id}</SecondLine></td>
                  <td className="py-2.5 pe-4 [overflow-wrap:anywhere]">
                    {scope ? scope.map((id) => data.listeners.find((one) => one.id === id)?.name ?? `#${id}`).join(', ') : t('common:scope.all')}
                    {other && <Problem>{t('pages:customResponsePages.replaced', { name: nameOf(other) })}</Problem>}
                  </td>
                  <td className="py-2.5 pe-4"><bdi dir="ltr">{page.content_type}</bdi></td>
                  <td className="py-2.5 pe-4 text-muted-foreground [overflow-wrap:anywhere]">{usedBy(page) || '–'}</td>
                  <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                    <IconButton size="md" icon={Eye} disabled={busy} aria-label={t('pages:customResponsePages.actions.preview')} onClick={() => show(page)} />
                    <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ page })} />
                    <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(page)} />
                  </td>
                </tr>
              )
            })}
          </tbody>
        </TableCard>
      )}

      {dialog && data && <ResponsePageDialog page={dialog.page} listeners={data.listeners} onSave={save} onClose={() => setDialog(null)} />}
      {preview && (
        <Modal open size="xl" onClose={() => setPreview(null)} title={`${t('pages:customResponsePages.actions.preview')}: ${preview.title}`}>
          <p className="mb-3 text-sm text-muted-foreground">{t('pages:customResponsePages.previewNote')}</p>
          {preview.type.includes('html')
            // The sandbox gives the page an origin of its own, so that a script in it cannot reach the session of the manager.
            ? <iframe title={preview.title} sandbox="allow-scripts" srcDoc={preview.content} className="h-[60vh] w-full rounded-lg border border-border bg-white" />
            : <pre dir="ltr" className="max-h-[60vh] overflow-auto rounded-lg bg-background p-4 text-xs">{preview.content}</pre>}
        </Modal>
      )}
    </div>
  )
}
