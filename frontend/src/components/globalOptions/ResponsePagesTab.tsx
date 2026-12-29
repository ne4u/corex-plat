import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Plus } from 'lucide-react'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { pageLabels, ResponsePage } from '../../lib/responsePages'
import { errorPages, listeners, redirects, securityRules } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { TabHeader } from '../pageProtect/layout'
import { Button } from '../ui'
import PageFrame from './PageFrame'
import ResponsePageCard, { PageListener } from './ResponsePageCard'
import ResponsePageDialog from './ResponsePageDialog'

/** A redirect or a security rule. Older redirects may have no name. */
interface Rule { name?: string | null; source?: string; error_page_id?: number | null }

const load = async () => {
  const [pages, all, redirectRules, rules] = await Promise.all([errorPages.list(), listeners.list(), redirects.list(), securityRules.list()])
  return {
    pages: ((pages.data ?? []) as ResponsePage[]).sort((a, b) => a.code - b.code || a.id - b.id),
    listeners: (all.data ?? []) as PageListener[],
    rules: [...(redirectRules.data ?? []), ...(rules.data ?? [])] as Rule[],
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
  const labels = useMemo(() => pageLabels(data?.pages ?? []), [data])

  const rulesOf = (page: ResponsePage) => (data?.rules ?? []).filter((one) => one.error_page_id === page.id).map(({ name, source }) => name || source || '–')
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
    const name = labels.get(page.id)!
    const names = rulesOf(page).join(', ')
    if (names) return addNotification({ type: 'error', title: name, message: t('pages:customResponsePages.stillUsed', { names }) })
    void confirmDelete(t('pages:customResponsePages.confirmDelete', { name }), () => errorPages.remove(page.id), changed)
  }
  const show = (page: ResponsePage) => void run(t('pages:customResponsePages.actions.preview'), async () => {
    const { data: rendered } = await errorPages.preview(page.id)
    setPreview({ title: labels.get(page.id)!, content: rendered.content, type: rendered.content_type })
  })

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:customResponsePages.title')} description={t('pages:customResponsePages.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:customResponsePages.addPage')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data?.pages.length === 0 && (
        <p className="rounded-lg border border-border bg-card px-4 py-10 text-center text-sm text-muted-foreground">{t('pages:customResponsePages.noPages')}</p>
      )}
      {data && data.pages.length > 0 && (
        <ul className="grid gap-4 sm:grid-cols-2 xl:grid-cols-3">
          {data.pages.map((page) => (
            <ResponsePageCard
              key={page.id}
              page={page}
              pages={data.pages}
              labels={labels}
              listeners={data.listeners}
              rules={rulesOf(page)}
              busy={busy}
              onPreview={() => show(page)}
              onEdit={() => setDialog({ page })}
              onDelete={() => remove(page)}
            />
          ))}
        </ul>
      )}

      {dialog && data && <ResponsePageDialog page={dialog.page} listeners={data.listeners} onSave={save} onClose={() => setDialog(null)} />}
      {preview && (
        <Modal open size="xl" onClose={() => setPreview(null)} title={preview.title}>
          <p className="mb-3 text-sm text-muted-foreground">{t('pages:customResponsePages.previewNote')}</p>
          <PageFrame title={preview.title} content={preview.content} contentType={preview.type} className="h-[60vh]" />
        </Modal>
      )}
    </div>
  )
}
