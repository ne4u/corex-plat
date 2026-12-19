import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Loader2 } from 'lucide-react'
import Modal from '../Modal'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'

export interface ScriptVariant {
  url: string
  first_seen: string | null
  last_seen: string | null
  occurrence_count: number
  last_hash: string | null
  last_hash_at: string | null
  is_current: boolean
}

export default function VariantsModal({
  scriptId,
  urlKey,
  totalCount,
  onClose,
}: {
  scriptId: number | null
  urlKey: string | null
  totalCount: number
  onClose: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const [variants, setVariants] = useState<ScriptVariant[]>([])
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    if (scriptId == null) return
    setLoading(true)
    setError('')
    pageProtect.scripts
      .variants(scriptId)
      .then((r) => setVariants(r.data))
      .catch((err) => setError(getErrorDetail(err)))
      .finally(() => setLoading(false))
  }, [scriptId])

  return (
    <Modal open={scriptId != null} onClose={onClose} title={t('pages:pageProtect.grouping.variantsTitle')} size="xl">
      <div className="space-y-4 text-sm">
        {urlKey && (
          <p className="text-xs text-muted-foreground">
            {t('pages:pageProtect.grouping.groupedAs')} <span className="font-mono break-all">{urlKey}</span>
          </p>
        )}
        <p className="text-xs text-muted-foreground">{t('pages:pageProtect.grouping.variantsHelp')}</p>
        {loading && (
          <p className="flex items-center gap-2 text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" /> {t('common:actions.loading')}
          </p>
        )}
        {error && <p className="text-red-400" role="alert">{error}</p>}
        {!loading && variants.length > 0 && (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-start">
              <thead className="text-muted-foreground border-b border-border">
                <tr>
                  <th className="py-1 text-start">URL</th>
                  <th className="text-start">{t('pages:pageProtect.grouping.firstSeen')}</th>
                  <th className="text-start">{t('pages:pageProtect.grouping.lastSeen')}</th>
                  <th className="text-start">{t('pages:pageProtect.grouping.seen')}</th>
                  <th className="text-start">{t('pages:pageProtect.grouping.hash')}</th>
                </tr>
              </thead>
              <tbody>
                {variants.map((v) => (
                  <tr key={v.url} className="border-b border-border last:border-0">
                    <td className="py-1 font-mono break-all max-w-md">
                      {v.url}
                      {v.is_current && (
                        <span className="ms-2 rounded bg-primary/15 px-1.5 py-0.5 text-[10px] font-medium text-primary">
                          {t('pages:pageProtect.grouping.current')}
                        </span>
                      )}
                    </td>
                    <td className="text-muted-foreground">{v.first_seen ? formatDateTime(v.first_seen) : ''}</td>
                    <td className="text-muted-foreground">{v.last_seen ? formatDateTime(v.last_seen) : ''}</td>
                    <td className="text-muted-foreground">{v.occurrence_count}</td>
                    <td className="font-mono text-muted-foreground" title={v.last_hash || ''}>
                      {v.last_hash ? v.last_hash.slice(0, 12) : '-'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {totalCount > variants.length && variants.length > 0 && (
          <p className="text-xs text-muted-foreground">
            {t('pages:pageProtect.grouping.capped', { shown: variants.length, total: totalCount })}
          </p>
        )}
        <button className="btn-secondary text-sm" onClick={onClose}>{t('common:actions.close')}</button>
      </div>
    </Modal>
  )
}
