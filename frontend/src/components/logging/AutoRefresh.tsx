import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { IconButton, Switch } from '../ui'
import type { useAutoRefresh } from './useAutoRefresh'

export default function AutoRefresh({ on, setOn, reload }: ReturnType<typeof useAutoRefresh>) {
  const { t } = useTranslation(['pages', 'common'])
  return (
    <div className="ms-2 flex items-center gap-2 text-sm">
      <span aria-hidden="true" className="text-muted-foreground">{t('pages:logs.autoRefresh')}</span>
      <Switch aria-label={t('pages:logs.autoRefresh')} checked={on} onChange={setOn} />
      <IconButton size="md" icon={RefreshCw} aria-label={t('common:actions.refresh')} onClick={() => void reload()} />
    </div>
  )
}
