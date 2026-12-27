import { useTranslation } from 'react-i18next'
import { useNotifications } from '../contexts/NotificationContext'
import { getErrorDetail } from '../services/api'

/** Asks before deleting, and says why when that fails. */
export default function useConfirmedDelete() {
  const { t } = useTranslation('common')
  const { addNotification } = useNotifications()
  return async (question: string, remove: () => Promise<unknown>, reload: () => unknown) => {
    if (!window.confirm(question)) return
    try {
      await remove()
    } catch (err) {
      addNotification({ type: 'error', title: t('errors.deleteFailed'), message: getErrorDetail(err, t('errors.requestFailed')) })
      return
    }
    await reload()
  }
}
