import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNotifications } from '../contexts/NotificationContext'
import { getErrorDetail } from '../services/api'

/** Runs a request behind a button or switch, one at a time, and says why when it fails. */
export default function useAction() {
  const { t } = useTranslation('common')
  const { addNotification } = useNotifications()
  const [busy, setBusy] = useState(false)

  const run = async (title: string, request: () => Promise<unknown>, done?: string) => {
    setBusy(true)
    try {
      await request()
      if (done) addNotification({ type: 'success', title, message: done })
    } catch (err) {
      addNotification({ type: 'error', title, message: getErrorDetail(err, t('errors.requestFailed')) })
    } finally {
      setBusy(false)
    }
  }

  return { busy, run }
}
