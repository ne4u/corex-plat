import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HeartOff, HeartPulse } from 'lucide-react'
import { useNotifications } from '../../contexts/NotificationContext'
import { notifyConfigChanged } from '../../lib/configStatus'
import { backends, getErrorDetail } from '../../services/api'
import { Button } from '../ui'

interface Props {
  selected: { id: number; name: string; health_check_enabled: boolean }[]
  onDone: () => unknown
}

/** A longer list would push the buttons of the browser's dialog off the screen. */
const NAMES_SHOWN = 10

/** Turns the health checks of the selected backends on or off. */
export default function HealthCheckActions({ selected, onDone }: Props) {
  const { t } = useTranslation('pages')
  const { addNotification } = useNotifications()
  const [saving, setSaving] = useState(false)

  const toChange = (enabled: boolean) => selected.filter((backend) => backend.health_check_enabled !== enabled)

  const change = async (enabled: boolean) => {
    const changed = toChange(enabled)
    const more = changed.length - NAMES_SHOWN
    const names = changed.slice(0, NAMES_SHOWN).map((backend) => backend.name).join(', ') + (more > 0 ? ` … (+${more})` : '')
    if (!window.confirm(t(enabled ? 'backends.healthChecks.confirmOn' : 'backends.healthChecks.confirmOff', { names }))) return
    setSaving(true)
    try {
      await backends.setHealthChecks(changed.map((backend) => backend.id), enabled)
    } catch (err) {
      const title = t('backends.healthChecks.failed')
      addNotification({ type: 'error', title, message: getErrorDetail(err, title) })
      return
    } finally {
      setSaving(false)
    }
    addNotification({
      type: 'success',
      title: t(enabled ? 'backends.healthChecks.turnedOn' : 'backends.healthChecks.turnedOff'),
      message: t('backends.healthChecks.applyHint'),
    })
    void notifyConfigChanged()
    onDone()
  }

  return (
    <div className="mb-4 flex flex-wrap gap-2 text-sm">
      {/* On a line of its own, so that the table does not move when the text gets shorter. */}
      <p className="w-full text-muted-foreground">
        {selected.length > 0 ? t('backends.healthChecks.selected', { number: selected.length }) : t('backends.healthChecks.hint')}
      </p>
      <Button variant="secondary" size="sm" icon={HeartPulse} disabled={saving || toChange(true).length === 0} onClick={() => change(true)}>
        {t('backends.healthChecks.turnOn')}
      </Button>
      <Button variant="secondary" size="sm" icon={HeartOff} disabled={saving || toChange(false).length === 0} onClick={() => change(false)}>
        {t('backends.healthChecks.turnOff')}
      </Button>
    </div>
  )
}
