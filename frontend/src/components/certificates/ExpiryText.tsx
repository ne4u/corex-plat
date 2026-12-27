import { useTranslation } from 'react-i18next'
import { useDateTime } from '../../contexts/DateTimeContext'
import { certificateExpiry, Expiry } from '../../lib/certificates'

const COLORS: Record<Expiry['level'], string> = {
  ok: 'text-muted-foreground',
  soon: 'text-amber-400',
  urgent: 'text-red-400',
  expired: 'text-red-400',
}

/** "6 days left" in a color that says how urgent that is, with the date. */
export default function ExpiryText({ cert, renews = false }: {
  cert: { not_before?: string | null; not_after?: string | null }
  renews?: boolean
}) {
  const { t } = useTranslation('pages')
  const { formatDate, formatDateTime } = useDateTime()
  const expiry = certificateExpiry(cert, renews)
  if (!expiry || !cert.not_after) return <span className="text-muted-foreground">-</span>
  const { days, level } = expiry
  const text = level === 'expired'
    ? days === 0 ? t('certificates.expiry.expiredToday') : t('certificates.expiry.expired', { count: days })
    : days === 0 ? t('certificates.expiry.lastDay') : t('certificates.expiry.daysLeft', { count: days })
  return (
    <span title={formatDateTime(cert.not_after)}>
      {formatDate(cert.not_after)} <span className={`${COLORS[level]} ${level === 'ok' ? '' : 'font-medium'}`}>({text})</span>
    </span>
  )
}
