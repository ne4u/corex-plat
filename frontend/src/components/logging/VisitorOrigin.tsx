import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { asnName } from '../../lib/accessLog'
import { geoip } from '../../services/api'

/** Says on demand whose address it is, and where. */
export default function VisitorOrigin({ address }: { address: string }) {
  const { t } = useTranslation('pages')
  const [origin, setOrigin] = useState<string | null>(null)
  const [asking, setAsking] = useState(false)
  if (origin !== null) return <span>{origin}</span>
  const lookUp = async () => {
    setAsking(true)
    const words = await geoip.lookupAsn(address).then(
      ({ data: d }) => [d.organization, d.asn && asnName(String(d.asn)), d.network, d.city, d.country].filter(Boolean).join(' · '),
      () => '',
    )
    setOrigin(words || t('logs.unknownOrigin'))
  }
  return <button type="button" className="text-xs text-primary hover:underline disabled:opacity-50" disabled={asking} onClick={() => void lookUp()}>{t('logs.lookUp')}</button>
}
