import { useTranslation } from 'react-i18next'
import { DEFAULT_HEADER, isKnownKey, keyOf, RateLimit } from '../../lib/rateLimits'

/** What a limit counts by, with the header if it reads one. */
export default function KeyName({ limit }: { limit: Pick<RateLimit, 'rate_key' | 'rate_header'> }) {
  const { t } = useTranslation('pages')
  const key = keyOf(limit)
  if (!isKnownKey(key)) return key
  return (
    <>
      {t(`rateLimits.keys.${key}`)}
      {key in DEFAULT_HEADER && <> (<bdi>{limit.rate_header || DEFAULT_HEADER[key]}</bdi>)</>}
    </>
  )
}
