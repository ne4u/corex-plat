import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { decodeJa4 } from '../../lib/ja4'
import { decodeReqFp } from '../../lib/reqFp'
import { decodeUniqueId } from '../../lib/uniqueId'

type Kind = 'uniqueId' | 'ja4' | 'reqFp'
/** The name of each part in the texts of its decoder, and what it is. */
type Part = [name: string, value: string | number | undefined]

const DECODERS: Record<Kind, { texts: string; invalid: string; read: (value: string) => Part[] | null }> = {
  uniqueId: {
    texts: 'uniqueIdDecoder',
    invalid: 'invalidUniqueId',
    read: (value) => {
      const d = decodeUniqueId(value).decoded
      return d ? [['clientIp', d.clientIp], ['clientPort', d.clientPort], ['timestamp', d.timestampFormatted], ['requestCounter', d.requestCounter], ['processId', d.pid]] : null
    },
  },
  ja4: {
    texts: 'ja4Decoder',
    invalid: 'invalidJa4',
    read: (value) => {
      const d = decodeJa4(value).decoded
      return d ? [
        ['protocol', d.protocol], ['tlsVersion', d.tlsVersion], ['sni', d.sni], ['alpn', d.alpn], ['cipherCount', d.cipherCount], ['extensionCount', d.extensionCount],
        ['cipherHash', d.cipherHash], ['extensionHash', d.extensionHash],
      ] : null
    },
  },
  reqFp: {
    texts: 'reqFpDecoder',
    invalid: 'invalidReqFp',
    read: (value) => {
      const d = decodeReqFp(value).decoded
      return d ? [
        ['pathBase62', d.pathDecoded ? `${d.pathB62} (${d.pathDecoded})` : d.pathB62], ['method', d.method], ['httpVersion', d.httpVersion], ['pathDepth', d.pathDepth],
        ['paramKeys', d.paramKeys], ['paramTypes', d.paramTypes], ['paramLengths', d.paramLens], ['reqContentType', d.reqContentType], ['headerCount', d.headerCount],
        ['headerList', d.headerList], ['acceptLanguage', d.acceptLanguage], ['authType', d.authType], ['cookie', d.cookie], ['cookieFields', d.cookieFields],
        ['referer', d.referer], ['responseStatus', d.status], ['responseBodyBytes', d.bodyBytes],
      ] : null
    },
  },
}

/** An ID or a fingerprint, with what is in it on demand. */
export default function Decodable({ kind, value, label }: { kind: Kind; value: string; label: string }) {
  const { t } = useTranslation('pages')
  const [open, setOpen] = useState(false)
  const { texts, invalid, read } = DECODERS[kind]
  const parts = open ? read(value) : null
  return (
    <>
      <bdi dir="ltr" className="font-mono text-xs">{value}</bdi>{' '}
      <button type="button" className="text-xs text-primary hover:underline" aria-expanded={open} aria-label={`${t(`${texts}.decode`)}: ${label}`} onClick={() => setOpen(!open)}>
        {t(`${texts}.decode`)}
      </button>
      {open && !parts && <p className="mt-1 text-xs text-muted-foreground">{t(`${texts}.${invalid}`)}</p>}
      {parts && (
        <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 rounded border border-border bg-background p-3 text-xs">
          {parts.filter(([, part]) => part !== undefined && part !== '').map(([name, part]) => (
            <div key={name} className="contents">
              <dt>{t(`${texts}.fields.${name}`)}</dt>
              <dd dir="ltr" className="text-start font-mono">{part}</dd>
            </div>
          ))}
        </dl>
      )}
    </>
  )
}
