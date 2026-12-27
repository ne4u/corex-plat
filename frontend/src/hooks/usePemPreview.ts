import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { certificates, getErrorDetail } from '../services/api'

export interface PemValue {
  fullchain: string
  key: string
}

export interface PemPreview {
  names: string[]
  issuer: string
  not_before: string
  not_after: string
  is_ca: boolean
  key_matches: boolean | null
  issuer_missing: boolean
}

/** What the server reads in the certificate, shortly after the last change. */
export default function usePemPreview({ fullchain, key }: PemValue) {
  const { t } = useTranslation('common')
  const [preview, setPreview] = useState<PemPreview | null>(null)
  const [problem, setProblem] = useState('')

  useEffect(() => {
    setPreview(null)
    setProblem('')
    if (!fullchain.trim()) return
    let current = true
    const timer = setTimeout(async () => {
      try {
        const res = await certificates.inspect({ fullchain, key })
        if (current) setPreview(res.data)
      } catch (err) {
        if (current) setProblem(getErrorDetail(err, t('errors.requestFailed')))
      }
    }, 400)
    return () => {
      current = false
      clearTimeout(timer)
    }
  }, [fullchain, key, t])

  return { preview, problem }
}
