import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getErrorDetail, responseTransforms } from '../../services/api'
import { Fields } from '../../lib/transforms'

interface Props {
  /** The rule, or null while something is missing. */
  fields: Fields | null
  /** What is tried until something else is entered. */
  example: string
}

interface Result {
  available: boolean
  text: string | null
  error: string | null
}

const PAUSE = 400

/** Shows what the rule makes of a text. The policy agent answers, so that it is what visitors will get. */
export default function Preview({ fields, example }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const id = useId()
  const [entered, setEntered] = useState<string | null>(null)
  const [answer, setAnswer] = useState<{ request: string; result: Result } | null>(null)
  const text = entered ?? example
  const request = fields && text.trim()
    ? JSON.stringify({ ...fields, text, content_type: /^\s*[[{]/.test(text) ? 'application/json' : 'text/html' })
    : ''

  useEffect(() => {
    if (!request) return
    let stale = false
    const show = (result: Result) => { if (!stale) setAnswer({ request, result }) }
    const timer = setTimeout(() => {
      responseTransforms.preview(JSON.parse(request))
        .then(({ data }) => show(data))
        .catch((err) => show({ available: true, text: null, error: getErrorDetail(err, t('common:errors.loadFailed')) }))
    }, PAUSE)
    return () => {
      stale = true
      clearTimeout(timer)
    }
  }, [request, t])

  const muted = (key: string) => <span className="text-muted-foreground">{t(`pages:responseTransforms.try.${key}`)}</span>
  const result = () => {
    if (!text.trim()) return muted('empty')
    if (!fields) return muted('incomplete')
    // The last result stays until there is a new one.
    if (!answer) return muted('asking')
    const { available, text: changed, error } = answer.result
    if (!available) return muted('unavailable')
    if (error) return <span className="text-red-400">{error}</span>
    if (changed === JSON.parse(answer.request).text) return muted('unchanged')
    return <span className="whitespace-pre-wrap font-mono text-xs">{changed}</span>
  }

  return (
    <div className="rounded-lg border border-border bg-background p-4">
      <label className="label" htmlFor={id}>{t('pages:responseTransforms.try.label')}</label>
      <textarea
        id={id}
        rows={text.length > 60 || text.includes('\n') ? 3 : 2}
        maxLength={5000}
        className="input font-mono !text-xs"
        spellCheck={false}
        placeholder={t('pages:responseTransforms.try.placeholder')}
        value={text}
        onChange={(e) => setEntered(e.target.value)}
      />
      <div className="mt-3 text-xs font-medium text-muted-foreground">{t('pages:responseTransforms.try.result')}</div>
      <div role="status" aria-label={t('pages:responseTransforms.try.result')} className="mt-1 max-h-40 overflow-y-auto text-sm [overflow-wrap:anywhere]">
        {result()}
      </div>
    </div>
  )
}
