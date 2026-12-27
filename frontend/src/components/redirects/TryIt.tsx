import { ReactNode, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight } from 'lucide-react'
import { readVisit, Visit } from '../../lib/redirects'

/** Shows what a rule does with a path, while it is entered. */
export default function TryIt({ example, children }: {
  /** What is tried until something else is entered. */
  example: string
  children: (visit: Visit) => ReactNode
}) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [entered, setEntered] = useState<string | null>(null)
  const text = entered ?? example
  const visit = text.trim() ? readVisit(text.trim()) : null
  return (
    <div className="rounded-lg border border-border bg-background p-4">
      <label className="label" htmlFor={id}>{t('redirects.try.label')}</label>
      <div className="flex flex-wrap items-center gap-3">
        <input
          id={id}
          type="text"
          className="input !w-64 max-w-full font-mono"
          placeholder={t('redirects.try.placeholder')}
          value={text}
          onChange={(e) => setEntered(e.target.value)}
        />
        <ArrowRight aria-hidden="true" className="h-4 w-4 shrink-0 text-muted-foreground" />
        <div role="status" aria-label={t('redirects.try.result')} className="min-w-0 flex-1 basis-48 text-sm [overflow-wrap:anywhere]">
          {visit ? children(visit) : <span className="text-muted-foreground">{t('redirects.try.empty')}</span>}
        </div>
      </div>
    </div>
  )
}
