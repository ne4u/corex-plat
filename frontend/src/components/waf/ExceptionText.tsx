import { useTranslation } from 'react-i18next'
import { AlertTriangle } from 'lucide-react'
import useWafWords from '../../hooks/useWafWords'
import { ExceptionFields, risksOf, WafPolicy, Width, widthOf } from '../../lib/waf'
import { Badge } from '../ui'

const VARIANT = { narrow: 'success', wide: 'warning', veryWide: 'error' } as const
export function WidthBadge({ width }: { width: Width }) {
  const { t } = useTranslation('pages')
  return <Badge size="sm" variant={VARIANT[width]} className="whitespace-nowrap">{t(`waf.width.${width}`)}</Badge>
}

/** What an exception lets through, in words. */
export default function ExceptionText({ exception: ex, policies }: { exception: ExceptionFields; policies: WafPolicy[] }) {
  const { t } = useTranslation('pages')
  const { what, where, content } = useWafWords()
  const policy = policies.find(({ id }) => id === ex.waf_rule_id)
  const lines = [where(ex), content(ex), ex.waf_rule_id === null ? t('waf.says.everyPolicy') : t('waf.says.policy', { name: policy?.name ?? `#${ex.waf_rule_id}` })]
  return (
    <div className="[overflow-wrap:anywhere]">
      <div className="font-medium">{what(ex)}</div>
      {lines.filter(Boolean).map((line) => <div key={line} className="mt-0.5 text-xs text-muted-foreground">{line}</div>)}
    </div>
  )
}

/** Why an exception lets through more than it has to. */
export function Risks({ exception }: { exception: ExceptionFields }) {
  const { t } = useTranslation('pages')
  const width = widthOf(exception)
  // One field everywhere is a choice that can be right. It is said beside it anyway.
  const risks = risksOf(exception).filter((risk) => width !== 'narrow' || risk === 'forgeable' || risk === 'pattern')
  if (risks.length === 0) return null
  return (
    <ul className="space-y-1 text-xs text-amber-400">
      {risks.map((risk) => (
        <li key={risk} className="flex items-start gap-1">
          <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> <span>{t(`waf.risks.${risk}`)}</span>
        </li>
      ))}
    </ul>
  )
}
