import { useTranslation } from 'react-i18next'
import { CheckCircle2, X, XCircle } from 'lucide-react'
import { cn } from '../../lib/utils'
import { IconButton } from '../ui'

export interface Checked { ok: boolean; output: string }

/** What Vector said about a destination, or about its whole configuration. */
export default function CheckResult({ result: { ok, output }, onDismiss }: { result: Checked; onDismiss: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const Icon = ok ? CheckCircle2 : XCircle
  return (
    <div role="status" className={cn('rounded-lg border p-3 text-sm', ok ? 'border-green-500/40 bg-green-500/10' : 'border-red-500/40 bg-red-500/10')}>
      <div className={cn('flex items-center gap-2 font-medium', ok ? 'text-green-400' : 'text-red-400')}>
        <Icon className="h-4 w-4 shrink-0" /> <span className="flex-1">{t(ok ? 'pages:logs.forwarding.checkOk' : 'pages:logs.forwarding.checkFailed')}</span>
        <IconButton icon={X} aria-label={t('common:actions.dismiss')} onClick={onDismiss} />
      </div>
      {output && <pre dir="ltr" className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap font-mono text-xs [overflow-wrap:anywhere]">{output}</pre>}
    </div>
  )
}
