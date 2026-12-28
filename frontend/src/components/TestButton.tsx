import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CheckCircle2, XCircle } from 'lucide-react'
import { getErrorDetail } from '../services/api'
import { Button } from './ui'

export interface TestResult {
  ok: boolean
  text: string
  /** What the other side said, word for word. */
  detail?: string
}

/** Tries what is in the form, saved or not, and says how it went next to the button. */
export default function TestButton({ label, test }: { label: string; test: () => Promise<TestResult> }) {
  const { t } = useTranslation(['pages', 'common'])
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<TestResult | null>(null)
  const run = async () => {
    setBusy(true)
    setResult(null)
    try {
      setResult(await test())
    } catch (err) {
      setResult({ ok: false, text: getErrorDetail(err, t('common:errors.requestFailed')) })
    } finally {
      setBusy(false)
    }
  }
  const Icon = result?.ok ? CheckCircle2 : XCircle
  return (
    <div className="flex flex-wrap items-start gap-3">
      <Button size="sm" variant="secondary" disabled={busy} onClick={() => void run()}>{busy ? t('pages:crowdsec.settings.testing') : label}</Button>
      {result && (
        <div role={result.ok ? 'status' : 'alert'} className={`flex min-w-0 flex-1 items-start gap-1.5 py-1 text-sm ${result.ok ? 'text-green-400' : 'text-red-400'}`}>
          <Icon className="mt-0.5 h-4 w-4 shrink-0" />
          <span>{result.text}{result.detail && <span dir="ltr" className="block font-mono text-xs opacity-80 [overflow-wrap:anywhere]">{result.detail}</span>}</span>
        </div>
      )}
    </div>
  )
}
