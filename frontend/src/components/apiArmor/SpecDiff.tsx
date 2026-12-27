import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Bucket, BUCKETS, SpecDiff as Diff } from '../../lib/apiArmor'
import { cn } from '../../lib/utils'
import { EmptyRow } from '../pageProtect/layout'
import { Button } from '../ui'
import { EndpointName, TabProps } from './shared'

/** What the traffic and the OpenAPI specs have in common. */
export default function SpecDiff({ diff, onOpen }: { diff: Diff; onOpen: TabProps['onOpen'] }) {
  const { t } = useTranslation('pages')
  const [open, setOpen] = useState<Bucket | null>(null)

  if (diff.spec_operations === 0) {
    return (
      <div className="space-y-4 rounded-lg border border-border bg-card px-4 py-8 text-center text-sm text-muted-foreground shadow-sm">
        <p>{t('apiArmor.diff.noSpecs')}</p>
        <Button variant="secondary" size="sm" onClick={() => onOpen('schemas')}>{t('apiArmor.diff.toSpecs')}</Button>
      </div>
    )
  }

  return (
    <div className="space-y-3">
      <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
        {BUCKETS.map((bucket) => {
          const waiting = bucket === 'dormant' && !diff.dormant_ready
          return (
            <button
              key={bucket}
              type="button"
              aria-expanded={open === bucket}
              disabled={waiting}
              onClick={() => setOpen(open === bucket ? null : bucket)}
              className={cn(
                'rounded-lg border bg-card p-4 text-start shadow-sm enabled:hover:border-primary focus:outline-none focus-visible:ring-2 focus-visible:ring-primary',
                open === bucket ? 'border-primary' : 'border-border'
              )}
            >
              <span className="block text-2xl font-semibold tabular-nums">{waiting ? '–' : diff[bucket].length}</span>
              <span className="block text-sm font-medium">{t(`apiArmor.diff.buckets.${bucket}`)}</span>
              <span className="mt-1 block text-xs text-muted-foreground">{t(`apiArmor.diff.${waiting ? 'waiting' : `help.${bucket}`}`, { days: diff.dormant_days })}</span>
            </button>
          )
        })}
      </div>
      {open && (
        <div className="max-h-96 overflow-auto rounded-lg border border-border bg-card shadow-sm">
          <table className="w-full text-start text-sm" aria-label={t(`apiArmor.diff.buckets.${open}`)}>
            <tbody>
              {diff[open].length === 0 && <EmptyRow colSpan={2}>{t('apiArmor.diff.none')}</EmptyRow>}
              {diff[open].map((row) => (
                <tr key={`${row.method} ${row.host ?? ''}${row.path} ${row.spec ?? ''}`} className="border-b border-border align-top last:border-0">
                  <td className="px-4 py-2">
                    <EndpointName method={row.method} path={row.path} host={row.host} onClick={open === 'dormant' ? undefined : () => onOpen('endpoints', { q: row.path })} />
                  </td>
                  <td className="py-2 pe-4 text-end text-muted-foreground">
                    {row.reason === 'method_not_in_spec' ? t('apiArmor.diff.otherMethod') : row.spec}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
