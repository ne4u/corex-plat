import { FormEvent, useCallback, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RotateCcw, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import type { WafPolicy } from '../../lib/waf'
import { waf } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Field, MoreOptions } from '../businessLogic/fields'
import Modal from '../Modal'
import { Button, IconButton } from '../ui'

interface Version { id: number; version: string; created_at: string; created_by: string | null; snapshot?: Partial<WafPolicy> }

/** Copies of a policy that were saved by hand, to go back to. */
export default function VersionsDialog({ policy, onRestored, onClose }: { policy: WafPolicy; onRestored: () => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const id = useId()
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const [name, setName] = useState('')
  const load = useCallback(async () => {
    const [versions, max] = await Promise.all([waf.ruleVersions.list(policy.id), waf.ruleVersions.getMax()])
    return { versions: versions.data as Version[], max: String(max.data?.value ?? '') }
  }, [policy.id])
  const { data, error, reload } = useLoad(load)
  const [max, setMax] = useState<string | null>(null)

  // Before the limits worked, a policy could have one that did nothing. It does once it is back.
  const limits = ({ snapshot: { path_pattern: path, content_types: types } = {} }: Version) => [
    ...(path?.trim() && path !== '/' ? [t('pages:waf.policies.onlyPath', { path: path.replace(/\*+$/, '') })] : []),
    ...(types?.trim() ? [t('pages:waf.policies.onlyTypes', { types })] : []),
  ]

  const save = (e: FormEvent) => {
    e.preventDefault()
    if (!name.trim()) return
    void run(policy.name, async () => {
      await waf.ruleVersions.snapshot(policy.id, name.trim())
      setName('')
      await reload()
    })
  }

  return (
    <Modal open onClose={onClose} title={t('pages:waf.versions.of', { name: policy.name })}>
      <div className="space-y-4 text-sm">
        <p className="text-muted-foreground">{t('pages:waf.versions.description')}</p>
        <form onSubmit={save} className="flex flex-wrap items-end gap-2">
          <div className="min-w-48 flex-1">
            <Field label={t('pages:waf.versions.name')} htmlFor={`${id}-name`}>
              <input id={`${id}-name`} type="text" className="input" maxLength={100} placeholder={t('pages:waf.versions.namePlaceholder')} value={name} onChange={(e) => setName(e.target.value)} />
            </Field>
          </div>
          <Button type="submit" disabled={busy || !name.trim()}>{t('pages:waf.versions.save')}</Button>
        </form>

        <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
        {data?.versions.length === 0 && <p className="py-4 text-center text-muted-foreground">{t('pages:waf.versions.empty')}</p>}
        {!!data?.versions.length && (
          <ul className="divide-y divide-border rounded-lg border border-border">
            {data.versions.map((v) => (
              <li key={v.id} className="flex items-center gap-3 px-3 py-2">
                <div className="min-w-0 flex-1 [overflow-wrap:anywhere]">
                  <div className="font-medium">{v.version}</div>
                  <div className="text-xs text-muted-foreground">{formatDateTime(v.created_at)}{v.created_by && ` · ${v.created_by}`}</div>
                  {limits(v).map((limit) => <div key={limit} className="text-xs text-muted-foreground">{limit}</div>)}
                </div>
                <Button
                  size="sm"
                  variant="secondary"
                  icon={RotateCcw}
                  disabled={busy}
                  onClick={() => {
                    if (!window.confirm([t('pages:waf.versions.confirmRestore', { version: v.version, name: policy.name }), ...limits(v)].join('\n\n'))) return
                    void run(policy.name, async () => {
                      await waf.ruleVersions.restore(policy.id, v.id)
                      await onRestored()
                    }, t('pages:waf.versions.restored', { version: v.version }))
                  }}
                >
                  {t('pages:waf.versions.restore')}
                </Button>
                <IconButton
                  icon={Trash2}
                  variant="danger"
                  aria-label={t('common:actions.delete')}
                  onClick={() => void confirmDelete(t('pages:waf.versions.confirmDelete', { version: v.version }), () => waf.ruleVersions.remove(v.id), reload)}
                />
              </li>
            ))}
          </ul>
        )}

        {data && (
          <MoreOptions title={t('pages:businessLogic.sections.more')} used={false}>
            <div className="flex flex-wrap items-end gap-2">
              <Field label={t('pages:waf.versions.max')} htmlFor={`${id}-max`}>
                <input id={`${id}-max`} type="number" min={0} className="input !w-28" value={max ?? data.max} onChange={(e) => setMax(e.target.value)} />
              </Field>
              <Button
                variant="secondary"
                disabled={busy || max === null || !/^\d+$/.test(max)}
                onClick={() => void run(t('pages:waf.versions.max'), async () => {
                  await waf.ruleVersions.setMax(Number(max))
                  setMax(null)
                  await reload()
                })}
              >
                {t('common:actions.save')}
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">{t('pages:waf.versions.maxHint')}</p>
          </MoreOptions>
        )}
      </div>
    </Modal>
  )
}
