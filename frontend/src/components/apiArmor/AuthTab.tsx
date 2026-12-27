import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import { apiArmor } from '../../services/api'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { algorithmName, AuthPolicy, KeyList } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { EmptyRow, Problem, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import KeyListDialog, { KeyListData } from './KeyListDialog'
import PolicyDialog, { PolicyData } from './PolicyDialog'
import { AppliesTo, LoadState, TabProps } from './shared'

type Dialog = { kind: 'policy'; policy?: AuthPolicy } | { kind: 'keys'; list?: KeyList }

const FAILURE_BADGE = { block: 'default', challenge: 'info', log_only: 'warning' } as const

export default function AuthTab({ base }: TabProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<Dialog | null>(null)

  const { data, error, reload } = useLoad(useCallback(async () => {
    const [policies, keyLists] = await Promise.all([
      apiArmor.authPolicies.list(),
      // Not for everyone who may see the policies.
      apiArmor.apiKeyLists.list().then((res) => res.data as KeyList[]).catch(() => null),
    ])
    return { policies: policies.data as AuthPolicy[], keyLists }
  }, []))

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const policies = data?.policies ?? []
  const keyLists = data?.keyLists ?? null
  const close = () => setDialog(null)

  const savePolicy = async (fields: PolicyData) => {
    if (dialog?.kind === 'policy' && dialog.policy) await apiArmor.authPolicies.update(dialog.policy.id, { ...fields })
    else await apiArmor.authPolicies.create({ ...fields })
    await changed()
  }

  const saveKeys = async (fields: KeyListData) => {
    if (dialog?.kind === 'keys' && dialog.list) await apiArmor.apiKeyLists.update(dialog.list.id, { ...fields })
    else await apiArmor.apiKeyLists.create({ ...fields })
    await changed()
  }

  const use = ({ id, ...policy }: AuthPolicy, enabled: boolean) => run(policy.name, async () => {
    await apiArmor.authPolicies.update(id, { ...policy, enabled })
    await changed()
  })

  /** Why no request passes. */
  const problem = (policy: AuthPolicy) => {
    if (policy.auth_type !== 'jwt' && keyLists) {
      const list = keyLists.find((one) => one.id === policy.api_key_list_id)
      if (!list) return t('pages:apiArmor.auth.problems.noList')
      if (list.entries.length === 0) return t('pages:apiArmor.auth.problems.emptyList', { name: list.name })
    }
    if (policy.auth_type !== 'api_key' && !policy.jwt_secret_env && !policy.jwt_jwks_url) return t('pages:apiArmor.auth.problems.noSecret')
    return ''
  }

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <TabHeader title={t('pages:apiArmor.auth.title')} description={t('pages:apiArmor.auth.about')}>
          <Button icon={Plus} onClick={() => setDialog({ kind: 'policy' })}>{t('pages:apiArmor.auth.add')}</Button>
        </TabHeader>
        <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
        {data && (
          <TableCard className={policies.length > 0 ? 'min-w-[56rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-[20%] ps-4">{t('common:table.name')}</Th>
                <Th>{t('pages:apiArmor.auth.checks')}</Th>
                <Th className="w-[20%]">{t('pages:apiArmor.scope.title')}</Th>
                <Th className="w-36">{t('pages:apiArmor.auth.onFailure')}</Th>
                <Th className="w-24">{t('common:table.enabled')}</Th>
                <Th className="w-24"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {policies.length === 0 && <EmptyRow colSpan={6}>{t('pages:apiArmor.auth.none')}</EmptyRow>}
              {policies.map((policy) => {
                const wrong = problem(policy)
                const list = keyLists?.find((one) => one.id === policy.api_key_list_id)
                return (
                  <tr key={policy.id} className="border-b border-border align-top last:border-0">
                    <td className="py-3 pe-4 ps-4 font-medium [overflow-wrap:anywhere]">{policy.name}</td>
                    <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                      {policy.auth_type !== 'api_key' && (
                        <div>
                          JWT <span className="text-muted-foreground">· {[algorithmName(policy.jwt_algorithm), policy.jwt_issuer, policy.jwt_audience].filter(Boolean).join(' · ')}</span>
                        </div>
                      )}
                      {policy.auth_type !== 'jwt' && (
                        <div>
                          {t('pages:apiArmor.auth.types.api_key')} <span className="text-muted-foreground">· {[policy.api_key_header || 'X-API-Key', list?.name].filter(Boolean).join(' · ')}</span>
                        </div>
                      )}
                      {wrong && <Problem>{wrong}</Problem>}
                    </td>
                    <td className="py-3 pe-4"><AppliesTo base={base} listenerIds={policy.listener_ids} backendIds={policy.backend_ids} /></td>
                    <td className="py-3 pe-4"><Badge size="sm" variant={FAILURE_BADGE[policy.on_failure]}>{t(`pages:apiArmor.auth.failure.${policy.on_failure}`)}</Badge></td>
                    <td className="py-3 pe-4">
                      <Switch aria-label={t('pages:apiArmor.auth.use', { name: policy.name })} checked={policy.enabled} disabled={busy} onChange={(enabled) => void use(policy, enabled)} />
                    </td>
                    <td className="py-3 pe-4">
                      <div className="flex justify-end gap-1">
                        <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ kind: 'policy', policy })} />
                        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:apiArmor.auth.confirmDelete', { name: policy.name }), () => apiArmor.authPolicies.delete(policy.id), changed)} />
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
        )}
        {policies.length > 1 && <p className="text-xs text-muted-foreground">{t('pages:apiArmor.auth.order')}</p>}
      </div>

      {data && (
        <div className="space-y-4">
          <TabHeader title={t('pages:apiArmor.keys.title')} description={t('pages:apiArmor.keys.about')}>
            {keyLists && <Button variant="secondary" icon={Plus} onClick={() => setDialog({ kind: 'keys' })}>{t('pages:apiArmor.keys.add')}</Button>}
          </TabHeader>
          <TableCard className={keyLists?.length ? 'min-w-[40rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-[45%] ps-4">{t('common:table.name')}</Th>
                <Th className="w-24">{t('pages:apiArmor.keys.keys')}</Th>
                <Th>{t('pages:apiArmor.keys.usedBy')}</Th>
                <Th className="w-24"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {!keyLists?.length && <EmptyRow colSpan={4}>{t(`pages:apiArmor.keys.${keyLists ? 'none' : 'hidden'}`)}</EmptyRow>}
              {keyLists?.map((list) => (
                <tr key={list.id} className="border-b border-border align-top last:border-0">
                  <td className="py-3 pe-4 ps-4 [overflow-wrap:anywhere]">
                    <span className="font-medium">{list.name}</span>
                    {list.description && <div className="mt-1 text-xs text-muted-foreground">{list.description}</div>}
                  </td>
                  <td className="py-3 pe-4 tabular-nums">{list.entries.length}</td>
                  <td className="py-3 pe-4 text-muted-foreground [overflow-wrap:anywhere]">
                    {policies.filter((policy) => policy.api_key_list_id === list.id).map((policy) => policy.name).join(', ') || '–'}
                  </td>
                  <td className="py-3 pe-4">
                    <div className="flex justify-end gap-1">
                      <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ kind: 'keys', list })} />
                      <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:apiArmor.keys.confirmDelete', { name: list.name, count: list.entries.length }), () => apiArmor.apiKeyLists.delete(list.id), changed)} />
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </TableCard>
        </div>
      )}

      {dialog?.kind === 'policy' && (
        <PolicyDialog base={base} policy={dialog.policy} keyLists={keyLists ?? []} taken={policies.filter((one) => one.id !== dialog.policy?.id).map((one) => one.name)} onSave={savePolicy} onClose={close} />
      )}
      {dialog?.kind === 'keys' && (
        <KeyListDialog list={dialog.list} taken={(keyLists ?? []).filter((one) => one.id !== dialog.list?.id).map((one) => one.name)} onSave={saveKeys} onClose={close} />
      )}
    </div>
  )
}
