import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { CipherSuite, isBaseline } from '../../lib/ciphers'
import { notifyConfigChanged } from '../../lib/configStatus'
import { ciphers, listeners } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { EmptyRow, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import CipherDialog from './CipherDialog'

interface Listener { name: string; cipher_suite_id?: number | null }

const load = async () => {
  const [suites, all] = await Promise.all([ciphers.list(), listeners.list()])
  return { suites: (suites.data ?? []) as CipherSuite[], listeners: (all.data ?? []) as Listener[] }
}

export default function CiphersTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ suite?: CipherSuite } | null>(null)

  const usedBy = (suite: CipherSuite) => (data?.listeners ?? []).filter((one) => one.cipher_suite_id === suite.id).map(({ name }) => name).join(', ')
  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }
  const save = async (fields: Omit<CipherSuite, 'id'>) => {
    if (dialog?.suite) await ciphers.update(dialog.suite.id, { ...fields })
    else await ciphers.create({ ...fields })
    await changed()
  }
  const remove = (suite: CipherSuite) => {
    const names = usedBy(suite)
    const question = names ? t('pages:ciphers.confirmDeleteUsed', { name: suite.name, listeners: names }) : t('pages:ciphers.confirmDelete', { name: suite.name })
    void confirmDelete(question, () => ciphers.remove(suite.id), changed)
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:ciphers.title')} description={t('pages:ciphers.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:ciphers.addCipherSuite')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[44rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="ps-4">{t('pages:ciphers.tableHeaders.name')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.baseline')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.minTls')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.quantumSafe')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.usedBy')}</Th>
              <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {data.suites.length === 0 && <EmptyRow colSpan={6}>{t('pages:ciphers.empty')}</EmptyRow>}
            {data.suites.map((suite) => (
              <tr key={suite.id} className="border-b border-border last:border-0">
                <td className="py-2.5 pe-4 ps-4 font-medium [overflow-wrap:anywhere]">{suite.name}</td>
                <td className="py-2.5 pe-4">{isBaseline(suite.baseline) ? t(`pages:ciphers.baselines.${suite.baseline}.label`) : suite.baseline}</td>
                <td className="py-2.5 pe-4">{suite.min_tls_version.replace('TLSv', 'TLS ')}</td>
                <td className="py-2.5 pe-4">{t(suite.quantum_safe ? 'common:actions.yes' : 'common:actions.no')}</td>
                <td className="py-2.5 pe-4 text-muted-foreground [overflow-wrap:anywhere]">{usedBy(suite) || t('pages:ciphers.unused')}</td>
                <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                  <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ suite })} />
                  <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(suite)} />
                </td>
              </tr>
            ))}
          </tbody>
        </TableCard>
      )}
      {dialog && <CipherDialog suite={dialog.suite} onSave={save} onClose={() => setDialog(null)} />}
    </div>
  )
}
