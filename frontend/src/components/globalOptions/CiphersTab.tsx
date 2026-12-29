import { Fragment, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, Pencil, Plus, Trash2 } from 'lucide-react'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { CipherSuite, DEFAULT_SUITE, isBaseline, listOf, onlyTls13, readCiphers, SuiteSettings, suiteOf, TlsListener, tlsVersions } from '../../lib/ciphers'
import { notifyConfigChanged } from '../../lib/configStatus'
import { cn } from '../../lib/utils'
import { ciphers, listeners } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import { Dot, SecondLine, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Button, IconButton } from '../ui'
import CipherDialog from './CipherDialog'
import CipherRating, { CipherList } from './CipherRating'

const load = async () => {
  const [suites, all] = await Promise.all([ciphers.list(), listeners.list()])
  return {
    suites: ((suites.data ?? []) as CipherSuite[]).sort((a, b) => a.name.localeCompare(b.name)),
    listeners: (all.data ?? []) as TlsListener[],
  }
}

export default function CiphersTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ suite?: CipherSuite } | null>(null)
  /** The suite whose ciphers are shown; 0 stands for the default. */
  const [opened, setOpened] = useState<number | null>(null)

  const usedBy = (suite?: CipherSuite) =>
    (data?.listeners ?? [])
      .filter((one) => (suite || one.ssl_enabled) && suiteOf(one, data!.suites)?.id === suite?.id)
      .map(({ name }) => name).join(', ')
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

  const row = (settings: SuiteSettings, suite?: CipherSuite) => {
    const key = suite?.id ?? 0
    const open = opened === key
    const { expression, supported } = readCiphers(listOf(settings))
    return (
      <Fragment key={key}>
        <tr className={cn('align-top', key !== 0 && 'border-t border-border')}>
          <td className="py-3 pe-4 ps-4">
            <div className="font-medium [overflow-wrap:anywhere]">{suite?.name ?? t('pages:ciphers.default.name')}</div>
            {!suite && <SecondLine className="whitespace-normal">{t('pages:ciphers.default.help')}</SecondLine>}
            <SecondLine className="whitespace-normal">
              {suite && <span>{isBaseline(suite.baseline) ? t(`pages:ciphers.baselines.${suite.baseline}.label`) : suite.baseline}</span>}
              {suite && !onlyTls13(settings) && <Dot />}
              {!onlyTls13(settings) && (
                <button type="button" aria-expanded={open} className="inline-flex items-center gap-0.5 text-primary hover:underline" onClick={() => setOpened(open ? null : key)}>
                  {expression ? t('pages:ciphers.showExpression') : t('pages:ciphers.showCiphers', { count: supported.length })}
                  <ChevronDown aria-hidden="true" className={cn('h-3.5 w-3.5 transition-transform', open && 'rotate-180')} />
                </button>
              )}
            </SecondLine>
          </td>
          <td className="py-3 pe-4"><CipherRating suite={settings} /></td>
          <td className="whitespace-nowrap py-3 pe-4"><bdi dir="ltr">{tlsVersions(settings)}</bdi></td>
          <td className="py-3 pe-4 [overflow-wrap:anywhere]">{usedBy(suite) || <span className="text-muted-foreground">{t('pages:ciphers.unused')}</span>}</td>
          <td className="whitespace-nowrap py-2 pe-4 text-end">
            {suite && (
              <>
                <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ suite })} />
                <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(suite)} />
              </>
            )}
          </td>
        </tr>
        {open && !onlyTls13(settings) && (
          <tr><td colSpan={5} className="px-4 pb-4"><div className="rounded-lg bg-background p-4"><CipherList suite={settings} /></div></td></tr>
        )}
      </Fragment>
    )
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:ciphers.title')} description={t('pages:ciphers.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:ciphers.addCipherSuite')}</Button>
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <TableCard className="min-w-[46rem]">
          <thead className="border-b border-border text-muted-foreground">
            <tr>
              <Th className="w-[30%] ps-4">{t('pages:ciphers.tableHeaders.name')}</Th>
              <Th className="w-[30%]">{t('pages:ciphers.tableHeaders.security')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.versions')}</Th>
              <Th>{t('pages:ciphers.tableHeaders.usedBy')}</Th>
              <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
            </tr>
          </thead>
          <tbody>
            {row(DEFAULT_SUITE)}
            {data.suites.map((suite) => row(suite, suite))}
          </tbody>
        </TableCard>
      )}
      {dialog && <CipherDialog suite={dialog.suite} onSave={save} onClose={() => setDialog(null)} />}
    </div>
  )
}
