import { Fragment, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy, FileCode, Pencil, Plus, RefreshCw, Stethoscope, Trash2 } from 'lucide-react'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { notifyConfigChanged } from '../../lib/configStatus'
import { Destination, DestinationData, destinationName, placeOf, problemOf, problemWords, startOptions } from '../../lib/logDestinations'
import { cn } from '../../lib/utils'
import { getErrorDetail, vector } from '../../services/api'
import { LoadState } from '../apiArmor/shared'
import Modal from '../Modal'
import { EmptyRow, SecondLine, TableCard, TabHeader, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import CheckResult, { Checked } from './CheckResult'
import DestinationDialog from './DestinationDialog'

interface VectorStatus { available?: boolean; running?: boolean; error?: string | null }

const load = () => vector.pipeline().then(({ data }) => ({ destinations: (data.sinks ?? []) as Destination[], status: (data.vector_status ?? {}) as VectorStatus }))

/** Where the logs go to: "sinks" of Vector, in the API. */
export default function ForwardingTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { data, error, reload } = useLoad(load)
  const { busy, run } = useAction()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<{ destination?: Destination } | null>(null)
  const [config, setConfig] = useState<string | null>(null)
  /** "all" is the whole configuration, a number is one destination. */
  const [checking, setChecking] = useState<'all' | number | null>(null)
  const [checked, setChecked] = useState<{ what: 'all' | number; result: Checked } | null>(null)

  const changed = async () => {
    setChecked(null)
    await reload()
    void notifyConfigChanged()
  }

  const check = async (what: 'all' | number, request: () => Promise<Checked>) => {
    setChecking(what)
    setChecked(null)
    const result = await request().catch((err) => ({ ok: false, output: getErrorDetail(err, t('common:errors.requestFailed')) }))
    setChecked({ what, result })
    setChecking(null)
  }
  const checkAll = () => void check('all', () => vector.validate().then(({ data: d }) => ({ ok: d.valid, output: d.output ?? '' })))
  const checkOne = ({ id, name, type, source, options }: Destination) =>
    void check(id, () => vector.testSink({ sink_id: id, name, type, source, options }).then(({ data: d }) => ({ ok: d.ok, output: d.output ?? '' })))

  const save = async (fields: DestinationData) => {
    if (dialog?.destination) await vector.updateSink(dialog.destination.id, { ...fields })
    else await vector.createSink({ ...fields })
    await changed()
  }
  const toggle = ({ id, ...fields }: Destination, enabled: boolean) => {
    // One that is off can be incomplete, and the server does not notice all that is missing.
    const problem = enabled && problemOf(fields.type, startOptions({ ...fields }), true)
    if (problem) return addNotification({ type: 'error', title: fields.name, message: problemWords(t, problem) })
    void run(fields.name, async () => {
      await vector.updateSink(id, { ...fields, enabled })
      await changed()
    })
  }
  const restart = () => {
    if (!window.confirm(t('pages:logs.forwarding.confirmRestart'))) return
    void run(t('pages:logs.forwarding.restart'), async () => {
      await vector.restart()
      await reload()
    }, t('pages:logs.forwarding.restarted'))
  }

  const { destinations = [], status = {} } = data ?? {}
  const waiting = checking !== null
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:logs.tabs.forwarding')} description={t('pages:logs.forwarding.description')}>
        <Button icon={Plus} disabled={!data} onClick={() => setDialog({})}>{t('pages:logs.forwarding.add')}</Button>
      </TabHeader>

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <>
          {!status.running && destinations.some(({ enabled }) => enabled) && (
            <Warning>{t('pages:logs.forwarding.notForwarded')} {status.error && <bdi dir="ltr" className="text-xs text-muted-foreground">{status.error}</bdi>}</Warning>
          )}

          <TableCard className="min-w-[48rem]">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('common:table.name')}</Th>
                <Th>{t('pages:logs.forwarding.type')}</Th>
                <Th>{t('pages:logs.forwarding.source')}</Th>
                <Th>{t('common:status.on')}</Th>
                <Th className="w-28"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {destinations.length === 0 && <EmptyRow colSpan={5}>{t('pages:logs.forwarding.empty')}</EmptyRow>}
              {destinations.map((one) => {
                const result = checked?.what === one.id ? checked.result : null
                return (
                  <Fragment key={one.id}>
                    <tr className={cn('align-top', !result && 'border-b border-border last:border-0')}>
                      <td className="py-2.5 pe-4 ps-4 font-medium [overflow-wrap:anywhere]">{one.name}</td>
                      <td className="py-2.5 pe-4">
                        {destinationName(one.type)}
                        <SecondLine className="!whitespace-normal [overflow-wrap:anywhere]"><bdi dir="ltr">{placeOf(one)}</bdi></SecondLine>
                      </td>
                      <td className="py-2.5 pe-4">{t(`pages:logs.sources.${one.source}`, { defaultValue: one.source })}</td>
                      <td className="py-2.5 pe-4"><Switch aria-label={`${t('pages:logs.forwarding.enabled')}: ${one.name}`} checked={one.enabled} disabled={busy} onChange={(on) => toggle(one, on)} /></td>
                      <td className="whitespace-nowrap py-2.5 pe-4 text-end">
                        <IconButton size="md" icon={checking === one.id ? RefreshCw : Stethoscope} className={cn(checking === one.id && '[&>svg]:animate-spin')} disabled={waiting} aria-label={t('pages:logs.forwarding.check')} onClick={() => checkOne(one)} />
                        <IconButton size="md" icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ destination: one })} />
                        <IconButton size="md" icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:logs.forwarding.confirmDelete', { name: one.name }), () => vector.removeSink(one.id), changed)} />
                      </td>
                    </tr>
                    {result && (
                      <tr className="border-b border-border last:border-0">
                        <td colSpan={5} className="px-4 pb-4"><CheckResult result={result} onDismiss={() => setChecked(null)} /></td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </TableCard>

          <section className="space-y-3 rounded-lg border border-border bg-card p-4 shadow-sm">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
              <h4 className="font-medium">Vector</h4>
              <Badge size="sm" variant={status.running ? 'success' : status.available ? 'warning' : 'error'}>
                {t(`pages:logs.forwarding.${status.running ? 'running' : status.available ? 'stopped' : 'notFound'}`)}
              </Badge>
              <div className="ms-auto flex flex-wrap items-center gap-1">
                <Button size="sm" variant="ghost" icon={FileCode} disabled={busy} onClick={() => void run(t('pages:logs.forwarding.showConfig'), async () => setConfig((await vector.preview()).data.config ?? ''))}>
                  {t('pages:logs.forwarding.showConfig')}
                </Button>
                <Button size="sm" variant="ghost" icon={Stethoscope} disabled={waiting} onClick={checkAll}>{t(checking === 'all' ? 'pages:logs.forwarding.checking' : 'pages:logs.forwarding.checkConfig')}</Button>
                <Button size="sm" variant="ghost" icon={RefreshCw} disabled={busy} onClick={restart}>{t('pages:logs.forwarding.restart')}</Button>
              </div>
            </div>
            <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:logs.forwarding.vector')}</p>
            {checked?.what === 'all' && <CheckResult result={checked.result} onDismiss={() => setChecked(null)} />}
          </section>
        </>
      )}

      {dialog && <DestinationDialog destination={dialog.destination} others={destinations.filter(({ id }) => id !== dialog.destination?.id)} onSave={save} onClose={() => setDialog(null)} />}
      {config !== null && <ConfigDialog config={config} onClose={() => setConfig(null)} />}
    </div>
  )
}

function ConfigDialog({ config, onClose }: { config: string; onClose: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const [copied, setCopied] = useState(false)
  return (
    <Modal open size="xl" onClose={onClose} title={t('pages:logs.forwarding.config')}>
      <div className="space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:logs.forwarding.configHint')}</p>
          {/* Browsers have no clipboard on plain HTTP. */}
          {navigator.clipboard && config && (
            <Button size="sm" variant="secondary" icon={copied ? Check : Copy} onClick={() => void navigator.clipboard.writeText(config).then(() => setCopied(true))}>{t(copied ? 'pages:mcpGateway.copied' : 'pages:mcpGateway.copy')}</Button>
          )}
        </div>
        {config
          ? <pre dir="ltr" className="overflow-x-auto whitespace-pre-wrap rounded-lg border border-border bg-background p-3 font-mono text-xs [overflow-wrap:anywhere]">{config}</pre>
          : <p className="text-sm text-muted-foreground">{t('common:table.empty')}</p>}
      </div>
    </Modal>
  )
}
