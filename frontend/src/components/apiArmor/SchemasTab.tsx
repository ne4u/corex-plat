import { useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2, Upload } from 'lucide-react'
import { apiArmor } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import { useNotifications } from '../../contexts/NotificationContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { METHODS, Schema, Spec } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { EmptyRow, SecondLine, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, Switch } from '../ui'
import LearnDialog, { LearnData } from './LearnDialog'
import SchemaDialog from './SchemaDialog'
import SpecDialog, { SpecData } from './SpecDialog'
import { AppliesTo, EndpointName, LoadState, Pager, TabProps } from './shared'

const PAGE = 50

type Dialog = { kind: 'import' } | { kind: 'learn' } | { kind: 'edit'; schema: Schema }

export default function SchemasTab({ base }: TabProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDate } = useDateTime()
  const { addNotification } = useNotifications()
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [query, setQuery] = useState('')
  const [method, setMethod] = useState('')
  /** The ID of a spec, or "learned". */
  const [source, setSource] = useState('')
  const [page, setPage] = useState(0)

  const { data, error, reload } = useLoad(useCallback(async () => {
    const [specs, schemas] = await Promise.all([apiArmor.specs.list(), apiArmor.schemas.list()])
    return { specs: specs.data as Spec[], schemas: schemas.data as Schema[] }
  }, []))

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const specs = data?.specs ?? []
  const words = query.trim().toLowerCase()
  const found = (data?.schemas ?? []).filter((s) => (!method || s.method === method)
    && (!source || (source === 'learned' ? s.source === 'learned' : String(s.spec_id) === source))
    && `${s.path} ${s.name}`.toLowerCase().includes(words))
  const learned = (data?.schemas ?? []).filter((s) => s.source === 'learned').length
  const current = Math.min(page, Math.max(0, Math.ceil(found.length / PAGE) - 1))
  const filter = (set: (value: string) => void) => (value: string) => { set(value); setPage(0) }
  const close = () => setDialog(null)

  const importSpec = async (spec: SpecData) => {
    const { name, schema_count }: Spec = (await apiArmor.specs.create({ ...spec })).data
    addNotification({ type: 'success', title: name, message: t('pages:apiArmor.specs.imported', { count: schema_count }) })
    await changed()
  }

  const learn = async (example: LearnData) => {
    await apiArmor.schemas.learn({ ...example })
    await changed()
  }

  // The API wants the whole schema, and changes these two.
  const update = async (schema: Schema, change: Partial<Pick<Schema, 'schema_def' | 'enabled'>>) => {
    await apiArmor.schemas.update(schema.id, { ...schema, ...change })
    await changed()
  }

  const removeAll = () => confirmDelete(t('pages:apiArmor.schemas.confirmDeleteAll', { count: learned }), apiArmor.schemas.deleteLearned, changed)

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <TabHeader title={t('pages:apiArmor.specs.title')} description={t('pages:apiArmor.specs.about')}>
          <Button icon={Upload} onClick={() => setDialog({ kind: 'import' })}>{t('pages:apiArmor.specs.import')}</Button>
        </TabHeader>
        <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
        {data && (
          <TableCard className={specs.length > 0 ? 'min-w-[44rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-[34%] ps-4">{t('common:table.name')}</Th>
                <Th>{t('pages:apiArmor.scope.title')}</Th>
                <Th className="w-32">{t('pages:apiArmor.tabs.schemas')}</Th>
                <Th className="w-32">{t('pages:apiArmor.specs.added')}</Th>
                <Th className="w-14"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {specs.length === 0 && <EmptyRow colSpan={5}>{t('pages:apiArmor.specs.none')}</EmptyRow>}
              {specs.map((spec) => (
                <tr key={spec.id} className="border-b border-border align-top last:border-0">
                  <td className="py-3 pe-4 ps-4 font-medium [overflow-wrap:anywhere]">
                    {spec.name}
                    {spec.version && <SecondLine>{t('pages:apiArmor.specs.version', { version: spec.version })}</SecondLine>}
                  </td>
                  <td className="py-3 pe-4"><AppliesTo base={base} listenerIds={spec.listener_ids} backendIds={spec.backend_ids} /></td>
                  <td className="py-3 pe-4 tabular-nums">
                    {spec.schema_count > 0
                      ? <button type="button" className="text-primary hover:underline" aria-label={t('pages:apiArmor.specs.showSchemas', { name: spec.name })} onClick={() => filter(setSource)(String(spec.id))}>{spec.schema_count}</button>
                      : 0}
                  </td>
                  <td className="py-3 pe-4">{spec.created_at ? formatDate(spec.created_at) : '–'}</td>
                  <td className="py-3 pe-4 text-end">
                    <IconButton
                      icon={Trash2}
                      variant="danger"
                      aria-label={t('common:actions.delete')}
                      onClick={() => void confirmDelete(t('pages:apiArmor.specs.confirmDelete', { name: spec.name, count: spec.schema_count }), () => apiArmor.specs.delete(spec.id), async () => {
                        if (source === String(spec.id)) setSource('')
                        await changed()
                      })}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </TableCard>
        )}
      </div>

      {data && (
        <div className="space-y-4">
          <TabHeader title={t('pages:apiArmor.schemas.title')} count={t('pages:apiArmor.schemas.count', { count: found.length })} description={t('pages:apiArmor.schemas.about')}>
            {learned > 0 && <Button variant="ghost" className="text-red-400" icon={Trash2} onClick={() => void removeAll()}>{t('pages:apiArmor.schemas.deleteAll')}</Button>}
            <Button variant="secondary" icon={Plus} onClick={() => setDialog({ kind: 'learn' })}>{t('pages:apiArmor.schemas.learn')}</Button>
          </TabHeader>
          {data.schemas.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <input type="search" className="input !w-80 max-w-full" aria-label={t('pages:apiArmor.schemas.search')} placeholder={t('pages:apiArmor.schemas.search')} value={query} onChange={(e) => filter(setQuery)(e.target.value)} />
              <select className="input !w-auto" aria-label={t('pages:apiArmor.method')} value={method} onChange={(e) => filter(setMethod)(e.target.value)}>
                <option value="">{t('pages:apiArmor.allMethods')}</option>
                {METHODS.map((name) => <option key={name}>{name}</option>)}
              </select>
              <select className="input !w-auto max-w-xs" aria-label={t('pages:apiArmor.schemas.source')} value={source} onChange={(e) => filter(setSource)(e.target.value)}>
                <option value="">{t('pages:apiArmor.schemas.allSources')}</option>
                <option value="learned">{t('pages:apiArmor.schemas.learned')}</option>
                {specs.map((spec) => <option key={spec.id} value={spec.id}>{spec.name}</option>)}
              </select>
            </div>
          )}
          <TableCard className={found.length > 0 ? 'min-w-[48rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-[45%] ps-4">{t('pages:apiArmor.endpoint')}</Th>
                <Th>{t('pages:apiArmor.schemas.source')}</Th>
                <Th className="w-28">{t('pages:apiArmor.schemas.inUse')}</Th>
                <Th className="w-24"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {found.length === 0 && <EmptyRow colSpan={4}>{t(data.schemas.length > 0 ? 'common:table.noResults' : 'pages:apiArmor.schemas.none')}</EmptyRow>}
              {found.slice(current * PAGE, (current + 1) * PAGE).map((schema) => {
                const endpoint = `${schema.method} ${schema.path}`
                return (
                  <tr key={schema.id} className="border-b border-border align-top last:border-0">
                    <td className="py-3 pe-4 ps-4"><EndpointName method={schema.method} path={schema.path} /></td>
                    <td className="py-3 pe-4 [overflow-wrap:anywhere]">
                      {schema.source === 'learned' ? (
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge size="sm" variant="info">{t('pages:apiArmor.schemas.learned')}</Badge>
                          <span className="text-muted-foreground">{t('pages:apiArmor.samples', { count: schema.sample_count, n: schema.sample_count.toLocaleString() })}</span>
                        </div>
                      ) : (
                        <>
                          {specs.find((spec) => spec.id === schema.spec_id)?.name ?? 'OpenAPI'}
                          <SecondLine className="whitespace-normal">{schema.name}</SecondLine>
                        </>
                      )}
                    </td>
                    <td className="py-3 pe-4">
                      <Switch
                        aria-label={t('pages:apiArmor.schemas.use', { endpoint })}
                        checked={schema.enabled}
                        disabled={busy}
                        onChange={(enabled) => void run(endpoint, () => update(schema, { enabled }))}
                      />
                    </td>
                    <td className="py-3 pe-4">
                      <div className="flex justify-end gap-1">
                        <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => setDialog({ kind: 'edit', schema })} />
                        {schema.source === 'learned' && (
                          <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:apiArmor.schemas.confirmDelete', { endpoint }), () => apiArmor.schemas.delete(schema.id), changed)} />
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
          <Pager page={current} size={PAGE} total={found.length} onPage={setPage} />
        </div>
      )}

      {dialog?.kind === 'import' && <SpecDialog base={base} taken={specs.map((spec) => spec.name)} onSave={importSpec} onClose={close} />}
      {dialog?.kind === 'learn' && <LearnDialog onSave={learn} onClose={close} />}
      {dialog?.kind === 'edit' && <SchemaDialog schema={dialog.schema} onSave={({ schema_def }) => update(dialog.schema, { schema_def })} onClose={close} />}
    </div>
  )
}
