import { ReactNode, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlignJustify, Copy, Pencil, Plus, Trash2 } from 'lucide-react'
import { backendRules, backends, getErrorDetail, listeners, requestHeaders, responseHeaders } from '../services/api'
import { ConditionWords } from '../components/headers/ConditionField'
import HeaderDialog, { HeaderData } from '../components/headers/HeaderDialog'
import HstsDialog from '../components/headers/HstsDialog'
import { EmptyRow, Problem, SecondLine, TabHeader, TableCard, Th } from '../components/pageProtect/layout'
import { ListenerOption } from '../components/redirects/ListenerField'
import { Button, IconButton } from '../components/ui'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { notifyConfigChanged } from '../lib/configStatus'
import {
  ageName, backendIds, HeaderBackend, HeaderKind, HeaderRule, HSTS, HstsGroup, hstsGroups, hstsValue, isHsts, isHttp, isReplaced, listenerIds,
  readCondition,
} from '../lib/headers'

interface Data {
  response: HeaderRule[]
  request: HeaderRule[]
  backends: HeaderBackend[]
  listeners: (ListenerOption & { default_backend_id?: number | null })[]
  routes: { listener_id: number; backend_id: number }[]
}

type Dialog = { kind: HeaderKind; rule?: HeaderRule; isNew: boolean } | { kind: 'hsts'; group?: HstsGroup }

interface Row {
  key: string
  header: string
  cells: ReactNode[]
  onEdit: () => void
  onCopy?: () => void
  onDelete?: () => void
}

// More names than this make a row too high.
const NAMES = 3

const Code = ({ children }: { children: string }) => <span className="font-mono text-xs [overflow-wrap:anywhere]">{children}</span>

export default function Headers() {
  const { t } = useTranslation(['pages', 'common', 'nav'])
  const confirmDelete = useConfirmedDelete()
  const [data, setData] = useState<Data | null>(null)
  const [loadError, setLoadError] = useState('')
  const [dialog, setDialog] = useState<Dialog | null>(null)

  const load = useCallback(async () => {
    try {
      const [response, request, pools, edges, routes] = await Promise.all([
        responseHeaders.list(), requestHeaders.list(), backends.list(), listeners.list(), backendRules.list(),
      ])
      const byName = [...(pools.data as HeaderBackend[])].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
      setData({ response: response.data, request: request.data, backends: byName, listeners: edges.data, routes: routes.data })
      setLoadError('')
    } catch (err) {
      setLoadError(getErrorDetail(err, t('common:errors.loadFailed')))
    }
  }, [t])

  useEffect(() => { void load() }, [load])

  const changed = async () => {
    await load()
    void notifyConfigChanged()
  }

  const save = async (kind: HeaderKind, id: number | undefined, fields: HeaderData) => {
    const api = kind === 'response' ? responseHeaders : requestHeaders
    await (id === undefined ? api.create(fields) : api.update(id, fields))
    await changed()
  }

  const saveHsts = async (policy: HeaderData) => {
    await responseHeaders.setHsts(policy)
    await changed()
  }

  const sites = data?.backends.filter(isHttp) ?? []
  const groups = hstsGroups(data?.backends ?? [])
  const listenerNames = (ids: number[]) => ids.map((id) => data?.listeners.find((l) => l.id === id)?.name ?? `#${id}`).join(', ')
  const behind = (ids: number[]) => [...new Set([
    ...(data?.listeners ?? []).filter((l) => ids.includes(l.id)).map((l) => l.default_backend_id),
    ...(data?.routes ?? []).filter((route) => ids.includes(route.listener_id)).map((route) => route.backend_id),
  ])].filter((id): id is number => sites.some((site) => site.id === id))

  const shorten = (names: string[]) => {
    const more = names.length - NAMES
    // "and 1 more" is as long as the name.
    return more > 1 ? t('pages:headers.andMore', { names: names.slice(0, NAMES).join(', '), count: more }) : names.join(', ')
  }
  const backendNames = (names: string[] | null) => names
    ? <span title={names.join(', ')}>{shorten(names)}</span>
    : <span className="text-muted-foreground">{t('common:scope.all')}</span>

  const sends = (action: string, value: string) => (
    <>
      <div className="text-xs text-muted-foreground">{t(`pages:headers.does.${action === 'add' || action === 'del' ? action : 'override'}`)}</div>
      {action !== 'del' && <Code>{value}</Code>}
    </>
  )

  const when = (rule: HeaderRule) => {
    const text = rule.condition_text ?? rule.condition?.trim()
    if (!text) return <span className="text-muted-foreground">{t('pages:headers.always')}</span>
    const condition = readCondition(text)
    return condition ? <ConditionWords condition={condition} code={(value) => <Code>{value}</Code>} /> : <Code>{text}</Code>
  }

  const ruleRow = (kind: HeaderKind, rule: HeaderRule): Row => {
    const ids = backendIds(rule)
    const limit = listenerIds(rule)
    const api = kind === 'response' ? responseHeaders : requestHeaders
    return {
      key: String(rule.id),
      header: rule.header,
      cells: [
        <>
          {sends(rule.action, rule.value)}
          {rule.problem && <Problem>{rule.problem}</Problem>}
          {!rule.problem && isReplaced(rule, data?.[kind] ?? []) && <Problem>{t('pages:headers.replaced')}</Problem>}
          {kind === 'response' && isHsts(rule.header) && !rule.problem && <SecondLine className="whitespace-normal">{t('pages:headers.hsts.byRule')}</SecondLine>}
        </>,
        when(rule),
        <>
          {backendNames(ids.length === 0 ? null : ids.map((id) => data?.backends.find((b) => b.id === id)?.name ?? `#${id}`).sort())}
          {limit.length > 0 && <SecondLine className="whitespace-normal">{t('pages:headers.limit.only', { names: listenerNames(limit) })}</SecondLine>}
        </>,
      ],
      onEdit: () => setDialog({ kind, rule, isNew: false }),
      onCopy: () => setDialog({ kind, rule, isNew: true }),
      onDelete: () => void confirmDelete(t('pages:headers.confirmDelete', { header: rule.header }), () => api.remove(rule.id), changed),
    }
  }

  const hstsRow = (group: HstsGroup): Row => {
    const { policy } = group
    const names = group.backends.length === sites.length ? null : group.backends.map((backend) => backend.name)
    const age = policy && ageName(policy.max_age)
    return {
      key: `hsts-${policy ? hstsValue(policy) : 'off'}`,
      header: HSTS,
      cells: policy ? [
        <>
          {sends('override', hstsValue(policy))}
          <SecondLine className="whitespace-normal">
            {t(policy.max_age === 0 ? 'pages:headers.hsts.forget' : 'pages:headers.hsts.words', {
              age: age ? t(`pages:headers.hsts.ages.${age}`) : t('pages:headers.hsts.inSeconds', { count: policy.max_age }),
            })}
          </SecondLine>
        </>,
        t('pages:headers.hsts.when'),
        backendNames(names),
      ] : [
        <span className="text-muted-foreground">{t('pages:headers.hsts.off')}</span>,
        <span className="text-muted-foreground">–</span>,
        backendNames(names),
      ],
      onEdit: () => setDialog({ kind: 'hsts', group }),
      onDelete: policy ? () => void confirmDelete(
        t('pages:headers.hsts.confirmOff', { names: shorten(group.backends.map((b) => b.name)) }),
        () => responseHeaders.setHsts({ backend_ids: [], off_backend_ids: group.backends.map((b) => b.id) }),
        changed,
      ) : undefined,
    }
  }

  const table = (rows: Row[], empty: string) => (
    <TableCard className={rows.length > 0 ? 'min-w-[56rem] table-fixed' : undefined}>
      <thead className="border-b border-border text-muted-foreground">
        <tr>
          <Th className="w-56 ps-4">{t('pages:headers.tableHeaders.header')}</Th>
          <Th className="w-[28%]">{t('pages:headers.tableHeaders.value')}</Th>
          <Th>{t('pages:headers.when')}</Th>
          <Th className="w-[17%]">{t('pages:headers.backends')}</Th>
          <Th className="w-32 text-end">{t('common:table.actions')}</Th>
        </tr>
      </thead>
      <tbody>
        {rows.length === 0 && <EmptyRow colSpan={5}>{empty}</EmptyRow>}
        {rows.map((row) => (
          <tr key={row.key} className="border-b border-border align-top last:border-0">
            <td className="py-3 pe-4 ps-4 font-mono text-xs font-medium leading-5 [overflow-wrap:anywhere]">{row.header}</td>
            {row.cells.map((cell, i) => <td key={i} className="py-3 pe-4 [overflow-wrap:anywhere]">{cell}</td>)}
            <td className="py-3 pe-4">
              {/* Each button has its column, also where another one is missing. */}
              <div className="grid grid-cols-[repeat(3,1.375rem)] items-center justify-end gap-1">
                <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={row.onEdit} />
                {row.onCopy ? <IconButton icon={Copy} aria-label={t('common:actions.duplicate')} onClick={row.onCopy} /> : <span />}
                {row.onDelete ? <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={row.onDelete} /> : <span />}
              </div>
            </td>
          </tr>
        ))}
      </tbody>
    </TableCard>
  )

  // The rules for one header stay in the order of the gateway.
  const byHeader = (rows: Row[]) => rows.sort((a, b) => a.header.toLowerCase().localeCompare(b.header.toLowerCase()))
  const response = byHeader([...groups.map(hstsRow), ...(data?.response ?? []).map((rule) => ruleRow('response', rule))])
  const request = byHeader((data?.request ?? []).map((rule) => ruleRow('request', rule)))
  const close = () => setDialog(null)

  return (
    <div className="space-y-8">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><AlignJustify className="h-5 w-5 text-primary" /> {t('nav:items.headers')}</h2>

      {loadError && <p role="alert" className="text-sm text-red-400">{loadError}</p>}
      {!data && !loadError && <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>}

      {data && (
        <>
          <section className="space-y-3">
            <TabHeader title={t('pages:headers.responseHeaders')} count={String(response.length)} description={t('pages:headers.responseHelp')}>
              <Button icon={Plus} onClick={() => setDialog({ kind: 'response', isNew: true })}>{t('pages:headers.addResponse')}</Button>
            </TabHeader>
            {table(response, t('pages:headers.noResponse'))}
          </section>

          <section className="space-y-3">
            <TabHeader title={t('pages:headers.requestHeaders')} count={String(request.length)} description={t('pages:headers.requestHelp')}>
              <Button icon={Plus} onClick={() => setDialog({ kind: 'request', isNew: true })}>{t('pages:headers.addRequest')}</Button>
            </TabHeader>
            {table(request, t('pages:headers.noRequest'))}
          </section>
        </>
      )}

      {data && dialog?.kind === 'hsts' && (
        <HstsDialog group={dialog.group} backends={data.backends} onSave={saveHsts} onClose={close} />
      )}
      {data && dialog && dialog.kind !== 'hsts' && (
        <HeaderDialog
          kind={dialog.kind}
          rule={dialog.rule}
          isNew={dialog.isNew}
          backends={data.backends}
          behind={behind}
          listenerNames={listenerNames}
          onSave={(fields) => save(dialog.kind, dialog.isNew ? undefined : dialog.rule?.id, fields)}
          onHsts={() => setDialog({ kind: 'hsts', group: groups.length === 1 ? groups[0] : undefined })}
          onClose={close}
        />
      )}
    </div>
  )
}
