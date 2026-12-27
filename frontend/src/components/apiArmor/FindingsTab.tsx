import { useCallback, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Download, MessageSquarePlus, RotateCcw, ScanSearch } from 'lucide-react'
import { apiArmor } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { Counts, Finding, SEVERITIES, Severity, SpecDiff as Diff, splitSubject } from '../../lib/apiArmor'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'
import { EmptyRow, TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, IconButton, SegmentedControl } from '../ui'
import { PiiPlace } from './EndpointsTab'
import { EndpointName, LoadState, Pager, TabProps } from './shared'
import SpecDiff from './SpecDiff'

const PAGE = 50
/** The most the API returns at once. */
const LIMIT = 2000
const BADGE: Record<Severity, 'error' | 'warning' | 'info' | 'default'> = { critical: 'error', high: 'error', medium: 'warning', low: 'info', info: 'default' }
const STATUSES = ['open', 'ack', 'resolved'] as const
type Status = typeof STATUSES[number]

export default function FindingsTab({ base, onOpen, onChanged }: TabProps & { onChanged: () => void }) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { busy, run } = useAction()
  const [status, setStatus] = useState<Status>('open')
  const [severity, setSeverity] = useState('')
  const [kind, setKind] = useState('')
  const [page, setPage] = useState(0)
  const [noting, setNoting] = useState<Finding | null>(null)

  const findings = useLoad(useCallback(async () => {
    const answer = (await apiArmor.discovery.findings({ status, limit: LIMIT })).data as { items: Finding[]; open_by_severity: Counts }
    return { ...answer, status }
  }, [status]))
  const diff = useLoad(useCallback(async () => (await apiArmor.discovery.diff()).data as Diff, []))

  // Never those of the status that was chosen before.
  const all = findings.data?.status === status ? findings.data.items : null
  const kinds = [...new Set((all ?? []).map((f) => f.kind))].sort()
  const found = (all ?? []).filter((f) => (!severity || f.severity === severity) && (!kind || f.kind === kind))
  const last = Math.max(0, Math.ceil(found.length / PAGE) - 1)
  const current = Math.min(page, last)
  const kindName = (name: string) => t(`pages:apiArmor.findings.kinds.${name}`, name)

  const filter = <T,>(set: (value: T) => void) => (value: T) => { set(value); setPage(0) }

  const changeStatus = (value: Status) => {
    filter(setStatus)(value)
    setSeverity('')
    setKind('')
  }

  const reload = async () => {
    await findings.reload()
    onChanged()
  }

  const mark = (finding: Finding, next: 'ack' | 'open') => run(kindName(finding.kind), async () => {
    await apiArmor.discovery.ackFinding(finding.id, { status: next })
    await reload()
  })

  const saveNote = async ({ note }: { note: string }) => {
    if (!noting) return
    await apiArmor.discovery.ackFinding(noting.id, { status: 'ack', note })
    await reload()
  }

  const title = t('pages:apiArmor.findings.title')
  const analyze = () => run(title, async () => {
    await apiArmor.discovery.analyze()
    await Promise.all([reload(), diff.reload()])
  }, t('pages:apiArmor.findings.analyzed'))

  const exportShadow = () => run(title, async () => {
    const url = URL.createObjectURL(new Blob([JSON.stringify((await apiArmor.discovery.openapiSkeleton('shadow')).data, null, 2)], { type: 'application/json' }))
    const a = document.createElement('a')
    a.href = url
    a.download = 'discovered-api.openapi.json'
    a.click()
    URL.revokeObjectURL(url)
  })

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <TabHeader title={t('pages:apiArmor.diff.title')} description={t('pages:apiArmor.diff.about')}>
          {!!diff.data?.shadow.length && (
            <Button variant="ghost" size="sm" icon={Download} disabled={busy} onClick={() => void exportShadow()}>{t('pages:apiArmor.diff.export')}</Button>
          )}
        </TabHeader>
        <LoadState loaded={!!diff.data} error={diff.error} onRetry={() => void diff.reload()} />
        {diff.data && <SpecDiff diff={diff.data} onOpen={onOpen} />}
      </div>

      <div className="space-y-4">
        <TabHeader title={title} count={all ? t('pages:apiArmor.findings.count', { count: found.length }) : undefined} description={t('pages:apiArmor.findings.about')}>
          <Button size="sm" icon={ScanSearch} disabled={busy} onClick={() => void analyze()}>{t('pages:apiArmor.findings.analyze')}</Button>
        </TabHeader>

        <div className="flex flex-wrap items-center gap-2">
          <SegmentedControl
            aria-label={t('common:table.status')}
            options={STATUSES.map((value) => ({ value, label: t(`pages:apiArmor.findings.statuses.${value}`) }))}
            value={status}
            onChange={changeStatus}
          />
          <select className="input !w-auto" aria-label={t('pages:apiArmor.findings.severity')} value={severity} onChange={(e) => filter(setSeverity)(e.target.value)}>
            <option value="">{t('pages:apiArmor.findings.allSeverities')}</option>
            {SEVERITIES.filter((name) => all?.some((f) => f.severity === name)).map((name) => (
              <option key={name} value={name}>{t(`pages:apiArmor.findings.severities.${name}`)} ({all?.filter((f) => f.severity === name).length})</option>
            ))}
          </select>
          <select className="input !w-auto" aria-label={t('pages:apiArmor.findings.kind')} value={kind} onChange={(e) => filter(setKind)(e.target.value)}>
            <option value="">{t('pages:apiArmor.findings.allKinds')}</option>
            {kinds.map((name) => <option key={name} value={name}>{kindName(name)} ({all?.filter((f) => f.kind === name).length})</option>)}
          </select>
        </div>

        <LoadState loaded={!!all} error={findings.error} onRetry={() => void findings.reload()} />
        {all && (
          <TableCard className={found.length > 0 ? 'min-w-[56rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-28 ps-4">{t('pages:apiArmor.findings.severity')}</Th>
                <Th>{t('pages:apiArmor.findings.finding')}</Th>
                <Th className="w-[32%]">{t('pages:apiArmor.endpoint')}</Th>
                <Th className="w-40">{t('pages:apiArmor.endpoints.cols.lastSeen')}</Th>
                <Th className="w-20"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {found.length === 0 && (
                <EmptyRow colSpan={5}>
                  {severity || kind ? t('common:table.noResults') : t(status !== 'open' ? 'pages:apiArmor.findings.noneHere' : base.discovery.enabled ? 'pages:apiArmor.findings.none' : 'pages:apiArmor.findings.off')}
                </EmptyRow>
              )}
              {found.slice(current * PAGE, (current + 1) * PAGE).map((finding) => {
                const { method, host, path } = splitSubject(finding.subject)
                return (
                  <tr key={finding.id} className="border-b border-border align-top last:border-0">
                    <td className="py-3 pe-4 ps-4"><Badge size="sm" variant={BADGE[finding.severity] ?? 'default'}>{t(`pages:apiArmor.findings.severities.${finding.severity}`, finding.severity)}</Badge></td>
                    <td className="py-3 pe-4">
                      <div className="font-medium">{kindName(finding.kind)}</div>
                      <p className="mt-1 text-xs text-muted-foreground [overflow-wrap:anywhere]"><Explanation finding={finding} /></p>
                      {finding.status === 'ack' && (
                        <p className="mt-1 text-xs [overflow-wrap:anywhere]">
                          {finding.acked_by && t('pages:apiArmor.findings.ackedBy', { name: finding.acked_by })}{finding.acked_by && finding.ack_note && ': '}{finding.ack_note}
                        </p>
                      )}
                    </td>
                    <td className="py-3 pe-4">
                      {/* What only the spec knows is not among the endpoints. */}
                      <EndpointName method={method} path={path} host={host} onClick={finding.kind === 'dormant_operation' ? undefined : () => onOpen('endpoints', { q: path })} />
                    </td>
                    <td className="py-3 pe-4">{finding.last_seen ? formatDateTime(finding.last_seen) : '–'}</td>
                    <td className="py-3 pe-4">
                      <div className="flex justify-end gap-1">
                        {finding.status === 'open' && (
                          <IconButton icon={Check} variant="primary" aria-label={t('pages:apiArmor.findings.ack')} disabled={busy} onClick={() => void mark(finding, 'ack')} />
                        )}
                        {finding.status !== 'resolved' && (
                          <IconButton icon={MessageSquarePlus} aria-label={t(`pages:apiArmor.findings.${finding.status === 'open' ? 'ackWithNote' : 'editNote'}`)} onClick={() => setNoting(finding)} />
                        )}
                        {finding.status === 'ack' && (
                          <IconButton icon={RotateCcw} aria-label={t('pages:apiArmor.findings.reopen')} disabled={busy} onClick={() => void mark(finding, 'open')} />
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
        )}
        <Pager page={current} size={PAGE} total={found.length} onPage={setPage} />
      </div>

      {noting && <NoteDialog finding={noting} title={kindName(noting.kind)} onSave={saveNote} onClose={() => setNoting(null)} />}
    </div>
  )
}

const number = (value: unknown) => (Number(value) || 0).toLocaleString()

/** One sentence with the numbers behind a finding. */
function Explanation({ finding: { kind, details: d } }: { finding: Finding }) {
  const { t } = useTranslation('pages')
  const why = (values: Record<string, unknown>) => t(`apiArmor.findings.why.${kind}`, values)
  switch (kind) {
    case 'shadow_endpoint':
    case 'method_not_in_spec':
      return why({ n: number(d.served_2xx) })
    case 'zombie_endpoint':
      return why({ n: number(d.served_2xx), spec: d.spec })
    case 'spec_requires_auth_unauthenticated':
      return why({ n: number(d.unauthenticated_2xx), spec: d.spec })
    case 'no_auth_policy':
      return why({ n: number(d.served_2xx) })
    case 'weak_auth_config':
      return why({ n: number(d.failed_but_served_2xx) })
    case 'dormant_operation':
      return why({ days: number(d.dormant_days), spec: d.spec })
    case 'pii_in_query':
    case 'pii_unauth_response':
    case 'pii_shadow_response':
      return (
        <>
          {t(`apiArmor.data.${String(d.class)}`, String(d.class))} <PiiPlace location={String(d.location)} />
          {' · '}{why({ n: number(kind === 'pii_unauth_response' ? d.unauthenticated : d.occurrences) })}
        </>
      )
    default:
      return Object.entries(d).filter(([, value]) => typeof value !== 'object').map(([key, value]) => `${key}: ${String(value)}`).join(', ')
  }
}

function NoteDialog({ finding, title, onSave, onClose }: { finding: Finding; title: string; onSave: (data: { note: string }) => Promise<unknown>; onClose: () => void }) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [note, setNote] = useState(finding.ack_note ?? '')
  return (
    <FormDialog title={title} read={() => ({ note: note.trim() })} onSave={onSave} submitLabel={finding.status === 'open' ? t('apiArmor.findings.ack') : undefined} onClose={onClose}>
      <p className="font-mono text-sm [overflow-wrap:anywhere]">{finding.subject}</p>
      <Field label={t('apiArmor.findings.note')} htmlFor={id} hint={t('apiArmor.findings.noteHint')}>
        <input id={id} type="text" className="input" maxLength={500} value={note} onChange={(e) => setNote(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
