import { Fragment, useCallback, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ChevronDown, ChevronRight, Trash2 } from 'lucide-react'
import { apiArmor } from '../../services/api'
import { useDateTime } from '../../contexts/DateTimeContext'
import useAction from '../../hooks/useAction'
import useConfirmedDelete from '../../hooks/useConfirmedDelete'
import useLoad from '../../hooks/useLoad'
import { Profile, PROFILE_SAMPLES, shares, valuesOf } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { cn } from '../../lib/utils'
import { EmptyRow, TabHeader, TableCard, Th, Warning } from '../pageProtect/layout'
import { Badge, Button, IconButton } from '../ui'
import Anomalies from './Anomalies'
import { EndpointName, LoadState, Pager, TabProps } from './shared'

const PAGE = 50
/** More values of one kind than this are only counted. */
const VALUES = 8

export default function BehaviorTab({ base, onOpen }: TabProps) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const { busy, run } = useAction()
  const confirmDelete = useConfirmedDelete()
  const [query, setQuery] = useState('')
  const [page, setPage] = useState(0)
  const [open, setOpen] = useState<number | null>(null)

  const { data, error, reload } = useLoad(useCallback(async () => (await apiArmor.profiles.list()).data as Profile[], []))
  const words = query.trim().toLowerCase()
  const found = (data ?? []).filter((profile) => `${profile.method} ${profile.path}`.toLowerCase().includes(words))
  const current = Math.min(page, Math.max(0, Math.ceil(found.length / PAGE) - 1))

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const change = (profile: Profile, request: () => Promise<unknown>) => run(`${profile.method} ${profile.path}`, async () => {
    await request()
    await changed()
  })

  return (
    <div className="space-y-8">
      <div className="space-y-4">
        <TabHeader title={t('pages:apiArmor.profiles.title')} count={data ? t('pages:apiArmor.endpoints.count', { count: found.length }) : undefined} description={t('pages:apiArmor.profiles.about')} />
        {!base.settings.api_armor_profiling_learning_enabled && (
          <Warning action={<Button size="sm" variant="secondary" onClick={() => onOpen('settings')}>{t('pages:apiArmor.openSettings')}</Button>}>{t('pages:apiArmor.profiles.off')}</Warning>
        )}
        {!!data && data.length > PAGE / 5 && (
          <input type="search" className="input !w-80 max-w-full" aria-label={t('pages:apiArmor.profiles.search')} placeholder={t('pages:apiArmor.profiles.search')} value={query} onChange={(e) => { setQuery(e.target.value); setPage(0) }} />
        )}
        <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
        {data && (
          <TableCard className={found.length > 0 ? 'min-w-[56rem] table-fixed' : undefined}>
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="w-[34%] ps-10">{t('pages:apiArmor.endpoint')}</Th>
                <Th>{t('pages:apiArmor.profiles.state')}</Th>
                <Th className="w-52">{t('pages:apiArmor.profiles.onDeviation')}</Th>
                <Th className="w-40">{t('pages:apiArmor.endpoints.cols.lastSeen')}</Th>
                <Th className="w-14"><span className="sr-only">{t('common:table.actions')}</span></Th>
              </tr>
            </thead>
            <tbody>
              {found.length === 0 && <EmptyRow colSpan={5}>{t(data.length > 0 ? 'common:table.noResults' : 'pages:apiArmor.profiles.none')}</EmptyRow>}
              {found.slice(current * PAGE, (current + 1) * PAGE).map((profile) => {
                const endpoint = `${profile.method} ${profile.path}`
                const shown = open === profile.id
                const enough = profile.sample_count >= PROFILE_SAMPLES
                return (
                  <Fragment key={profile.id}>
                    <tr className={cn('align-top', !shown && 'border-b border-border last:border-0')}>
                      <td className="py-3 pe-4 ps-3">
                        <div className="flex gap-2">
                          <IconButton icon={shown ? ChevronDown : ChevronRight} className="h-fit" aria-expanded={shown} aria-label={t('pages:apiArmor.endpoints.details', { endpoint })} onClick={() => setOpen(shown ? null : profile.id)} />
                          <div className="min-w-0"><EndpointName method={profile.method} path={profile.path} /></div>
                        </div>
                      </td>
                      <td className="py-3 pe-4">
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge size="sm" variant={profile.learned ? 'success' : 'warning'}>{t(`pages:apiArmor.profiles.${profile.learned ? 'learned' : 'learning'}`)}</Badge>
                          <span className="text-muted-foreground">
                            {profile.learned || enough
                              ? t('pages:apiArmor.samples', { count: profile.sample_count, n: profile.sample_count.toLocaleString() })
                              : t('pages:apiArmor.profiles.progress', { n: profile.sample_count, needed: PROFILE_SAMPLES })}
                          </span>
                        </div>
                        {!profile.learned && enough && (
                          <Button size="sm" variant="secondary" className="mt-2" icon={Check} disabled={busy} onClick={() => void change(profile, () => apiArmor.profiles.finalize(profile.id))}>{t('pages:apiArmor.profiles.finalize')}</Button>
                        )}
                      </td>
                      <td className="py-3 pe-4">
                        {profile.learned ? (
                          <select
                            className="input !h-8 !w-auto !py-0"
                            aria-label={t('pages:apiArmor.profiles.onDeviationOf', { endpoint })}
                            value={profile.enforcement}
                            disabled={busy}
                            onChange={(e) => void change(profile, () => apiArmor.profiles.update(profile.id, { enforcement: e.target.value }))}
                          >
                            <option value="log_only">{t('pages:apiArmor.profiles.enforcement.log_only')}</option>
                            <option value="enforce">{t('pages:apiArmor.profiles.enforcement.enforce')}</option>
                          </select>
                        ) : <span className="text-muted-foreground">{t('pages:apiArmor.profiles.notYet')}</span>}
                      </td>
                      <td className="py-3 pe-4">{profile.last_seen ? formatDateTime(profile.last_seen) : '–'}</td>
                      <td className="py-3 pe-4 text-end">
                        <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => void confirmDelete(t('pages:apiArmor.profiles.confirmDelete', { endpoint }), () => apiArmor.profiles.delete(profile.id), changed)} />
                      </td>
                    </tr>
                    {shown && (
                      <tr className="border-b border-border last:border-0">
                        <td colSpan={5} className="pb-4 pe-4 ps-10"><Learned profile={profile} /></td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </TableCard>
        )}
        <Pager page={current} size={PAGE} total={found.length} onPage={setPage} />
      </div>
      <Anomalies />
    </div>
  )
}

/** What requests to the endpoint looked like so far. */
function Learned({ profile }: { profile: Profile }) {
  const { t } = useTranslation('pages')
  const dimensions = Object.entries(profile.dimensions).map(([name, values]) => ({ name, values: valuesOf(values) })).filter(({ values }) => values.length > 0)
  const codes = shares(profile.status_codes)
  return (
    <dl className="grid gap-x-6 gap-y-2 rounded-md bg-muted/40 px-4 py-3 text-sm sm:grid-cols-[max-content_1fr]">
      {dimensions.map(({ name, values }) => (
        <Fragment key={name}>
          <dt className="text-muted-foreground">{t(`apiArmor.dimensions.${name}`, name)}</dt>
          <dd className="space-y-0.5 font-mono text-xs leading-5 [overflow-wrap:anywhere]">
            {values.slice(0, VALUES).map((value) => <div key={value}>{value || t('apiArmor.profiles.nothing')}</div>)}
            {values.length > VALUES && <div className="font-sans text-muted-foreground">{t('apiArmor.profiles.moreValues', { count: values.length - VALUES })}</div>}
          </dd>
        </Fragment>
      ))}
      {codes.length > 0 && (
        <>
          <dt className="text-muted-foreground">{t('apiArmor.endpoints.cols.answers')}</dt>
          <dd>{codes.map(({ key, percent }) => `${key} ${percent}%`).join(' · ')}</dd>
        </>
      )}
    </dl>
  )
}
