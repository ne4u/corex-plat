import { useTranslation } from 'react-i18next'
import { CheckCircle2, Loader2, Pencil, RefreshCw, ScanSearch, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import { CATEGORIES, IpList, listState, methodsOf, VerifiedBot } from '../../lib/verifiedBots'
import { EmptyRow, Problem, SecondLine, TableCard, Th } from '../pageProtect/layout'
import { Button, Menu, Switch } from '../ui'

interface RowActions {
  onToggle: (bots: VerifiedBot[], enabled: boolean) => void
  onOpen: (bot: VerifiedBot) => void
  onCheck: (bot: VerifiedBot) => void
  onRemove: (bot: VerifiedBot) => void
}

interface Props extends RowActions {
  bots: VerifiedBot[]
  lists: IpList[] | null
  busy: boolean
  /** The one that is being turned on. */
  pending: number | null
}

export default function BotTable({ bots, lists, busy, pending, ...actions }: Props) {
  const { t } = useTranslation('pages')
  const groups = CATEGORIES.map((category) => ({ category, rows: bots.filter((bot) => bot.category === category) })).filter(({ rows }) => rows.length > 0)
  return (
    <TableCard className="min-w-[52rem] table-fixed">
      <thead className="border-b border-border text-start text-muted-foreground">
        <tr>
          <Th className="w-16 ps-4"><span className="sr-only">{t('verifiedBots.table.enabled')}</span></Th>
          <Th>{t('verifiedBots.table.name')}</Th>
          <Th className="w-52">{t('verifiedBots.table.methods')}</Th>
          <Th className="w-80">{t('verifiedBots.table.state')}</Th>
          <Th className="w-14"><span className="sr-only">{t('verifiedBots.table.more')}</span></Th>
        </tr>
      </thead>
      {groups.length === 0 && <tbody><EmptyRow colSpan={5}>{t('verifiedBots.noMatches')}</EmptyRow></tbody>}
      {groups.map(({ category, rows }) => {
        const off = rows.filter(({ enabled }) => !enabled)
        const name = t(`verifiedBots.categories.${category}`)
        return (
          <tbody key={category} className="border-b border-border last:border-0">
            <tr className="bg-muted/40">
              <th colSpan={5} scope="rowgroup" className="px-4 py-2.5 text-start font-normal">
                <div className="flex items-center justify-between gap-4">
                  <div>
                    <span className="font-semibold">{name}</span>
                    <span className="ms-2 text-xs text-muted-foreground">{t('verifiedBots.onOf', { on: rows.length - off.length, total: rows.length })}</span>
                    <p className="mt-0.5 text-xs text-muted-foreground">{t(`verifiedBots.categoryHelp.${category}`)}</p>
                  </div>
                  {rows.length > 1 && (
                    <Button
                      variant="ghost"
                      size="sm"
                      className="shrink-0"
                      disabled={busy}
                      aria-label={t(off.length ? 'verifiedBots.allOnLabel' : 'verifiedBots.allOffLabel', { name })}
                      onClick={() => actions.onToggle(off.length ? off : rows, off.length > 0)}
                    >
                      {t(off.length ? 'verifiedBots.allOn' : 'verifiedBots.allOff')}
                    </Button>
                  )}
                </div>
              </th>
            </tr>
            {rows.map((bot) => <BotRow key={bot.id} bot={bot} lists={lists} busy={busy} pending={pending === bot.id} {...actions} />)}
          </tbody>
        )
      })}
    </TableCard>
  )
}

function BotRow({ bot, lists, busy, pending, onToggle, onOpen, onCheck, onRemove }: RowActions & {
  bot: VerifiedBot
  lists: IpList[] | null
  busy: boolean
  pending: boolean
}) {
  const { t } = useTranslation(['pages', 'common'])
  const own = bot.source === 'custom'
  const about = own ? '' : t(`pages:verifiedBots.about.${bot.slug}`, { defaultValue: '' })
  return (
    <tr className="border-t border-border/60 align-top hover:bg-muted/20">
      <td className="py-3 ps-4">
        <Switch checked={bot.enabled || pending} disabled={busy} aria-label={bot.name} onChange={(enabled) => onToggle([bot], enabled)} />
      </td>
      <td className="py-3 pe-6">
        <button type="button" className="text-start font-medium [overflow-wrap:anywhere] hover:text-primary hover:underline" onClick={() => onOpen(bot)}>{bot.name}</button>
        {about && <p className="mt-0.5 text-xs text-muted-foreground">{about}</p>}
        {bot.notes && <p className="mt-0.5 line-clamp-2 text-xs italic text-muted-foreground [overflow-wrap:anywhere]" title={bot.notes}>{bot.notes}</p>}
      </td>
      <td className="py-3 pe-4 text-muted-foreground">{methodsOf(bot).map((method) => t(`pages:verifiedBots.methods.${method}`)).join(', ')}</td>
      <td className="py-3 pe-4">
        <State bot={bot} lists={lists} busy={busy} pending={pending} onRetry={() => onToggle([bot], true)} />
      </td>
      <td className="py-2 pe-2 text-end">
        <Menu
          aria-label={t('pages:verifiedBots.moreFor', { name: bot.name })}
          items={[
            { label: t(own ? 'common:actions.edit' : 'pages:verifiedBots.openDetails'), icon: Pencil, onSelect: () => onOpen(bot) },
            { label: t('pages:verifiedBots.check.open'), icon: ScanSearch, onSelect: () => onCheck(bot) },
            ...(own ? [{ label: t('common:actions.delete'), icon: Trash2, danger: true, separated: true, onSelect: () => onRemove(bot) }] : []),
          ]}
        />
      </td>
    </tr>
  )
}

/** Whether visits of the bot can be recognized now, and if not, why. */
function State({ bot, lists, busy, pending, onRetry }: {
  bot: VerifiedBot
  lists: IpList[] | null
  busy: boolean
  pending: boolean
  onRetry: () => void
}) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  if (pending) {
    return (
      <span role="status" className="inline-flex items-center gap-1.5 text-muted-foreground">
        <Loader2 className="h-4 w-4 animate-spin" /> {t(bot.feed_catalog_ids.length ? 'pages:verifiedBots.state.loading' : 'pages:verifiedBots.state.turningOn')}
      </span>
    )
  }
  if (!bot.enabled) return <span className="text-muted-foreground">{t('pages:verifiedBots.state.off')}</span>

  const list = lists && bot.feed_catalog_ids.length > 0 ? listState(bot, lists) : null
  if (list?.missing) {
    const others = methodsOf(bot).filter((method) => method !== 'list')
    return (
      <>
        <Problem>
          {others.length
            ? t('pages:verifiedBots.state.listMissing', { methods: others.map((method) => t(`pages:verifiedBots.methods.${method}`)).join(', ') })
            : t('pages:verifiedBots.state.listMissingOnly')}
        </Problem>
        {list.error && <p className="mt-1 line-clamp-2 text-xs text-muted-foreground [overflow-wrap:anywhere]" title={list.error}>{list.error}</p>}
        <Button variant="secondary" size="sm" icon={RefreshCw} className="mt-2" disabled={busy} onClick={onRetry}>{t('pages:verifiedBots.state.loadAgain')}</Button>
      </>
    )
  }
  const ranges = ({ ranges: count, updated }: ReturnType<typeof listState>) => ({ count, date: updated ? formatDateTime(updated) : '–' })
  return (
    <>
      <span className="inline-flex items-center gap-1.5"><CheckCircle2 className="h-4 w-4 text-green-400" /> {t('pages:verifiedBots.state.on')}</span>
      {list && !list.error && <SecondLine>{t('pages:verifiedBots.state.ranges', ranges(list))}</SecondLine>}
      {list?.error && <Problem>{t('pages:verifiedBots.state.stale', ranges(list))}</Problem>}
    </>
  )
}
