import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, KeyRound, Pencil, Plus, Trash2 } from 'lucide-react'
import { useDateTime } from '../../contexts/DateTimeContext'
import useLoad from '../../hooks/useLoad'
import { capName, CapKey } from '../../lib/captcha'
import { captcha } from '../../services/api'
import { EmptyRow, SecondLine, TableCard, TabHeader, Th } from '../pageProtect/layout'
import { Badge, Button, Menu } from '../ui'

interface Numbers { challenges: number; verified: number; failed: number }

interface Props {
  keys: CapKey[]
  /** The one that challenges are made with. */
  used: string
  busy: boolean
  onAdd: () => void
  onUse: (key: CapKey) => void
  onRename: (key: CapKey) => void
  onNewSecret: (key: CapKey) => void
  onRemove: (key: CapKey) => void
}

export default function KeysTab({ keys, used, busy, onAdd, onUse, onRename, onNewSecret, onRemove }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const { formatDateTime } = useDateTime()
  const load = useCallback(async (): Promise<Record<string, Numbers | undefined>> => Object.fromEntries(await Promise.all(
    keys.map(({ siteKey }) => captcha.keys.get(siteKey, 'today').then(({ data }) => [siteKey, data.stats], () => [siteKey, undefined])),
  )), [keys])
  const { data: numbers } = useLoad(load)
  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:captcha.keys.title')} count={keys.length ? String(keys.length) : undefined} description={t('pages:captcha.keys.description')}>
        <Button icon={Plus} onClick={onAdd}>{t('pages:captcha.keys.add')}</Button>
      </TabHeader>
      <TableCard className="min-w-[44rem]">
        <thead className="border-b border-border text-muted-foreground">
          <tr>
            <Th className="ps-4 text-start">{t('common:table.name')}</Th>
            <Th className="text-end">{t('pages:captcha.keys.today')}</Th>
            <Th className="text-end">{t('pages:captcha.events.solved')}</Th>
            <Th className="text-end">{t('pages:captcha.events.failed')}</Th>
            <Th className="ps-8 text-start">{t('common:table.created')}</Th>
            <Th className="w-10"><span className="sr-only">{t('common:table.actions')}</span></Th>
          </tr>
        </thead>
        <tbody>
          {keys.length === 0 && <EmptyRow colSpan={6}>{t('pages:captcha.keys.empty')}</EmptyRow>}
          {keys.map((key) => {
            const name = capName(key)
            const own = numbers?.[key.siteKey]
            const isUsed = key.siteKey === used
            return (
              <tr key={key.siteKey} className="border-b border-border last:border-0">
                <td className="py-2.5 pe-4 ps-4">
                  <div className="flex flex-wrap items-center gap-2 font-medium [overflow-wrap:anywhere]">
                    {name}
                    {isUsed && <Badge size="sm" variant="success">{t('pages:captcha.keys.used')}</Badge>}
                  </div>
                  {name !== key.siteKey && <SecondLine><span dir="ltr" className="select-all font-mono">{key.siteKey}</span></SecondLine>}
                </td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{own?.challenges ?? '–'}</td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{own?.verified ?? '–'}</td>
                <td className="py-2.5 pe-4 text-end tabular-nums">{own?.failed ?? '–'}</td>
                <td className="whitespace-nowrap py-2.5 pe-4 ps-8 text-muted-foreground">{key.created ? formatDateTime(new Date(key.created).toISOString()) : '–'}</td>
                <td className="py-2.5 pe-4">
                  <Menu
                    aria-label={`${t('common:table.actions')}: ${name}`}
                    items={[
                      { label: t('pages:captcha.keys.use'), icon: Check, disabled: busy || isUsed, onSelect: () => onUse(key) },
                      { label: t('pages:captcha.keys.rename'), icon: Pencil, disabled: busy, onSelect: () => onRename(key) },
                      { label: t('pages:captcha.keys.newSecret'), icon: KeyRound, disabled: busy, onSelect: () => onNewSecret(key) },
                      { label: t('common:actions.delete'), icon: Trash2, disabled: busy, danger: true, separated: true, onSelect: () => onRemove(key) },
                    ]}
                  />
                </td>
              </tr>
            )
          })}
        </tbody>
      </TableCard>
    </div>
  )
}
