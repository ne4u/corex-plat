import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { List, Logs as LogsIcon, Send, ShieldAlert } from 'lucide-react'
import EventsTab, { EventFilter } from '../components/logging/EventsTab'
import ForwardingTab from '../components/logging/ForwardingTab'
import RequestsTab, { RequestFilter } from '../components/logging/RequestsTab'
import { Tabs } from '../components/ui'

const TABS = [
  { id: 'requests', icon: List },
  { id: 'events', icon: ShieldAlert },
  { id: 'forwarding', icon: Send },
] as const

export default function Logs() {
  const { t } = useTranslation(['pages', 'nav'])
  const [params, setParams] = useSearchParams()
  const tab = TABS.find(({ id }) => id === params.get('tab'))?.id ?? 'requests'
  const filter = <Key extends string>(...keys: Key[]) => Object.fromEntries(keys.map((key) => [key, params.get(key) ?? ''])) as Record<Key, string>
  // The address keeps the filters, so that a view can be shared and other pages can link to it.
  const show = (id: string, filters: Record<string, string> = {}) =>
    setParams({ ...(id !== 'requests' && { tab: id }), ...Object.fromEntries(Object.entries(filters).filter(([, value]) => value)) }, { replace: true })
  const requests: RequestFilter = filter('search', 'status', 'source')
  const events: EventFilter = filter('module', 'result', 'listener', 'search', 'view')

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><LogsIcon className="h-5 w-5 text-primary" /> {t('nav:items.logging')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:logs.description')}</p>

      <Tabs tabs={TABS.map(({ id, icon }) => ({ id, icon, label: t(`pages:logs.tabs.${id}`) }))} active={tab} onChange={(id) => show(id)} />

      {tab === 'requests' && <RequestsTab filter={requests} onFilter={(change) => show('requests', { ...requests, ...change })} />}
      {tab === 'events' && <EventsTab filter={events} onFilter={(change) => show('events', { ...events, ...change })} />}
      {tab === 'forwarding' && <ForwardingTab />}
    </div>
  )
}
