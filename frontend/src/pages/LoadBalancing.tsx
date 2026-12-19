import { useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { Network, Globe, Server, Zap } from 'lucide-react'
import { Tabs } from '../components/ui'
import { backends } from '../services/api'
import Listeners from './Listeners'
import Backends from './Backends'
import FastCGI from './FastCGI'

type LoadBalancingTab = 'frontends' | 'backends' | 'fastcgi'

const TABS: LoadBalancingTab[] = ['frontends', 'backends', 'fastcgi']

function isTab(value: string | null): value is LoadBalancingTab {
  return TABS.includes(value as LoadBalancingTab)
}

export default function LoadBalancing() {
  const { t } = useTranslation(['pages', 'common'])
  const [searchParams, setSearchParams] = useSearchParams()
  const requested = searchParams.get('tab')
  const [tab, setTab] = useState<LoadBalancingTab>(isTab(requested) ? requested : 'frontends')

  useEffect(() => {
    if (isTab(requested)) {
      setTab(requested)
      return
    }
    backends.list()
      .then((r) => {
        if ((r.data || []).length === 0) setTab('backends')
      })
      .catch(() => {})
  }, [requested])

  const changeTab = (id: string) => {
    const next = isTab(id) ? id : 'frontends'
    setTab(next)
    setSearchParams({ tab: next }, { replace: true })
  }

  return (
    <div className="space-y-6">
      <h1 className="text-2xl font-bold flex items-center gap-2"><Network className="h-5 w-5 text-primary" /> {t('pages:loadBalancing.title')}</h1>

      <Tabs
        tabs={[
          { id: 'frontends', label: t('pages:loadBalancing.tabs.frontends'), icon: Globe },
          { id: 'backends', label: t('pages:loadBalancing.tabs.backends'), icon: Server },
          { id: 'fastcgi', label: t('pages:loadBalancing.tabs.fastcgi'), icon: Zap },
        ]}
        active={tab}
        onChange={changeTab}
      />

      {tab === 'frontends' && <Listeners />}
      {tab === 'backends' && <Backends />}
      {tab === 'fastcgi' && <FastCGI />}
    </div>
  )
}
