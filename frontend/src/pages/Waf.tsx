import { ChangeEvent, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { Download, FileText, Library, Plus, Shield, ShieldAlert, ShieldOff, Upload, WandSparkles, Zap } from 'lucide-react'
import { LoadState } from '../components/apiArmor/shared'
import { Button, Tabs } from '../components/ui'
import CrsTab from '../components/waf/CrsTab'
import EventsTab, { EventFilter } from '../components/waf/EventsTab'
import ExceptionDialog from '../components/waf/ExceptionDialog'
import ExceptionsTab from '../components/waf/ExceptionsTab'
import PoliciesTab, { Health } from '../components/waf/PoliciesTab'
import PolicyDialog, { PolicyFields } from '../components/waf/PolicyDialog'
import VersionsDialog from '../components/waf/VersionsDialog'
import VirtualPatchesTab from '../components/waf/VirtualPatchesTab'
import ProtectSiteWizard from '../components/wizard/ProtectSiteWizard'
import { useNotifications } from '../contexts/NotificationContext'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'
import { moveRule } from '../lib/securityRules'
import { exceptionFor, ExceptionFields, WafData, WafEvent, WafException, WafPolicy } from '../lib/waf'
import { backends, listeners, waf, wafExceptions, wafRules } from '../services/api'

const TABS = [
  { id: 'policies', icon: FileText },
  { id: 'exceptions', icon: ShieldOff },
  { id: 'events', icon: ShieldAlert },
  { id: 'crs', icon: Library },
  { id: 'vpatches', icon: Zap },
] as const

type Dialog =
  | { kind: 'policy'; policy?: WafPolicy; start?: Partial<WafPolicy>; isNew: boolean }
  | { kind: 'exception'; exception?: WafException | ExceptionFields; id?: number; event?: WafEvent; isNew: boolean }
  | { kind: 'versions'; policy: WafPolicy }

async function loadData(): Promise<WafData> {
  const [policies, exceptions, edges, pools, crs] = await Promise.all([
    wafRules.list(), wafExceptions.list(), listeners.list(), backends.list(),
    // The page works without it.
    waf.crs.status().then(({ data }) => data, () => null),
  ])
  return { policies: policies.data, exceptions: exceptions.data, listeners: edges.data, backends: pools.data, crs }
}

// Asks the agent, so the page does not wait for it.
const loadHealth = (): Promise<Health | null> => waf.health().then(({ data }) => data, () => null)

export default function Waf() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const { data: health } = useLoad(loadHealth)
  const [dialog, setDialog] = useState<Dialog | null>(null)
  const [wizard, setWizard] = useState(false)
  const fileRef = useRef<HTMLInputElement>(null)

  const tab = TABS.find(({ id }) => id === params.get('tab'))?.id ?? 'policies'
  const filter: EventFilter = { module: params.get('module') ?? '', result: params.get('result') ?? '', listener: params.get('listener') ?? '', search: params.get('search') ?? '', view: params.get('view') ?? '' }
  const setFilter = (change: Partial<EventFilter>) =>
    setParams({ tab: 'events', ...Object.fromEntries(Object.entries({ ...filter, ...change }).filter(([, value]) => value)) }, { replace: true })

  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const addPolicy = (listenerId?: number) => {
    const listener = data?.listeners.find(({ id }) => id === listenerId)
    setDialog({ kind: 'policy', isNew: true, ...(listener && { start: { listener_id: listener.id, name: `waf-${listener.name}` } }) })
  }

  // Links from other pages open a policy, or start one for a listener.
  const edit = tab === 'policies' ? params.get('edit') : null
  const startFor = tab === 'policies' ? params.get('listener') : null
  useEffect(() => {
    if (!data || (!edit && !startFor)) return
    const policy = data.policies.find(({ id }) => String(id) === edit)
    if (policy) setDialog({ kind: 'policy', policy, isNew: false })
    else if (startFor) addPolicy(Number(startFor))
    setParams({}, { replace: true })
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [data, edit, startFor])

  /** The answer says whether the new signatures run already. */
  const download = async (id: number, name: string) => {
    const { data: answer } = await wafRules.refreshRuleSet(id)
    if (!answer.ok) addNotification({ type: 'error', title: name, message: answer.error || t('pages:waf.updateFailed') })
    else addNotification({ type: 'success', title: name, message: t(answer.applied === false ? 'pages:waf.updateWaits' : 'pages:waf.updated') })
  }

  const savePolicy = async (fields: PolicyFields) => {
    const { policy, isNew } = dialog as Extract<Dialog, { kind: 'policy' }>
    const { data: saved } = policy && !isNew ? await wafRules.update(policy.id, { ...fields }) : await wafRules.create({ ...fields })
    // Without its signatures, it would check nothing until the next automatic update, if there is one.
    if (fields.rule_set === 'remote' && (isNew || policy?.rule_set !== 'remote' || policy.rule_set_url !== fields.rule_set_url || !policy.rule_set_last_updated_at)) {
      void run(fields.name, async () => {
        await download(saved.id, fields.name)
        await changed()
      })
    }
    await changed()
  }

  const saveException = async (fields: ExceptionFields) => {
    const { id } = dialog as Extract<Dialog, { kind: 'exception' }>
    if (id !== undefined) await wafExceptions.update(id, { ...fields })
    else await wafExceptions.create({ ...fields })
    await changed()
    if (id === undefined) addNotification({ type: 'success', title: fields.name, message: t('pages:waf.exceptions.added') })
  }

  const exportAll = () => void run(t('common:actions.export'), async () => {
    const { data: content } = await wafRules.export()
    const url = URL.createObjectURL(new Blob([JSON.stringify(content, null, 2)], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'waf-rules.json'
    link.click()
    URL.revokeObjectURL(url)
  })

  const importAll = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    // Else the same file cannot be chosen again.
    e.target.value = ''
    if (!file) return
    void run(t('common:actions.import'), async () => {
      let content: Record<string, unknown>
      try {
        content = JSON.parse(await file.text())
      } catch {
        addNotification({ type: 'error', title: t('common:actions.import'), message: t('pages:waf.notJson') })
        return
      }
      const { data: answer } = await wafRules.import(content)
      await changed()
      const added = t('pages:waf.imported', { policies: answer.rules, exceptions: answer.exceptions })
      const idle: string[] = answer.left_out ?? []
      addNotification({
        type: idle.length ? 'warning' : 'success',
        title: t('common:actions.import'),
        message: idle.length ? `${added} ${t('pages:waf.importedIdle', { names: idle.join(', ') })}` : added,
      })
    })
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="flex items-center gap-2 text-2xl font-bold"><Shield className="h-5 w-5 text-primary" /> {t('pages:waf.title')}</h2>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="ghost" icon={Download} disabled={busy} onClick={exportAll}>{t('common:actions.export')}</Button>
          <Button variant="ghost" icon={Upload} disabled={busy} onClick={() => fileRef.current?.click()}>{t('common:actions.import')}</Button>
          <input ref={fileRef} type="file" className="hidden" accept=".json" aria-label={t('common:actions.import')} onChange={importAll} />
          <Button variant="secondary" icon={WandSparkles} onClick={() => setWizard(true)}>{t('pages:wizards.protectSite.cardButton')}</Button>
          {tab === 'exceptions'
            ? <Button icon={Plus} disabled={!data} onClick={() => setDialog({ kind: 'exception', isNew: true })}>{t('pages:waf.addException')}</Button>
            : tab === 'policies' && <Button icon={Plus} disabled={!data} onClick={() => addPolicy()}>{t('pages:waf.addPolicy')}</Button>}
        </div>
      </div>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:waf.description')}</p>

      <Tabs
        tabs={TABS.map(({ id, icon }) => ({ id, icon, label: t(`pages:waf.tabs.${id}`) }))}
        active={tab}
        onChange={(id) => setParams(id === 'policies' ? {} : { tab: id }, { replace: true })}
      />

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />

      {data && tab === 'policies' && (
        <PoliciesTab
          data={data}
          health={health}
          rows={data.policies}
          all={data.policies}
          busy={busy}
          onAdd={addPolicy}
          onMove={(policy, target) => void run(policy.name, async () => {
            await wafRules.reorder(moveRule(data.policies.map(({ id }) => id), policy.id, target.id))
            await changed()
          })}
          onEdit={(policy) => setDialog({ kind: 'policy', policy, isNew: false })}
          onCopy={(policy) => setDialog({ kind: 'policy', policy, isNew: true })}
          onToggle={(policy, enabled) => void run(policy.name, async () => {
            await wafRules.update(policy.id, { enabled })
            await changed()
          })}
          onRemove={(policy) => {
            const own = data.exceptions.filter((ex) => ex.waf_rule_id === policy.id).length
            void confirmDelete(t(own ? 'pages:waf.policies.confirmDeleteWith' : 'pages:waf.policies.confirmDelete', { name: policy.name, number: own }), () => wafRules.remove(policy.id), changed)
          }}
          onVersions={(policy) => setDialog({ kind: 'versions', policy })}
          onRefresh={(policy) => void run(policy.name, async () => {
            await download(policy.id, policy.name)
            await changed()
          })}
        />
      )}
      {data && tab === 'exceptions' && (
        <ExceptionsTab
          data={data}
          policy={params.get('policy') ?? ''}
          onPolicy={(policy) => setParams({ tab: 'exceptions', ...(policy && { policy }) }, { replace: true })}
          onAdd={() => setDialog({ kind: 'exception', isNew: true })}
          onEdit={(exception) => setDialog({ kind: 'exception', exception, id: exception.id, isNew: false })}
          onCopy={(exception) => setDialog({ kind: 'exception', exception: { ...exception, name: '' }, isNew: true })}
          onRemove={(exception) => void confirmDelete(t('pages:waf.exceptions.confirmDelete', { name: exception.name }), () => wafExceptions.remove(exception.id), changed)}
        />
      )}
      {data && tab === 'events' && (
        <EventsTab
          data={data}
          filter={filter}
          onFilter={setFilter}
          onException={(event, signature) => setDialog({ kind: 'exception', exception: exceptionFor(event, signature, data.policies, data.listeners), event, isNew: true })}
        />
      )}
      {tab === 'crs' && <CrsTab onChanged={changed} />}
      {data && tab === 'vpatches' && <VirtualPatchesTab data={data} />}

      {data && dialog?.kind === 'policy' && (
        <PolicyDialog data={data} policy={dialog.policy} start={dialog.start} isNew={dialog.isNew} onSave={savePolicy} onClose={() => setDialog(null)} />
      )}
      {data && dialog?.kind === 'exception' && (
        <ExceptionDialog data={data} exception={dialog.exception} event={dialog.event} isNew={dialog.isNew} onSave={saveException} onClose={() => setDialog(null)} />
      )}
      {dialog?.kind === 'versions' && <VersionsDialog policy={dialog.policy} onRestored={changed} onClose={() => setDialog(null)} />}
      {wizard && <ProtectSiteWizard onClose={() => setWizard(false)} onDone={() => void changed()} />}
    </div>
  )
}
