import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useSearchParams } from 'react-router-dom'
import { KeyRound, ListChecks, ScanSearch, ShieldAlert, Workflow } from 'lucide-react'
import { backends, businessLogic, listeners } from '../services/api'
import { LoadState } from '../components/apiArmor/shared'
import HitsTab from '../components/businessLogic/HitsTab'
import LoginDialog from '../components/businessLogic/LoginDialog'
import { LoginPayload, toLoginForm, toLoginPayload } from '../components/businessLogic/loginForm'
import LoginsTab from '../components/businessLogic/LoginsTab'
import { LogicData, LogicLogin, LogicRule, Pages, Scope } from '../components/businessLogic/model'
import PagesTab from '../components/businessLogic/PagesTab'
import RuleDialog from '../components/businessLogic/RuleDialog'
import { fromPage, newRule, RuleForm, RulePayload, toForm, toPayload } from '../components/businessLogic/ruleForm'
import RulesTab from '../components/businessLogic/RulesTab'
import { Tabs } from '../components/ui'
import { useNotifications } from '../contexts/NotificationContext'
import useAction from '../hooks/useAction'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import useLoad from '../hooks/useLoad'
import { notifyConfigChanged } from '../lib/configStatus'

const TABS = [
  { id: 'rules', icon: ListChecks, label: 'rules' },
  { id: 'logins', icon: KeyRound, label: 'logins.title' },
  { id: 'pages', icon: ScanSearch, label: 'pages.title' },
  { id: 'hits', icon: ShieldAlert, label: 'events.title' },
] as const

type Dialog = { kind: 'rule'; rule?: LogicRule; start: RuleForm } | { kind: 'login'; login?: LogicLogin }

async function loadData(): Promise<LogicData> {
  const [rules, logins, edges, pools, found] = await Promise.all([
    businessLogic.rules(), businessLogic.logins(), listeners.list(), backends.list(),
    // The page works without these.
    businessLogic.pages().then((r) => r.data as Pages, () => null),
  ])
  return {
    rules: rules.data,
    logins: logins.data,
    listeners: (edges.data as Scope[]).filter((l) => (l.mode || 'http') === 'http'),
    backends: pools.data,
    found,
  }
}

export default function BusinessLogic() {
  const { t } = useTranslation(['pages', 'common'])
  const [params, setParams] = useSearchParams()
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(loadData)
  const [dialog, setDialog] = useState<Dialog | null>(null)

  const tab = TABS.find(({ id }) => id === params.get('tab'))?.id ?? 'rules'
  // From a link on the page, so "back" returns to it. Switching tabs by hand leaves no history.
  const open = (id: string, filter?: Record<string, string>) => setParams({ tab: id, ...filter })
  const filter = { rule: params.get('rule') ?? '', action: params.get('action') ?? '', user: params.get('user') ?? '' }
  const setFilter = (change: Partial<typeof filter>) =>
    setParams({ tab: 'hits', ...Object.fromEntries(Object.entries({ ...filter, ...change }).filter(([, value]) => value)) }, { replace: true })

  // Each list says something about the others: a login's rules, a rule's warnings, pages without a rule.
  const changed = async () => {
    await reload()
    void notifyConfigChanged()
  }

  const addRule = () => data && setDialog({ kind: 'rule', start: newRule(data.logins) })
  const editRule = (rule: LogicRule) => setDialog({ kind: 'rule', rule, start: toForm(rule) })

  const saveRule = async (payload: RulePayload) => {
    const { rule } = dialog as Extract<Dialog, { kind: 'rule' }>
    await (rule ? businessLogic.updateRule(rule.id, payload) : businessLogic.createRule(payload))
    await changed()
  }

  const saveLogin = async (payload: LoginPayload, login?: LogicLogin) => {
    const saved = await (login ? businessLogic.updateLogin(login.id, payload) : businessLogic.createLogin(payload))
    await changed()
    return saved.data as LogicLogin
  }

  const toggleRule = (rule: LogicRule, enabled: boolean) => void run(rule.name, async () => {
    await businessLogic.updateRule(rule.id, { ...toPayload(toForm(rule)), enabled })
    await changed()
  })

  const toggleLogin = (login: LogicLogin, enabled: boolean) => void run(login.name, async () => {
    await businessLogic.updateLogin(login.id, { ...toLoginPayload(toLoginForm(login)), enabled })
    await changed()
  })

  const removeLogin = (login: LogicLogin) => {
    // The server would refuse, so there is nothing to confirm.
    if (login.used_by.length > 0) {
      addNotification({ type: 'warning', title: login.name, message: t('pages:businessLogic.logins.inUse', { names: login.used_by.join(', ') }) })
      return
    }
    void confirmDelete(t('pages:businessLogic.logins.confirmDelete', { name: login.name }), () => businessLogic.removeLogin(login.id), changed)
  }

  const counts: Partial<Record<string, number>> = { rules: data?.rules.length, logins: data?.logins.length, pages: data?.found?.pages.length }

  return (
    <div className="space-y-4">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><Workflow className="h-5 w-5 text-primary" /> {t('pages:businessLogic.title')}</h2>
      <p className="max-w-3xl text-sm text-muted-foreground">{t('pages:businessLogic.description')}</p>
      <Tabs
        tabs={TABS.map(({ id, icon, label }) => ({ id, icon, label: t(`pages:businessLogic.${label}`), badge: counts[id] || undefined }))}
        active={tab}
        onChange={(id) => setParams({ tab: id }, { replace: true })}
      />

      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <>
          {tab === 'rules' && (
            <RulesTab
              data={data}
              busy={busy}
              onAdd={addRule}
              onAddLogin={() => setDialog({ kind: 'login' })}
              onEdit={editRule}
              onCopy={(rule) => setDialog({ kind: 'rule', start: { ...toForm(rule), name: '' } })}
              onToggle={toggleRule}
              onRemove={(rule) => void confirmDelete(t('pages:businessLogic.confirmDelete', { name: rule.name }), () => businessLogic.removeRule(rule.id), changed)}
              onOpen={open}
            />
          )}
          {tab === 'logins' && (
            <LoginsTab
              data={data}
              busy={busy}
              onAdd={() => setDialog({ kind: 'login' })}
              onEdit={(login) => setDialog({ kind: 'login', login })}
              onToggle={toggleLogin}
              onRemove={removeLogin}
            />
          )}
          {tab === 'pages' && (data.found
            ? <PagesTab found={data.found} listeners={data.listeners} onAdd={(page) => setDialog({ kind: 'rule', start: fromPage(page) })} />
            : <LoadState loaded={false} error={t('common:errors.loadFailed')} onRetry={() => void reload()} />)}
          {tab === 'hits' && <HitsTab rules={data.rules} filter={filter} onFilter={setFilter} onEdit={editRule} />}
        </>
      )}

      {data && dialog?.kind === 'rule' && (
        <RuleDialog data={data} rule={dialog.rule} start={dialog.start} onSave={saveRule} onSaveLogin={saveLogin} onClose={() => setDialog(null)} />
      )}
      {data && dialog?.kind === 'login' && (
        <LoginDialog data={data} login={dialog.login} onSave={(login) => saveLogin(login, dialog.login)} onClose={() => setDialog(null)} />
      )}
    </div>
  )
}
