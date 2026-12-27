import { ReactNode, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { AlertTriangle, ArrowLeftRight, Plus } from 'lucide-react'
import { errorPages, getErrorDetail, listeners, redirects, rewrites } from '../services/api'
import { SecondLine, TabHeader } from '../components/pageProtect/layout'
import { ListenerOption } from '../components/redirects/ListenerField'
import RedirectDialog from '../components/redirects/RedirectDialog'
import RewriteDialog from '../components/redirects/RewriteDialog'
import { RuleData } from '../components/redirects/RuleDialog'
import RuleTable from '../components/redirects/RuleTable'
import { Button } from '../components/ui'
import { useNotifications } from '../contexts/NotificationContext'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { notifyConfigChanged } from '../lib/configStatus'
import {
  describeRedirect, describeRewrite, Described, isPermanent, listenerIds, opensToAnyHost, Redirect, redirectLoops,
  ResponsePage, Rewrite, sentCode,
} from '../lib/redirects'

interface Data {
  redirects: Redirect[]
  rewrites: Rewrite[]
  listeners: ListenerOption[]
  pages: ResponsePage[]
}

type Dialog = { isNew: boolean } & ({ kind: 'redirect'; rule?: Redirect } | { kind: 'rewrite'; rule?: Rewrite })

/** What is wrong with a rule. */
function Problem({ children }: { children: ReactNode }) {
  return (
    <p className="mt-1 flex items-start gap-1 text-xs text-amber-400">
      <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" /> <span>{children}</span>
    </p>
  )
}

const Code = ({ children }: { children: string }) => <span className="font-mono text-xs [overflow-wrap:anywhere]">{children}</span>

export default function Redirects() {
  const { t } = useTranslation(['pages', 'common', 'nav'])
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [data, setData] = useState<Data | null>(null)
  const [loadError, setLoadError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dialog, setDialog] = useState<Dialog | null>(null)

  const load = useCallback(async () => {
    try {
      const [reds, rews, all, pages] = await Promise.all([redirects.list(), rewrites.list(), listeners.list(), errorPages.list()])
      setData({ redirects: reds.data, rewrites: rews.data, listeners: all.data, pages: pages.data })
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

  const save = async (api: typeof redirects, rules: { id: number; priority: number }[], id: number | undefined, fields: RuleData) => {
    if (id !== undefined) await api.update(id, fields)
    else await api.create({ ...fields, priority: Math.max(-1, ...rules.map((r) => r.priority)) + 1 })
    await changed()
  }

  const reorder = async <T extends { id: number }>(kind: 'redirects' | 'rewrites', rules: T[]) => {
    // At once, so that the list does not jump back until it is saved.
    setData((prev) => prev && { ...prev, [kind]: rules })
    setBusy(true)
    try {
      await (kind === 'redirects' ? redirects : rewrites).reorder(rules.map((r) => r.id))
    } catch (err) {
      addNotification({ type: 'error', title: t('nav:items.redirects'), message: getErrorDetail(err, t('common:errors.saveFailed')) })
    }
    await changed()
    setBusy(false)
  }

  const listenerNames = (rule: Redirect | Rewrite) => {
    const ids = listenerIds(rule)
    if (ids.length === 0) return <span className="text-muted-foreground">{t('pages:redirects.all')}</span>
    return ids.map((id) => data?.listeners.find((l) => l.id === id)?.name ?? `#${id}`).join(', ')
  }

  const condition = ({ match, path }: Described) => (
    <div className="min-w-44">
      <div className="text-xs text-muted-foreground">{t(`pages:redirects.match.${match}`)}</div>
      <Code>{path}</Code>
    </div>
  )

  const goesTo = (rule: Redirect) => {
    if (rule.error_page_id) {
      const page = data?.pages.find((p) => p.id === rule.error_page_id)
      const values = [...new URLSearchParams(rule.error_page_query ?? '')]
      return (
        <>
          {t('pages:redirects.responsePageLabel', { code: page?.code ?? rule.code })}
          {values.length > 0 && <SecondLine className="whitespace-normal">{values.map(([name, value]) => `${name}: ${value}`).join(', ')}</SecondLine>}
        </>
      )
    }
    const { match, target } = describeRedirect(rule)
    return (
      <>
        <Code>{target}</Code>
        {match === 'below' && <SecondLine>{t('pages:redirects.withRest')}</SecondLine>}
        {!rule.preserve_query && <SecondLine>{t('pages:redirects.withoutQuery')}</SecondLine>}
        {rule.target_error && <Problem>{rule.target_error}</Problem>}
        {redirectLoops(rule) && <Problem>{t('pages:redirects.loops')}</Problem>}
        {rule.type === 'regex' && opensToAnyHost(rule.source, rule.target) && <Problem>{t('pages:redirects.opensToAnyHost')}</Problem>}
      </>
    )
  }

  const status = (rule: Redirect) => {
    if (rule.error_page_id) return data?.pages.find((p) => p.id === rule.error_page_id)?.code ?? rule.code
    const code = sentCode(rule.code)
    return (
      <>
        {code} <span className="text-muted-foreground">{t(isPermanent(code) ? 'pages:redirects.permanent' : 'pages:redirects.temporary')}</span>
        {rule.type === 'temporary' && isPermanent(code) && <Problem>{t('pages:redirects.notTemporary')}</Problem>}
      </>
    )
  }

  const changesTo = (rule: Rewrite) => {
    const { match, target } = describeRewrite(rule)
    return (
      <>
        <div className="text-xs text-muted-foreground">{t(`pages:redirects.changes.${rule.type}`, { defaultValue: rule.type })}</div>
        <Code>{target}</Code>
        {match === 'below' && <SecondLine>{t('pages:redirects.withRest')}</SecondLine>}
        {rule.target_error && <Problem>{rule.target_error}</Problem>}
      </>
    )
  }

  const names = (rules: { id: number; name: string }[]) =>
    rules.filter((r) => dialog?.isNew || r.id !== dialog?.rule?.id).map((r) => r.name)
  const close = () => setDialog(null)

  return (
    <div className="space-y-8">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><ArrowLeftRight className="h-5 w-5 text-primary" /> {t('nav:items.redirects')}</h2>

      {loadError && <p role="alert" className="text-sm text-red-400">{loadError}</p>}
      {!data && !loadError && <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>}

      {data && (
        <>
          <section className="space-y-3">
            <TabHeader title={t('pages:redirects.redirects')} count={String(data.redirects.length)} description={t('pages:redirects.redirectsHelp')}>
              <Button icon={Plus} onClick={() => setDialog({ kind: 'redirect', isNew: true })}>{t('pages:redirects.addRedirect')}</Button>
            </TabHeader>
            <RuleTable
              rules={data.redirects}
              columns={[
                { header: t('pages:redirects.tableHeaders.path'), cell: (r) => condition(describeRedirect(r)) },
                { header: t('pages:redirects.tableHeaders.target'), cell: goesTo },
                { header: t('pages:redirects.tableHeaders.status'), cell: status },
                { header: t('pages:redirects.tableHeaders.listener'), cell: listenerNames },
              ]}
              empty={t('pages:redirects.noRedirects')}
              busy={busy}
              onReorder={(rules) => void reorder('redirects', rules)}
              onEdit={(rule) => setDialog({ kind: 'redirect', isNew: false, rule })}
              onCopy={(rule) => setDialog({ kind: 'redirect', isNew: true, rule })}
              onDelete={(rule) => void confirmDelete(t('pages:redirects.confirmDeleteRedirect', { name: rule.name }), () => redirects.remove(rule.id), changed)}
            />
          </section>

          <section className="space-y-3">
            <TabHeader title={t('pages:redirects.rewrites')} count={String(data.rewrites.length)} description={t('pages:redirects.rewritesHelp')}>
              <Button icon={Plus} onClick={() => setDialog({ kind: 'rewrite', isNew: true })}>{t('pages:redirects.addRewrite')}</Button>
            </TabHeader>
            <RuleTable
              rules={data.rewrites}
              columns={[
                {
                  header: t('pages:redirects.tableHeaders.path'),
                  cell: (r) => (
                    <>
                      {condition(describeRewrite(r))}
                      {r.host_match && <SecondLine>{t('pages:redirects.onHost', { host: r.host_match })}</SecondLine>}
                    </>
                  ),
                },
                { header: t('pages:redirects.tableHeaders.change'), cell: changesTo },
                { header: t('pages:redirects.tableHeaders.listener'), cell: listenerNames },
              ]}
              empty={t('pages:redirects.noRewrites')}
              busy={busy}
              onReorder={(rules) => void reorder('rewrites', rules)}
              onEdit={(rule) => setDialog({ kind: 'rewrite', isNew: false, rule })}
              onCopy={(rule) => setDialog({ kind: 'rewrite', isNew: true, rule })}
              onDelete={(rule) => void confirmDelete(t('pages:redirects.confirmDeleteRewrite', { name: rule.name }), () => rewrites.remove(rule.id), changed)}
            />
          </section>
        </>
      )}

      {data && dialog?.kind === 'redirect' && (
        <RedirectDialog
          rule={dialog.rule}
          isNew={dialog.isNew}
          listeners={data.listeners}
          pages={data.pages}
          taken={names(data.redirects)}
          onSave={(fields) => save(redirects, data.redirects, dialog.isNew ? undefined : dialog.rule?.id, fields)}
          onClose={close}
        />
      )}
      {data && dialog?.kind === 'rewrite' && (
        <RewriteDialog
          rule={dialog.rule}
          isNew={dialog.isNew}
          listeners={data.listeners}
          taken={names(data.rewrites)}
          onSave={(fields) => save(rewrites, data.rewrites, dialog.isNew ? undefined : dialog.rule?.id, fields)}
          onClose={close}
        />
      )}
    </div>
  )
}
