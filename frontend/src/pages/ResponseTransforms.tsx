import { ReactNode, useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Plus, Shield, Wand2 } from 'lucide-react'
import { backends, getErrorDetail, pageProtect, responseTransforms } from '../services/api'
import { Problem, SecondLine, TabHeader } from '../components/pageProtect/layout'
import RuleTable from '../components/redirects/RuleTable'
import TransformDialog, { TransformData } from '../components/transforms/TransformDialog'
import { Button, Switch } from '../components/ui'
import { formatSeconds } from '../components/businessLogic/model'
import { useNotifications } from '../contexts/NotificationContext'
import useConfirmedDelete from '../hooks/useConfirmedDelete'
import { notifyConfigChanged } from '../lib/configStatus'
import { backendIds, isToken, maskExample, readAnswers, sizeName, SIZES, toDraft, Transform } from '../lib/transforms'

interface Beacon {
  monitoring_enabled?: boolean
  beacon_injection_enabled?: boolean
  beacon_trust_enabled?: boolean
  beacon_backend_ids?: number[]
}

interface Data {
  rules: Transform[]
  backends: { id: number; name: string }[]
  beacon: Beacon | null
}

// A script can have many lines.
const LONG = 120

const Code = ({ children }: { children: string }) => (
  <span className="font-mono text-xs [overflow-wrap:anywhere]" title={children.length > LONG ? children : undefined}>
    {children.length > LONG ? `${children.slice(0, LONG)}…` : children}
  </span>
)

export default function ResponseTransforms() {
  const { t, i18n } = useTranslation(['pages', 'common', 'nav'])
  const { addNotification } = useNotifications()
  const confirmDelete = useConfirmedDelete()
  const [data, setData] = useState<Data | null>(null)
  const [loadError, setLoadError] = useState('')
  const [busy, setBusy] = useState(false)
  const [dialog, setDialog] = useState<{ rule?: Transform; isNew: boolean } | null>(null)

  const load = useCallback(async () => {
    try {
      const [rules, pools, beacon] = await Promise.all([
        responseTransforms.list(),
        backends.list(),
        // The page works without this.
        pageProtect.settings.get().then((r) => r.data as Beacon, () => null),
      ])
      const byName = [...(pools.data as Data['backends'])].sort((a, b) => a.name.localeCompare(b.name, undefined, { numeric: true }))
      setData({ rules: rules.data, backends: byName, beacon })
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

  const save = async (fields: TransformData) => {
    if (dialog?.rule && !dialog.isNew) await responseTransforms.update(dialog.rule.id, fields)
    else {
      const last = Math.max(-1, ...(data?.rules ?? []).map((r) => r.priority))
      await responseTransforms.create({ ...fields, enabled: true, priority: last + 1 })
    }
    await changed()
  }

  /** Shows a change at once, saves it, and gets the real state. */
  const apply = async (rules: Transform[], request: () => Promise<unknown>) => {
    setData((prev) => prev && { ...prev, rules })
    setBusy(true)
    try {
      await request()
    } catch (err) {
      addNotification({ type: 'error', title: t('nav:items.responseTransforms'), message: getErrorDetail(err, t('common:errors.saveFailed')) })
    }
    await changed()
    setBusy(false)
  }

  const names = (ids: number[]) => ids.map((id) => data?.backends.find((b) => b.id === id)?.name ?? `#${id}`).sort().join(', ')

  const does = (rule: Transform) => {
    const draft = toDraft(rule)
    const line = (label: string, value: ReactNode) => (
      <div>
        <span className="text-xs text-muted-foreground">{label}</span> {value}
      </div>
    )
    const what = {
      mask: () => (
        <>
          <div>
            {t(`pages:responseTransforms.does.mask.${draft.what}`)}
            {draft.what === 'own' && <> <Code>{draft.pattern}</Code></>}
          </div>
          <SecondLine className="whitespace-normal">
            {t(`pages:responseTransforms.mask.modes.${draft.shown}`)}: <span className="font-mono">{maskExample(draft.what, draft.shown, draft.prefix)}</span>
          </SecondLine>
          {isToken(draft.shown) && (
            <SecondLine className="whitespace-normal">
              {[
                draft.shown === 'tokenize' && t('pages:responseTransforms.does.ttl', { time: formatSeconds(draft.ttl, i18n.language) }),
                draft.query && t('pages:responseTransforms.does.query'),
              ].filter(Boolean).join(', ')}
            </SecondLine>
          )}
        </>
      ),
      replace: () => (
        <>
          {line(t('pages:responseTransforms.does.replace'), <Code>{draft.find}</Code>)}
          {draft.replacement
            ? line(t('pages:responseTransforms.does.with'), <Code>{draft.replacement}</Code>)
            : line(t('pages:responseTransforms.does.withNothing'), null)}
        </>
      ),
      inject: () => (
        <>
          {line(t('pages:responseTransforms.does.insert'), <Code>{draft.insert}</Code>)}
          {draft.place === 'own'
            ? line(t(`pages:responseTransforms.does.position.${draft.position}`), <Code>{draft.find}</Code>)
            : line(t(`pages:responseTransforms.does.place.${draft.place}`), null)}
        </>
      ),
    }[draft.kind]
    return (
      <div className="min-w-56">
        {what()}
        {rule.problem && <Problem>{t('pages:responseTransforms.broken', { problem: rule.problem })}</Problem>}
      </div>
    )
  }

  const answers = (rule: Transform) => {
    const read = readAnswers(rule.content_types)
    return (
      <>
        {read
          ? [...read.chosen.map((name) => t(`pages:responseTransforms.answers.names.${name}`)), read.other].filter(Boolean).join(', ')
          : <span className="text-muted-foreground">{t('common:scope.all')}</span>}
        {rule.max_body_size !== SIZES[0] && <SecondLine>{t('pages:responseTransforms.size.upTo', { size: sizeName(rule.max_body_size) })}</SecondLine>}
      </>
    )
  }

  const forBackends = (rule: Transform) => {
    const ids = backendIds(rule)
    return ids.length > 0 ? names(ids) : <span className="text-muted-foreground">{t('common:scope.all')}</span>
  }

  const toggle = (rule: Transform) => (
    <Switch
      aria-label={t('pages:responseTransforms.use', { name: rule.name })}
      checked={rule.enabled}
      disabled={busy}
      onChange={(enabled) => void apply(
        (data?.rules ?? []).map((r) => (r.id === rule.id ? { ...r, enabled } : r)),
        () => responseTransforms.update(rule.id, { enabled }),
      )}
    />
  )

  const beacon = data?.beacon
  const inserts = beacon?.monitoring_enabled && (beacon.beacon_injection_enabled || beacon.beacon_trust_enabled)
  const beaconBackends = beacon?.beacon_backend_ids ?? []

  return (
    <div className="space-y-6">
      <h2 className="flex items-center gap-2 text-2xl font-bold"><Wand2 className="h-5 w-5 text-primary" /> {t('nav:items.responseTransforms')}</h2>

      {loadError && <p role="alert" className="text-sm text-red-400">{loadError}</p>}
      {!data && !loadError && <p className="text-sm text-muted-foreground">{t('common:actions.loading')}</p>}

      {data && (
        <section className="space-y-3">
          <TabHeader title={t('pages:responseTransforms.rules')} count={String(data.rules.length)} description={t('pages:responseTransforms.help')}>
            <Button icon={Plus} onClick={() => setDialog({ isNew: true })}>{t('pages:responseTransforms.add')}</Button>
          </TabHeader>
          {inserts && (
            <p className="flex items-start gap-2 text-sm text-muted-foreground">
              <Shield className="mt-0.5 h-4 w-4 shrink-0" />
              <span>
                {beaconBackends.length > 0
                  ? t('pages:responseTransforms.beaconFor', { names: names(beaconBackends) })
                  : t('pages:responseTransforms.beacon')}{' '}
                <Link to="/page-armor" className="text-primary hover:underline">{t('pages:responseTransforms.beaconSettings')}</Link>
              </span>
            </p>
          )}
          <RuleTable
            rules={data.rules}
            columns={[
              { header: t('pages:responseTransforms.tableHeaders.does'), cell: does },
              { header: t('pages:responseTransforms.tableHeaders.answers'), cell: answers },
              { header: t('pages:responseTransforms.backends'), cell: forBackends },
              { header: t('pages:responseTransforms.tableHeaders.on'), cell: toggle },
            ]}
            empty={t('pages:responseTransforms.empty')}
            busy={busy}
            onReorder={(rules) => void apply(rules, () => responseTransforms.reorder(rules.map((r) => r.id)))}
            onEdit={(rule) => setDialog({ rule, isNew: false })}
            onCopy={(rule) => setDialog({ rule, isNew: true })}
            onDelete={(rule) => void confirmDelete(t('pages:responseTransforms.confirmDelete', { name: rule.name }), () => responseTransforms.remove(rule.id), changed)}
          />
        </section>
      )}

      {data && dialog && (
        <TransformDialog
          rule={dialog.rule}
          isNew={dialog.isNew}
          backends={data.backends}
          taken={data.rules.filter((r) => dialog.isNew || r.id !== dialog.rule?.id).map((r) => r.name)}
          onSave={save}
          onClose={() => setDialog(null)}
        />
      )}
    </div>
  )
}
