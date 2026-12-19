import React, { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { BadgeCheck, Pencil, Trash2, WandSparkles } from 'lucide-react'
import { verifiedBots, securityLists, getErrorDetail } from '../services/api'
import useApiList from '../hooks/useApiList'
import Modal from '../components/Modal'
import MultiValueInput, { MultiValueOption } from '../components/MultiValueInput'
import { Badge, IconButton } from '../components/ui'
import BotWizard from '../components/wizard/BotWizard'

type Category = 'search' | 'ai_crawler' | 'ai_agent' | 'monitoring' | 'custom'

interface VerifiedBot {
  id: number
  slug: string
  name: string
  category: Category
  enabled: boolean
  user_agent_patterns: string[]
  rdns_suffixes: string[]
  feed_catalog_ids: string[]
  signature_agents: string[]
  source: 'core' | 'custom'
  notes: string | null
}

interface FeedStatus {
  catalog_id: string
  ok: boolean
  created?: boolean
  refresh_ok?: boolean
  error?: string | null
}

const CATEGORIES: Category[] = ['search', 'ai_crawler', 'ai_agent', 'monitoring', 'custom']
const CATEGORY_VARIANT: Record<Category, 'info' | 'warning' | 'success' | 'default'> = {
  search: 'info',
  ai_crawler: 'warning',
  ai_agent: 'success',
  monitoring: 'default',
  custom: 'default',
}

const lines = (s: string) => s.split('\n').map(v => v.trim()).filter(Boolean)
const csv = (s: string) => s.split(',').map(v => v.trim()).filter(Boolean)

function emptyForm() {
  return {
    slug: '', name: '', category: 'custom' as Category, enabled: false,
    user_agent_patterns: '', rdns_suffixes: '', feed_catalog_ids: '', signature_agents: '', notes: '',
  }
}

export default function VerifiedBots() {
  const { t } = useTranslation(['pages', 'common'])
  const { items, setItems, reload } = useApiList<VerifiedBot>(verifiedBots.list)
  const [feedOptions, setFeedOptions] = useState<MultiValueOption[]>([])
  const [editing, setEditing] = useState<VerifiedBot | null>(null)
  const [modalOpen, setModalOpen] = useState(false)
  const [wizardOpen, setWizardOpen] = useState(false)
  const [form, setForm] = useState(emptyForm())
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const [testUa, setTestUa] = useState('')
  const [testIp, setTestIp] = useState('')
  const [testHeaders, setTestHeaders] = useState('')
  const [testDisabled, setTestDisabled] = useState(false)
  const [testResult, setTestResult] = useState<any>(null)

  useEffect(() => {
    securityLists.catalog.list()
      .then(res => setFeedOptions(
        (res.data?.entries || [])
          .filter((e: any) => e.list_type === 'network' && e.category === 'trusted')
          .map((e: any) => ({ value: e.id, label: e.name })),
      ))
      .catch(() => setFeedOptions([]))
  }, [])

  const feedName = useMemo(() => Object.fromEntries(feedOptions.map(o => [o.value, o.label || o.value])), [feedOptions])
  const isCore = editing?.source === 'core'

  const reportFeeds = (bot: VerifiedBot, feeds: FeedStatus[] | undefined) => {
    const failed = (feeds || []).filter(f => !f.ok || f.refresh_ok === false)
    if (failed.length) {
      setNotice(t('pages:verifiedBots.feedProblems', {
        name: bot.name,
        feeds: failed.map(f => `${feedName[f.catalog_id] || f.catalog_id}${f.error ? ` (${f.error})` : ''}`).join(', '),
      }))
    } else if ((feeds || []).some(f => f.created)) {
      setNotice(t('pages:verifiedBots.feedsSubscribed', { name: bot.name }))
    }
  }

  const toggle = async (bot: VerifiedBot) => {
    setError('')
    setNotice('')
    try {
      const res = await verifiedBots.update(bot.id, { enabled: !bot.enabled })
      setItems(items.map(b => (b.id === bot.id ? res.data : b)))
      reportFeeds(res.data, res.data.feeds)
    } catch (e) {
      setError(getErrorDetail(e))
    }
  }

  const openAdd = () => {
    setEditing(null)
    setForm(emptyForm())
    setError('')
    setModalOpen(true)
  }

  const openEdit = (bot: VerifiedBot) => {
    setEditing(bot)
    setForm({
      slug: bot.slug, name: bot.name, category: bot.category, enabled: bot.enabled,
      user_agent_patterns: bot.user_agent_patterns.join('\n'),
      rdns_suffixes: bot.rdns_suffixes.join('\n'),
      feed_catalog_ids: bot.feed_catalog_ids.join(','),
      signature_agents: bot.signature_agents.join('\n'),
      notes: bot.notes || '',
    })
    setError('')
    setModalOpen(true)
  }

  const submit = async (e: React.FormEvent) => {
    e.preventDefault()
    setError('')
    setNotice('')
    const payload: Record<string, unknown> = isCore
      ? { enabled: form.enabled, notes: form.notes || null }
      : {
          name: form.name,
          category: form.category,
          enabled: form.enabled,
          user_agent_patterns: lines(form.user_agent_patterns),
          rdns_suffixes: lines(form.rdns_suffixes),
          feed_catalog_ids: csv(form.feed_catalog_ids),
          signature_agents: lines(form.signature_agents),
          notes: form.notes || null,
        }
    try {
      const res = editing
        ? await verifiedBots.update(editing.id, payload)
        : await verifiedBots.create({ ...payload, slug: form.slug })
      reportFeeds(res.data, res.data.feeds)
      setModalOpen(false)
      reload()
    } catch (err) {
      setError(getErrorDetail(err))
    }
  }

  const remove = async (bot: VerifiedBot) => {
    if (!confirm(t('pages:verifiedBots.confirmDelete', { name: bot.name }))) return
    try {
      await verifiedBots.remove(bot.id)
      reload()
    } catch (e) {
      setError(getErrorDetail(e))
    }
  }

  const runTest = async (e: React.FormEvent) => {
    e.preventDefault()
    const headers: Record<string, string> = {}
    for (const line of lines(testHeaders)) {
      const i = line.indexOf(':')
      if (i > 0) headers[line.slice(0, i).trim()] = line.slice(i + 1).trim()
    }
    try {
      const res = await verifiedBots.test({ user_agent: testUa, ip: testIp, headers, include_disabled: testDisabled })
      setTestResult(res.data)
    } catch (err) {
      setTestResult({ error: getErrorDetail(err) })
    }
  }

  const methods = (b: VerifiedBot) => (
    <div className="flex flex-wrap gap-1">
      {b.feed_catalog_ids.length > 0 && (
        <span title={b.feed_catalog_ids.map(f => feedName[f] || f).join(', ')}>
          <Badge size="sm" variant="info">{t('pages:verifiedBots.methods.ipFeed')}</Badge>
        </span>
      )}
      {b.rdns_suffixes.length > 0 && (
        <span title={b.rdns_suffixes.join(', ')}><Badge size="sm" variant="info">{t('pages:verifiedBots.methods.rdns')}</Badge></span>
      )}
      {b.signature_agents.length > 0 && (
        <span title={b.signature_agents.join(', ')}><Badge size="sm" variant="success">{t('pages:verifiedBots.methods.webBotAuth')}</Badge></span>
      )}
    </div>
  )

  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <h2 className="text-2xl font-bold flex items-center gap-2">
          <BadgeCheck className="h-5 w-5 text-primary" /> {t('pages:verifiedBots.title')}
        </h2>
        <div className="flex gap-2">
          <button onClick={() => setWizardOpen(true)} className="btn-secondary flex items-center gap-1">
            <WandSparkles className="h-4 w-4" /> {t('pages:wizards.common.launch')}
          </button>
          <button onClick={openAdd} className="btn-primary">{t('pages:verifiedBots.addBot')}</button>
        </div>
      </div>
      {wizardOpen && <BotWizard onClose={() => setWizardOpen(false)} onDone={reload} />}
      <p className="text-sm text-muted-foreground">{t('pages:verifiedBots.description')}</p>
      {error && <div className="text-sm text-red-400">{error}</div>}
      {notice && <div className="text-sm text-amber-400">{notice}</div>}

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm overflow-x-auto">
        <table className="w-full text-sm text-start">
          <thead className="text-muted-foreground border-b border-border">
            <tr>
              <th className="py-2">{t('pages:verifiedBots.table.enabled')}</th>
              <th>{t('pages:verifiedBots.table.name')}</th>
              <th>{t('pages:verifiedBots.table.category')}</th>
              <th>{t('pages:verifiedBots.table.userAgent')}</th>
              <th>{t('pages:verifiedBots.table.methods')}</th>
              <th>{t('pages:verifiedBots.table.source')}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map(b => (
              <tr key={b.id} className="border-b border-border last:border-0">
                <td className="py-2">
                  <input
                    type="checkbox"
                    checked={b.enabled}
                    onChange={() => toggle(b)}
                    aria-label={t('pages:verifiedBots.toggleLabel', { name: b.name })}
                  />
                </td>
                <td>
                  <div className="font-medium">{b.name}</div>
                  <div className="text-xs text-muted-foreground font-mono">{b.slug}</div>
                </td>
                <td><Badge size="sm" variant={CATEGORY_VARIANT[b.category]}>{t(`pages:verifiedBots.categories.${b.category}`)}</Badge></td>
                <td className="text-xs font-mono text-muted-foreground max-w-xs truncate" title={b.user_agent_patterns.join(' | ')}>
                  {b.user_agent_patterns.length ? b.user_agent_patterns.join(' | ') : t('pages:verifiedBots.signatureOnly')}
                </td>
                <td>{methods(b)}</td>
                <td className="text-xs text-muted-foreground">{t(`pages:verifiedBots.sources.${b.source}`)}</td>
                <td className="whitespace-nowrap space-x-1">
                  <IconButton icon={Pencil} aria-label={t('common:actions.edit')} onClick={() => openEdit(b)} />
                  {b.source === 'custom' && (
                    <IconButton icon={Trash2} variant="danger" aria-label={t('common:actions.delete')} onClick={() => remove(b)} />
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="text-xs text-muted-foreground mt-3">{t('pages:verifiedBots.ruleHint')}</p>
      </div>

      <div className="rounded-lg border border-border bg-card p-6 shadow-sm space-y-3">
        <h3 className="text-lg font-semibold">{t('pages:verifiedBots.test.title')}</h3>
        <p className="text-xs text-muted-foreground">{t('pages:verifiedBots.test.description')}</p>
        <form onSubmit={runTest} className="space-y-3">
          <div className="grid grid-cols-3 gap-3">
            <div className="col-span-2">
              <label className="label" htmlFor="vb-test-ua">{t('pages:verifiedBots.test.userAgent')}</label>
              <input id="vb-test-ua" className="input" value={testUa} onChange={e => setTestUa(e.target.value)} placeholder="Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)" />
            </div>
            <div>
              <label className="label" htmlFor="vb-test-ip">{t('pages:verifiedBots.test.ip')}</label>
              <input id="vb-test-ip" className="input" value={testIp} onChange={e => setTestIp(e.target.value)} placeholder="66.249.66.1" required />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="vb-test-headers">{t('pages:verifiedBots.test.headers')}</label>
            <textarea id="vb-test-headers" className="input font-mono" rows={2} value={testHeaders} onChange={e => setTestHeaders(e.target.value)} placeholder='Signature-Agent: "https://chatgpt.com"' />
          </div>
          <div className="flex items-center justify-between">
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" checked={testDisabled} onChange={e => setTestDisabled(e.target.checked)} />
              {t('pages:verifiedBots.test.includeDisabled')}
            </label>
            <button className="btn-primary">{t('pages:verifiedBots.test.run')}</button>
          </div>
        </form>
        {testResult && (
          <div className="text-sm space-y-1" data-testid="vb-test-result">
            {testResult.error ? (
              <div className="text-red-400">{testResult.error}</div>
            ) : !testResult.matched ? (
              <div className="text-muted-foreground">{t('pages:verifiedBots.test.noMatch')}</div>
            ) : (
              <>
                <div>
                  {testResult.verified
                    ? <Badge size="sm" variant="success">{t('pages:verifiedBots.test.verified', { method: testResult.method })}</Badge>
                    : <Badge size="sm" variant="error">{t('pages:verifiedBots.test.unverified')}</Badge>}
                  <span className="ms-2">{testResult.name} <span className="text-xs text-muted-foreground font-mono">({testResult.slug})</span></span>
                  {testResult.enabled === false && <span className="ms-2 text-xs text-amber-400">{t('pages:verifiedBots.test.disabledNote')}</span>}
                </div>
                <pre className="text-xs bg-muted rounded p-2 overflow-x-auto">{JSON.stringify(testResult.checks, null, 2)}</pre>
              </>
            )}
          </div>
        )}
      </div>

      <Modal
        open={modalOpen}
        onClose={() => setModalOpen(false)}
        title={editing ? t('pages:verifiedBots.modal.editTitle', { name: editing.name }) : t('pages:verifiedBots.modal.addTitle')}
      >
        <form onSubmit={submit} className="space-y-3">
          {isCore && <p className="text-xs text-muted-foreground">{t('pages:verifiedBots.modal.coreLocked')}</p>}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="vb-slug">{t('pages:verifiedBots.modal.slug')}</label>
              <input id="vb-slug" className="input font-mono" value={form.slug} disabled={!!editing} onChange={e => setForm({ ...form, slug: e.target.value })} placeholder="uptime-probe" required />
            </div>
            <div>
              <label className="label" htmlFor="vb-name">{t('pages:verifiedBots.modal.name')}</label>
              <input id="vb-name" className="input" value={form.name} disabled={isCore} onChange={e => setForm({ ...form, name: e.target.value })} required />
            </div>
            <div>
              <label className="label" htmlFor="vb-category">{t('pages:verifiedBots.modal.category')}</label>
              <select id="vb-category" className="input" value={form.category} disabled={isCore} onChange={e => setForm({ ...form, category: e.target.value as Category })}>
                {CATEGORIES.map(c => <option key={c} value={c}>{t(`pages:verifiedBots.categories.${c}`)}</option>)}
              </select>
            </div>
            <div className="flex items-end">
              <label className="flex items-center gap-2 text-sm">
                <input type="checkbox" checked={form.enabled} onChange={e => setForm({ ...form, enabled: e.target.checked })} />
                {t('pages:verifiedBots.modal.enabled')}
              </label>
            </div>
          </div>
          <div>
            <label className="label" htmlFor="vb-ua">{t('pages:verifiedBots.modal.userAgentPatterns')}</label>
            <textarea id="vb-ua" className="input font-mono" rows={2} value={form.user_agent_patterns} disabled={isCore} onChange={e => setForm({ ...form, user_agent_patterns: e.target.value })} placeholder={'UptimeProbe/\\d+'} />
            <p className="text-xs text-muted-foreground mt-1">{t('pages:verifiedBots.modal.userAgentHint')}</p>
          </div>
          <div>
            <label className="label">{t('pages:verifiedBots.modal.feeds')}</label>
            {isCore ? (
              <div className="text-sm">{form.feed_catalog_ids ? csv(form.feed_catalog_ids).map(f => feedName[f] || f).join(', ') : '—'}</div>
            ) : (
              <MultiValueInput value={form.feed_catalog_ids} onChange={v => setForm({ ...form, feed_catalog_ids: v })} options={feedOptions} allowCustom={false} />
            )}
            <p className="text-xs text-muted-foreground mt-1">{t('pages:verifiedBots.modal.feedsHint')}</p>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label className="label" htmlFor="vb-rdns">{t('pages:verifiedBots.modal.rdnsSuffixes')}</label>
              <textarea id="vb-rdns" className="input font-mono" rows={2} value={form.rdns_suffixes} disabled={isCore} onChange={e => setForm({ ...form, rdns_suffixes: e.target.value })} placeholder=".probes.example.net" />
            </div>
            <div>
              <label className="label" htmlFor="vb-sig">{t('pages:verifiedBots.modal.signatureAgents')}</label>
              <textarea id="vb-sig" className="input font-mono" rows={2} value={form.signature_agents} disabled={isCore} onChange={e => setForm({ ...form, signature_agents: e.target.value })} placeholder="https://agent.example.com" />
            </div>
          </div>
          <div>
            <label className="label" htmlFor="vb-notes">{t('pages:verifiedBots.modal.notes')}</label>
            <textarea id="vb-notes" className="input" rows={2} value={form.notes} onChange={e => setForm({ ...form, notes: e.target.value })} />
          </div>
          {error && <div className="text-sm text-red-400">{error}</div>}
          <button className="btn-primary w-full">{t('common:actions.save')}</button>
        </form>
      </Modal>
    </div>
  )
}
