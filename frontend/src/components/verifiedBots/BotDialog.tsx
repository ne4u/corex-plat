import { ReactNode, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CATEGORIES, Category, freeSlug, IpList, linesOf, VerifiedBot } from '../../lib/verifiedBots'
import FormDialog from '../FormDialog'
import { Field, Fields, Toggle } from '../pageProtect/formFields'

export type BotFields = Partial<Omit<VerifiedBot, 'id' | 'source'>>

interface Props {
  /** Without it, the dialog adds a new one. */
  bot?: VerifiedBot
  /** The names in rules of all bots. */
  taken: string[]
  lists: IpList[]
  onSave: (fields: BotFields) => Promise<unknown>
  onClose: () => void
}

/** Shows a bot that comes with coreX, of which only the notes can be changed. */
export function BuiltInDialog({ bot, lists, onSave, onClose }: Props & { bot: VerifiedBot }) {
  const { t } = useTranslation('pages')
  const [notes, setNotes] = useState(bot.notes ?? '')
  const facts: [string, ReactNode][] = [
    ['userAgent', <Codes values={bot.user_agent_patterns} />],
    ['lists', bot.feed_catalog_ids.map((id) => lists.find((one) => one.id === id)?.name ?? id).join(', ')],
    ['dns', <Codes values={bot.rdns_suffixes} />],
    ['signature', <Codes values={bot.signature_agents} />],
    ['slug', <Codes values={[bot.slug]} />],
  ]
  const given = { userAgent: bot.user_agent_patterns, lists: bot.feed_catalog_ids, dns: bot.rdns_suffixes, signature: bot.signature_agents, slug: [bot.slug] }
  return (
    <FormDialog title={bot.name} read={() => ({ notes: notes.trim() || null })} onSave={onSave} onClose={onClose}>
      <p className="text-sm text-muted-foreground">{t(`verifiedBots.about.${bot.slug}`, { defaultValue: '' })} {t('verifiedBots.modal.builtIn')}</p>
      <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[14rem_1fr]">
        {facts.filter(([id]) => given[id as keyof typeof given].length > 0).map(([id, value]) => (
          <div key={id} className="contents">
            <dt className="text-muted-foreground">{t(`verifiedBots.facts.${id}`)}</dt>
            <dd className="-mt-2 [overflow-wrap:anywhere] sm:mt-0">{value}</dd>
          </div>
        ))}
      </dl>
      <Field label={t('verifiedBots.modal.notes')}>
        {(id) => <textarea id={id} className="input" rows={2} maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} />}
      </Field>
    </FormDialog>
  )
}

function Codes({ values }: { values: string[] }) {
  return values.map((value) => <code key={value} dir="ltr" className="block">{value}</code>)
}

/** Adds a bot of your own, or changes it. */
export function OwnDialog({ bot, taken, lists, onSave, onClose }: Props) {
  const { t } = useTranslation(['pages', 'common'])
  const [name, setName] = useState(bot?.name ?? '')
  const [category, setCategory] = useState<Category>(bot?.category ?? 'custom')
  const [enabled, setEnabled] = useState(bot?.enabled ?? true)
  const [patterns, setPatterns] = useState(bot?.user_agent_patterns.join('\n') ?? '')
  const [listIds, setListIds] = useState(bot?.feed_catalog_ids ?? [])
  const [suffixes, setSuffixes] = useState(bot?.rdns_suffixes.join('\n') ?? '')
  const [agents, setAgents] = useState(bot?.signature_agents.join('\n') ?? '')
  const [notes, setNotes] = useState(bot?.notes ?? '')
  const slug = bot?.slug ?? freeSlug(name, taken)

  const read = (): BotFields | string => {
    if (!name.trim()) return t('pages:verifiedBots.problems.name')
    const fields = {
      name: name.trim(),
      category,
      enabled,
      user_agent_patterns: linesOf(patterns),
      feed_catalog_ids: listIds,
      rdns_suffixes: linesOf(suffixes),
      signature_agents: linesOf(agents),
      notes: notes.trim() || null,
    }
    if (!fields.user_agent_patterns.length && !fields.signature_agents.length) return t('pages:verifiedBots.problems.claim')
    if (!listIds.length && !fields.rdns_suffixes.length && !fields.signature_agents.length) return t('pages:verifiedBots.problems.proof')
    return bot ? fields : { ...fields, slug }
  }

  const area = (label: string, help: string, placeholder: string, value: string, onChange: (value: string) => void) => (
    <Field label={t(`pages:verifiedBots.modal.${label}`)} help={t(`pages:verifiedBots.modal.${help}`)}>
      {(id) => <textarea id={id} className="input font-mono" dir="ltr" rows={2} spellCheck={false} placeholder={placeholder} value={value} onChange={(e) => onChange(e.target.value)} />}
    </Field>
  )

  return (
    <FormDialog
      title={bot ? t('pages:verifiedBots.modal.editTitle', { name: bot.name }) : t('pages:verifiedBots.addBot')}
      submitLabel={bot ? undefined : t('common:actions.add')}
      read={read}
      onSave={onSave}
      onClose={onClose}
    >
      <Fields>
        <Field label={t('pages:verifiedBots.modal.name')} help={bot || name.trim() ? t('pages:verifiedBots.modal.nameInRules', { slug }) : undefined}>
          {(id) => <input id={id} type="text" className="input" autoComplete="off" maxLength={128} value={name} onChange={(e) => setName(e.target.value)} />}
        </Field>
        <Field label={t('pages:verifiedBots.modal.category')} help={t('pages:verifiedBots.modal.categoryHelp', { category })}>
          {(id) => (
            <select id={id} className="input" value={category} onChange={(e) => setCategory(e.target.value as Category)}>
              {CATEGORIES.map((one) => <option key={one} value={one}>{t(`pages:verifiedBots.categories.${one}`)}</option>)}
            </select>
          )}
        </Field>
      </Fields>

      <Step title={t('pages:verifiedBots.modal.claimTitle')} help={t('pages:verifiedBots.modal.claimHelp')}>
        {area('userAgentPatterns', 'userAgentHelp', 'UptimeProbe/\\d+', patterns, setPatterns)}
      </Step>

      <Step title={t('pages:verifiedBots.modal.proofTitle')} help={t('pages:verifiedBots.modal.proofHelp')}>
        <Fields>
          {area('rdnsSuffixes', 'rdnsHelp', '.probes.example.net', suffixes, setSuffixes)}
          {area('signatureAgents', 'signatureHelp', 'https://agent.example.com', agents, setAgents)}
        </Fields>
        {lists.length > 0 && (
          <fieldset>
            <legend className="label">{t('pages:verifiedBots.modal.feeds')}</legend>
            <div className="grid max-h-40 gap-x-4 gap-y-1.5 overflow-y-auto rounded-lg border border-subtle p-3 sm:grid-cols-2">
              {lists.map((one) => (
                <label key={one.id} className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    checked={listIds.includes(one.id)}
                    onChange={(e) => setListIds(e.target.checked ? [...listIds, one.id] : listIds.filter((id) => id !== one.id))}
                  />
                  {one.name}
                </label>
              ))}
            </div>
            <p className="mt-1 text-xs text-muted-foreground">{t('pages:verifiedBots.modal.feedsHelp')}</p>
          </fieldset>
        )}
      </Step>

      <Field label={t('pages:verifiedBots.modal.notes')}>
        {(id) => <textarea id={id} className="input" rows={2} maxLength={2000} value={notes} onChange={(e) => setNotes(e.target.value)} />}
      </Field>
      <Toggle label={t('pages:verifiedBots.modal.enabled')} help={t('pages:verifiedBots.modal.enabledHelp')} checked={enabled} onChange={setEnabled} />
    </FormDialog>
  )
}

function Step({ title, help, children }: { title: string; help: string; children: ReactNode }) {
  return (
    <section className="space-y-3 border-t border-border pt-4">
      <div>
        <h4 className="font-semibold">{title}</h4>
        <p className="mt-0.5 text-xs text-muted-foreground">{help}</p>
      </div>
      {children}
    </section>
  )
}
