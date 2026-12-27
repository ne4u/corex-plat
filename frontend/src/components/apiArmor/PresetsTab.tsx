import { useCallback } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from 'react-router-dom'
import { Plus } from 'lucide-react'
import { apiArmor, securityRules } from '../../services/api'
import useAction from '../../hooks/useAction'
import useLoad from '../../hooks/useLoad'
import { PresetRule } from '../../lib/apiArmor'
import { notifyConfigChanged } from '../../lib/configStatus'
import { TabHeader, TableCard, Th } from '../pageProtect/layout'
import { Badge, Button, Switch } from '../ui'
import { LoadState } from './shared'

interface Rule {
  id: number
  name: string
  enabled: boolean
  expression: string
  action: string
}

const shortName = (name: string) => name.replace(/^API Armor: /, '')

/** Security rules that API Armor suggests. A switch makes a rule, or turns the one that is there on and off. */
export default function PresetsTab() {
  const { t } = useTranslation(['pages', 'common'])
  const { busy, run } = useAction()
  const { data, error, reload } = useLoad(useCallback(async () => {
    const [presets, rules] = await Promise.all([apiArmor.presets.list(), securityRules.list()])
    return { presets: presets.data as PresetRule[], rules: rules.data as Rule[] }
  }, []))

  const ruleOf = (preset: PresetRule) => data?.rules.find((rule) => rule.name === preset.name)
  const missing = data?.presets.filter((preset) => !ruleOf(preset)).length ?? 0

  const change = (title: string, request: () => Promise<unknown>) => run(title, async () => {
    await request()
    await reload()
    void notifyConfigChanged()
  })

  const use = (preset: PresetRule, enabled: boolean) => {
    const rule = ruleOf(preset)
    const { name, expression, action, log, status_code } = preset
    return change(shortName(name), () => (rule
      ? securityRules.update(rule.id, { enabled })
      : securityRules.create({ name, expression, action, log, status_code, enabled, listener_ids: [] })))
  }

  return (
    <div className="space-y-4">
      <TabHeader title={t('pages:apiArmor.presets.title')} description={t('pages:apiArmor.presets.about')}>
        {missing > 0 && (
          <Button variant="secondary" icon={Plus} disabled={busy} onClick={() => void change(t('pages:apiArmor.presets.title'), () => apiArmor.presets.apply())}>
            {t('pages:apiArmor.presets.addAll', { count: missing })}
          </Button>
        )}
      </TabHeader>
      <LoadState loaded={!!data} error={error} onRetry={() => void reload()} />
      {data && (
        <>
          <TableCard className="min-w-[44rem] table-fixed">
            <thead className="border-b border-border text-muted-foreground">
              <tr>
                <Th className="ps-4">{t('pages:apiArmor.presets.rule')}</Th>
                <Th className="w-[36%]">{t('pages:apiArmor.presets.condition')}</Th>
                <Th className="w-28">{t('pages:apiArmor.presets.action')}</Th>
                <Th className="w-20">{t('pages:apiArmor.presets.on')}</Th>
              </tr>
            </thead>
            <tbody>
              {data.presets.map((preset) => {
                const rule = ruleOf(preset)
                const { action, expression } = rule ?? preset
                return (
                  <tr key={preset.name} className="border-b border-border align-top last:border-0">
                    <td className="py-3 pe-4 ps-4">
                      <div className="font-medium">{shortName(preset.name)}</div>
                      <div className="mt-1 text-xs text-muted-foreground">{preset.description}</div>
                    </td>
                    <td className="py-3 pe-4 font-mono text-xs leading-5 [overflow-wrap:anywhere]">{expression}</td>
                    <td className="py-3 pe-4"><Badge size="sm" variant={action === 'block' ? 'error' : 'default'}>{t(`pages:apiArmor.presets.actions.${action}`, action)}</Badge></td>
                    <td className="py-3 pe-4">
                      <Switch aria-label={shortName(preset.name)} checked={!!rule?.enabled} disabled={busy} onChange={(enabled) => void use(preset, enabled)} />
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </TableCard>
          <p className="text-sm text-muted-foreground">
            {t('pages:apiArmor.presets.more')} <Link to="/security-rules" className="text-primary hover:underline">{t('pages:apiArmor.presets.toRules')}</Link>
          </p>
        </>
      )}
    </div>
  )
}
