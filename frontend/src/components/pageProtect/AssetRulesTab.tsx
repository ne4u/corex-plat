import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { FlaskConical } from 'lucide-react'
import { pageProtect, getErrorDetail } from '../../services/api'
import { useNotifications } from '../../contexts/NotificationContext'
import { Badge, Button, SegmentedControl } from '../ui'
import { CategoryLabel } from './ScriptAnalysis'
import { DomainRuleTestResult, Exclusion } from './analysisTypes'
import DomainRulesTab from './DomainRulesTab'
import ExclusionsTab from './ExclusionsTab'
import { useUrlParam } from './useUrlParam'

/** Rules about assets: how a domain is classified, and what stays out of the inventory. */
export default function AssetRulesTab() {
  const { t } = useTranslation('pages')
  const [section, setSection] = useUrlParam('section')
  const [version, setVersion] = useState(0)
  const onChanged = useCallback(() => setVersion(v => v + 1), [])
  const current = section === 'exclusions' ? 'exclusions' : 'domains'

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-start gap-3">
        <SegmentedControl
          aria-label={t('pageProtect.tabs.rules')}
          options={[
            { value: 'domains', label: t('pageProtect.tabs.domainRules') },
            { value: 'exclusions', label: t('pageProtect.tabs.exclusions') },
          ]}
          value={current}
          onChange={v => setSection(v === 'domains' ? '' : v)}
        />
        <UrlTest rulesVersion={version} />
      </div>
      {current === 'domains' ? <DomainRulesTab onChanged={onChanged} /> : <ExclusionsTab onChanged={onChanged} />}
    </div>
  )
}

interface TestResult {
  url: string
  exclusion: Exclusion | null
  domain: DomainRuleTestResult
}

/** Says what both kinds of rules do to one URL. Asks again when a rule changes. */
function UrlTest({ rulesVersion }: { rulesVersion: number }) {
  const { t } = useTranslation('pages')
  const { addNotification } = useNotifications()
  const [url, setUrl] = useState('')
  const [result, setResult] = useState<TestResult | null>(null)

  const run = useCallback(async (tested: string) => {
    try {
      const [excluded, domain] = await Promise.all([
        pageProtect.exclusions.test(tested),
        pageProtect.domainRules.test(tested),
      ])
      setResult({ url: tested, exclusion: excluded.data.excluded ? excluded.data.rule : null, domain: domain.data })
    } catch (err) {
      setResult(null)
      addNotification({ type: 'error', title: t('pageProtect.domainRules.testTitle'), message: getErrorDetail(err) })
    }
  }, [addNotification, t])

  const tested = useRef<string | null>(null)
  useEffect(() => {
    if (rulesVersion && tested.current) run(tested.current)
  }, [rulesVersion, run])

  const submit = () => {
    tested.current = url.trim()
    run(tested.current)
  }

  const exclusion = result?.exclusion
  return (
    <div className="ms-auto w-full max-w-xl space-y-2">
      <form className="flex gap-2" onSubmit={e => { e.preventDefault(); submit() }}>
        <input
          className="input flex-1"
          aria-label={t('pageProtect.domainRules.testTitle')}
          placeholder={t('pageProtect.rules.testPlaceholder')}
          value={url}
          onChange={e => {
            setUrl(e.target.value)
            setResult(null)
            tested.current = null
          }}
        />
        <Button type="submit" variant="secondary" icon={FlaskConical} disabled={!url.trim()}>{t('pageProtect.domainRules.testButton')}</Button>
      </form>
      {result && (
        <div className="space-y-1.5 rounded-lg border border-border bg-card px-3 py-2.5 text-sm" data-testid="url-test-result">
          <p>
            {exclusion
              ? t('pageProtect.exclusions.testExcluded', {
                  match: t(`pageProtect.exclusions.matchTypes.${exclusion.match_type}`),
                  pattern: exclusion.pattern,
                  action: t(`pageProtect.exclusions.actions.${exclusion.action}`),
                })
              : t('pageProtect.exclusions.testNotExcluded')}
          </p>
          {/* A dropped asset is never recorded, so it is never classified either. */}
          {exclusion?.action !== 'drop' && (
            <p className="flex flex-wrap items-center gap-x-2 gap-y-1">
              <CategoryLabel category={result.domain.category} />
              {result.domain.vendor && <Badge size="sm" variant="success">{t('pageProtect.domainRules.trust.vendor')}</Badge>}
              <span className="text-xs text-muted-foreground">
                {result.domain.rule
                  ? t('pageProtect.domainRules.testRule', {
                      source: t(`pageProtect.domainRules.sources.${result.domain.rule.source}`),
                      pattern: result.domain.rule.pattern,
                    })
                  : t('pageProtect.domainRules.testNoRule')}
              </span>
            </p>
          )}
        </div>
      )}
    </div>
  )
}
