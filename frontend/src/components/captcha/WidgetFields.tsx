import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { CaptchaSettings, Draft } from '../../lib/captcha'
import { captcha } from '../../services/api'
import { MoreOptions } from '../businessLogic/fields'
import { Field } from '../pageProtect/formFields'
import TestButton from '../TestButton'
import { SegmentedControl } from '../ui'
import type { Change } from './fields'

interface Check { name: 'widget' | 'wasm' | 'hashwx'; checked: boolean; ok: boolean; error: string | null; status: number | null }

/** Where browsers get the files of the native widget from, and the addresses it works with. */
export default function WidgetFields({ saved, draft, served, onChange }: {
  saved: CaptchaSettings
  draft: Draft
  /** Cap serves the files itself already. */
  served: boolean
  onChange: Change
}) {
  const { t } = useTranslation('pages')
  const label = useId()
  const own = draft.cap_widget_source === 'service'
  const names = { widget: t('captcha.widget.script'), wasm: t('captcha.widget.wasm'), hashwx: 'hashwx.wasm' }
  const addresses = [
    [t('captcha.widget.capUrl'), saved.cap_service_url],
    [t('captcha.widget.challengeUrl'), saved.challenge_url],
    [t('captcha.widget.proxyPath'), saved.proxy_path],
  ]
  return (
    <MoreOptions title={t('captcha.widget.title')} used={false}>
      <div>
        <span className="label" id={label}>{t('captcha.widget.source')}</span>
        <SegmentedControl
          aria-labelledby={label}
          options={[{ value: 'cdn', label: t('captcha.widget.cdn') }, { value: 'service', label: t('captcha.widget.service') }]}
          value={draft.cap_widget_source}
          onChange={(cap_widget_source) => onChange({ cap_widget_source })}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          {t(own ? 'captcha.widget.serviceHelp' : 'captcha.widget.cdnHelp')} {own && !served && t('captcha.widget.serviceOff')}
        </p>
      </div>
      {!own && (['cap_widget_cdn_url', 'cap_widget_wasm_url'] as const).map((name) => (
        <Field key={name} label={names[name === 'cap_widget_cdn_url' ? 'widget' : 'wasm']}>
          {(id) => <input id={id} type="text" className="input font-mono" dir="ltr" autoComplete="off" spellCheck={false} value={draft[name]} onChange={(e) => onChange({ [name]: e.target.value.trim() })} />}
        </Field>
      ))}
      {(!own || served) && (
        <TestButton
          key={`${draft.cap_widget_source} ${draft.cap_widget_cdn_url} ${draft.cap_widget_wasm_url}`}
          label={t('captcha.widget.check')}
          test={async () => {
            const { cap_widget_source, cap_widget_cdn_url, cap_widget_wasm_url } = draft
            const { data } = await captcha.assets.validate({ cap_widget_source, cap_widget_cdn_url, cap_widget_wasm_url })
            const wrong = (data.results as Check[]).filter((one) => !one.checked || !one.ok)
            if (wrong.length === 0) return { ok: true, text: t('captcha.widget.checkOk') }
            return {
              ok: false,
              text: t('captcha.widget.checkFailed', { names: wrong.map((one) => names[one.name]).join(', ') }),
              detail: wrong.map((one) => one.error || `HTTP ${one.status}`).join(', '),
            }
          }}
        />
      )}
      <dl className="grid gap-x-6 gap-y-1 border-t border-border pt-4 text-sm sm:grid-cols-[auto_1fr]">
        {addresses.map(([name, value]) => (
          <div key={name} className="contents">
            <dt className="text-muted-foreground">{name}</dt>
            <dd dir="ltr" className="font-mono text-xs leading-5 [overflow-wrap:anywhere]">{value}</dd>
          </div>
        ))}
      </dl>
    </MoreOptions>
  )
}
