import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { XdpState } from '../../lib/crowdsec'
import { Field } from '../businessLogic/fields'
import FormDialog from '../FormDialog'

const NOTES = ['noRule', 'noLog', 'bansOnly'] as const

interface Props {
  settings: XdpState['settings']
  onSave: (settings: { mirror_crowdsec: true; allow_cidrs: string[] }) => Promise<unknown>
  onClose: () => void
}

/** Asks before the kernel drops what CrowdSec bans, as nothing that comes later can undo it. */
export default function DropDialog({ settings, onSave, onClose }: Props) {
  const { t } = useTranslation('pages')
  const id = useId()
  const [allow, setAllow] = useState((settings.allow_cidrs ?? []).join('\n'))
  return (
    <FormDialog
      title={t('crowdsec.xdp.switch')}
      submitLabel={t('crowdsec.xdp.turnOn')}
      read={() => ({ mirror_crowdsec: true as const, allow_cidrs: allow.split('\n').map((one) => one.trim()).filter(Boolean) })}
      onSave={onSave}
      onClose={onClose}
    >
      <ul className="list-disc space-y-1.5 ps-5 text-sm">
        {NOTES.map((note) => <li key={note}>{t(`crowdsec.xdp.notes.${note}`)}</li>)}
      </ul>
      {settings.mode === 'monitor' && <p className="text-sm text-amber-400">{t('crowdsec.xdp.monitorFirst')}</p>}
      <Field label={t('crowdsec.xdp.allow')} htmlFor={`${id}-allow`} hint={t('crowdsec.xdp.allowHint')}>
        <textarea id={`${id}-allow`} className="input font-mono" dir="ltr" rows={4} placeholder="203.0.113.0/24" spellCheck={false} value={allow} onChange={(e) => setAllow(e.target.value)} />
      </Field>
    </FormDialog>
  )
}
